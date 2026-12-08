import re

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

# Summarize the DERSec Sentry context of an issue and fill the pack's custom fields.
#
# The Sentry appends the context that has no standard issue field to the issue
# description as key=value pairs in square brackets, for example:
#
#     Write outside the permitted range [sentry alert id=4711; site=Plant 7; protocol=SunSpec Modbus]
#
# The pack's correlation rules write their descriptions in the same form. This
# script reads the custom fields first, then the description, then the
# platform's own address fields, and fills only the custom fields that are empty.

# Description keys written by the Sentry, mapped to the custom field each one fills.
FIELD_BY_KEY = {
    "sentry alert id": "dersecsentryalertid",
    "site": "dersecsentrysite",
    "sentry": "dersecsentrynode",
    "protocol": "dersecsentryprotocol",
    "device": "dersecsentrydeviceid",
    "device name": "dersecsentrydevicename",
    "device type": "dersecsentrydevicetype",
    "rule group": "dersecsentryrulegroup",
    "signature": "dersecsentrysignatureid",
    "category": "dersecsentrycategory",
    "action": "dersecsentryaction",
    "source ip": "dersecsentrysourceip",
    "source port": "dersecsentrysourceport",
    "destination ip": "dersecsentrydestinationip",
    "destination port": "dersecsentrydestinationport",
    "sentry severity": "dersecsentryseverity",
}

# Description keys that are reported in the summary but have no custom field.
EXTRA_KEYS = ("mitre", "impact", "confidence")

KNOWN_KEYS = tuple(FIELD_BY_KEY) + EXTRA_KEYS

# Custom fields that hold numbers.
NUMBER_FIELDS = ("dersecsentrysourceport", "dersecsentrydestinationport")

# Context output key for each custom field.
CONTEXT_KEY_BY_FIELD = {
    "dersecsentryalertid": "AlertID",
    "dersecsentrysite": "Site",
    "dersecsentrynode": "Sentry",
    "dersecsentryprotocol": "Protocol",
    "dersecsentrydeviceid": "DeviceID",
    "dersecsentrydevicename": "DeviceName",
    "dersecsentrydevicetype": "DeviceType",
    "dersecsentryrulegroup": "RuleGroup",
    "dersecsentrysignatureid": "SignatureID",
    "dersecsentrycategory": "Category",
    "dersecsentryaction": "Action",
    "dersecsentrysourceip": "SourceIP",
    "dersecsentrysourceport": "SourcePort",
    "dersecsentrydestinationip": "DestinationIP",
    "dersecsentrydestinationport": "DestinationPort",
    "dersecsentryseverity": "SentrySeverity",
}

# Platform fields that can hold the source or destination address, in order of preference.
# Cortex XSIAM stores the Issues API xdm.source.ipv4 in localip and xdm.target.ipv4 in remoteip.
SOURCE_IP_FIELDS = ("sourceip", "src", "srcip", "localip")
DESTINATION_IP_FIELDS = ("destinationip", "dst", "dstip", "remoteip")

# Values that mean "not set". Correlation rules render a missing column as one of these.
EMPTY_VALUES = ("", "null", "none", "n/a")

SEVERITY_NAMES = {0: "Unknown", 0.5: "Informational", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}

_KEY_PATTERN = "|".join(re.escape(key) for key in sorted(KNOWN_KEYS, key=len, reverse=True))
# The context block: a "[" followed by a known key and "=", running to the closing "]" at the end.
_BLOCK = re.compile(r"\[\s*((?:" + _KEY_PATTERN + r")\s*=.*)\]\s*$", re.DOTALL)
# A pair separator: ";" followed by a known key and "=". Values may contain other semicolons.
_SEPARATOR = re.compile(r";\s*(?=(?:" + _KEY_PATTERN + r")\s*=)")


def is_empty(value) -> bool:
    """Return True when a value is missing or is a placeholder for a missing value."""
    if value is None:
        return True
    if isinstance(value, (list, dict)):
        return len(value) == 0
    return str(value).strip().lower() in EMPTY_VALUES


def parse_description(description: str) -> tuple[str, dict]:
    """Split a description into its message and its key=value context.

    Return the message without the context block, and a dict of the known keys
    found in the block. Unknown keys and empty values are left out.
    """
    text = (description or "").strip()
    match = _BLOCK.search(text)
    if not match:
        return text, {}
    message = text[: match.start()].strip()
    pairs = {}
    for part in _SEPARATOR.split(match.group(1)):
        key, sep, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if sep and key in KNOWN_KEYS and not is_empty(value):
            pairs[key] = value
    return message, pairs


def to_port(value):
    """Return a port number as an int, or None when the value is not a valid port."""
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def first_value(*values):
    """Return the first value that is not empty, or None."""
    for value in values:
        if isinstance(value, list):
            value = next((item for item in value if not is_empty(item)), None)
        if not is_empty(value):
            return value
    return None


def issue_description(issue: dict, override: str = "") -> str:
    """Return the issue description, which XSOAR stores as details and XSIAM as description."""
    custom = issue.get("CustomFields") or {}
    return first_value(override, issue.get("details"), issue.get("description"), custom.get("description")) or ""


def collect_context(issue: dict, description: str) -> dict:
    """Build the Sentry context of an issue, keyed by custom field name.

    Custom fields already set on the issue win. The description fills the rest,
    then the platform's own address fields fill the source and destination IP.
    """
    custom = issue.get("CustomFields") or {}
    message, pairs = parse_description(description)
    context = {}
    for key, field in FIELD_BY_KEY.items():
        value = first_value(custom.get(field), pairs.get(key))
        if value is None:
            continue
        if field in NUMBER_FIELDS:
            value = to_port(value)
            if value is None:
                continue
        context[field] = value
    if "dersecsentrysourceip" not in context:
        value = first_value(*(issue.get(name) or custom.get(name) for name in SOURCE_IP_FIELDS))
        if value is not None:
            context["dersecsentrysourceip"] = value
    if "dersecsentrydestinationip" not in context:
        value = first_value(*(issue.get(name) or custom.get(name) for name in DESTINATION_IP_FIELDS))
        if value is not None:
            context["dersecsentrydestinationip"] = value
    if "dersecsentryseverity" not in context:
        raw_severity = issue.get("severity")
        severity = SEVERITY_NAMES.get(raw_severity) if isinstance(raw_severity, int | float) else None
        if severity and severity != "Unknown":
            context["dersecsentryseverity"] = severity
    context["message"] = message
    for key in EXTRA_KEYS:
        if key in pairs:
            context[key] = pairs[key]
    return context


def field_updates(issue: dict, context: dict) -> dict:
    """Return the custom fields to set: those with a value in the context and empty on the issue."""
    custom = issue.get("CustomFields") or {}
    return {field: context[field] for field in FIELD_BY_KEY.values() if field in context and is_empty(custom.get(field))}


def build_outputs(context: dict) -> dict:
    """Return the context output for DERSecSentry.Context."""
    outputs = {CONTEXT_KEY_BY_FIELD[field]: value for field, value in context.items() if field in CONTEXT_KEY_BY_FIELD}
    outputs["Message"] = context.get("message", "")
    for key in EXTRA_KEYS:
        if key in context:
            outputs[key.capitalize() if key != "mitre" else "MITRE"] = context[key]
    return outputs


def build_summary(context: dict) -> str:
    """Return the Markdown summary written to the War Room."""
    rows = [
        ("Message", context.get("message")),
        ("Severity reported by the Sentry", context.get("dersecsentryseverity")),
        ("Site", context.get("dersecsentrysite")),
        ("Sentry", context.get("dersecsentrynode")),
        ("Device", " / ".join(str(v) for v in (context.get("dersecsentrydevicename"), context.get("dersecsentrydeviceid")) if v)),
        ("Device type", context.get("dersecsentrydevicetype")),
        ("Protocol", context.get("dersecsentryprotocol")),
        ("Source", _endpoint(context.get("dersecsentrysourceip"), context.get("dersecsentrysourceport"))),
        ("Destination", _endpoint(context.get("dersecsentrydestinationip"), context.get("dersecsentrydestinationport"))),
        ("Rule group", context.get("dersecsentryrulegroup")),
        ("Signature", context.get("dersecsentrysignatureid")),
        ("Category", context.get("dersecsentrycategory")),
        ("Action taken by the Sentry", context.get("dersecsentryaction")),
        ("MITRE ATT&CK", context.get("mitre")),
        ("Impact", context.get("impact")),
        ("Confidence", context.get("confidence")),
        ("Sentry alert ID", context.get("dersecsentryalertid")),
    ]
    table = [{"Item": name, "Value": value} for name, value in rows if not is_empty(value)]
    return tableToMarkdown("DERSec Sentry context", table, headers=["Item", "Value"])


def _endpoint(ip, port) -> str:
    """Return "ip:port", "ip", or an empty string."""
    if is_empty(ip):
        return ""
    if port is None:
        return str(ip)
    return f"[{ip}]:{port}" if ":" in str(ip) else f"{ip}:{port}"


def set_fields(updates: dict) -> None:
    """Write custom field values to the current issue.

    XSOAR uses setIncident. XSIAM and the Cortex platform use setAlert or setIssue;
    each is tried in turn until one succeeds.
    """
    if not updates:
        return
    commands = ["setAlert", "setIssue", "setIncident"] if is_xsiam() or is_platform() else ["setIncident"]
    errors = []
    for command in commands:
        result = demisto.executeCommand(command, updates)
        if not is_error(result):
            return
        errors.append(f"{command}: {get_error(result)}")
    demisto.debug(f"Could not set the DERSec Sentry fields: {'; '.join(errors)}")


def main():  # pragma: no cover
    """Summarize the Sentry context of the current issue and fill its empty custom fields."""
    try:
        args = demisto.args()
        issue = demisto.incident() or {}
        description = issue_description(issue, args.get("description", ""))
        context = collect_context(issue, description)
        if argToBoolean(args.get("update_fields", "true")):
            set_fields(field_updates(issue, context))
        return_results(
            CommandResults(
                readable_output=build_summary(context),
                outputs_prefix="DERSecSentry.Context",
                outputs=build_outputs(context),
            )
        )
    except Exception as err:
        return_error(f"Failed to read the DERSec Sentry context: {err}")


if __name__ in ("__main__", "__builtin__", "builtins"):  # pragma: no cover
    main()
