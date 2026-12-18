"""Dataminr CTTI Correlation Rules.

Hands out the Dataminr CTTI correlation rules as files to import on the Correlation Rules page,
with their setup steps. The integration itself creates an issue for each fetched alert at the levels
picked in its Alert Severities setting; these optional rules match High and above alerts against the
customer's own data (a lookup of monitored organizations, vulnerability assessment, endpoint network
events) and raise a second issue for a match, next to the alert's own. The script creates nothing on
the tenant.
"""

import json
import traceback
from typing import Any

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F403
from CommonServerUserPython import *  # noqa: F401,F403

ALL = "all"

# The integration's alert dataset on XSIAM: fetched alerts land in <brand>_generic_alert_raw.
DATASET = "dataminr_ctti_generic_alert_raw"

# Settings shared by every rule, in the correlation rules API format (what Import reads). Import
# rejects a file that leaves out any key, so the schedule keys a real-time rule does not use are
# null and alert_fields is empty (AUTO mapping), as in the tenant's own real-time rules.
# AUTO mapping builds the issue from the row's _alert_data (the integration's mapped issue), so every
# rule's issue is a Dataminr CTTI Alert with the layout, fields and enrichment trigger.
RULE_DEFAULTS = {
    "is_enabled": False,
    "severity": "User Defined",
    "user_defined_severity": "alert_severity",
    "alert_name": "$alert_name",
    "alert_category": "User Defined",
    "user_defined_category": "alert_category",
    "alert_type": None,
    "alert_description": "$alert_description",
    "alert_domain": "DOMAIN_SECURITY",
    "alert_fields": {},
    "execution_mode": "REAL_TIME",
    "search_window": None,
    "simple_schedule": None,
    "crontab": None,
    "timezone": None,
    "suppression_enabled": False,
    "suppression_duration": None,
    "suppression_fields": None,
    "dataset": "alerts",
    "drilldown_query_timeframe": "ALERT",
    "mapping_strategy": "AUTO",
    "action": "ALERTS",
    "lookup_mapping": [],
    "mitre_defs": {},
}

# The asset rules join other datasets, which a real-time rule cannot do: they run every hour over the
# last 24 hours, with 24-hour suppression on the alert (and the endpoint, where the rule names one).
SCHEDULED = {
    "execution_mode": "SCHEDULED",
    "search_window": "24 hours",
    "simple_schedule": "1 hour",
    "crontab": "0 * * * *",
    "timezone": "UTC",
    "suppression_enabled": True,
    "suppression_duration": "24 hours",
    "mapping_strategy": "CUSTOM",
}

LEVEL = '| alter ctti_level = to_integer(json_extract_scalar(coreAlert, "$.severity.level"))'
ALERT_DESCRIPTION = 'json_extract_scalar(_alert_data, "$.alert_description")'

# The Dataminr CTTI issue fields an asset rule copies from the alert's mapped issue (_alert_data), so
# its issue has the same layout, fields and enrichment as the alert's own.
ISSUE_FIELDS = [
    "dataminrcttialertid",
    "dataminrcttialertseverity",
    "dataminrcttialerttimestamp",
    "dataminrcttialerttopics",
    "dataminrcttientityasns",
    "dataminrcttientityhashes",
    "dataminrcttientityipaddresses",
    "dataminrcttientitymalware",
    "dataminrcttientitythreatactors",
    "dataminrcttientityurls",
    "dataminrcttientityvulnerabilities",
    "dataminrcttieventlocationcoordinates",
    "dataminrcttieventlocationname",
    "dataminrcttieventlocationplaces",
    "dataminrcttieventlocationradius",
    "dataminrcttiintelagentssummary",
    "dataminrcttiintelagentstimestamp",
    "dataminrcttilivebrief",
    "dataminrcttimatchedcompanies",
    "dataminrcttimatchedsavedsearches",
    "dataminrcttimedia",
    "dataminrcttimitigations",
    "dataminrcttipredictiveintelligence",
    "dataminrcttisourcechannels",
    "dataminrcttisourcename",
    "dataminrcttisourcetext",
    "dataminrcttisourceurl",
]
NUMBER_FIELDS = ["dataminrcttieventlocationradius"]
# Fields that can run to many KB on a big alert: the rule's issue keeps the first 1,000 characters.
LONG_TEXT_FIELDS = ["dataminrcttientityvulnerabilities", "dataminrcttisourcetext"]

# Private, loopback, link-local, carrier-grade NAT, multicast and broadcast ranges: never a CTTI match.
NON_PUBLIC_RANGES = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "0.0.0.0/8",
    "224.0.0.0/4",
    "255.255.255.255/32",
]

# Corporate suffixes dropped before organization names are compared.
ORG_SUFFIXES = (
    "inc|incorporated|corp|corporation|co|company|ltd|limited|llc|llp|lp|plc|holdings|holding|group|sa|ag|nv|gmbh|"
    "se|bv|srl|spa|as|a s|ab|oy|pty"
)

ASSET_BEFORE = (
    "This rule raises its own issue next to the alert's own issue, named for the match. It only sees the alerts "
    "the integration fetched: keep High, Critical and Urgent ticked in the instance's **Alert Severities**."
)
ASSET_CHANGE = (
    "**You can change:** the name, the schedule (keep the time frame at least as long as the gap between runs) and "
    "the level filter (`ctti_level >= 3`; 4 is Critical and Urgent only). **Keep** `_alert_data` in the `comp ... by` "
    "and the field mapping: the issue's Dataminr CTTI fields come from it."
)


def xql(*stages: str) -> str:
    """A query from single-line stages: a multi-line literal gets re-indented when the script is packaged."""
    return "\n".join(stages)


def public_ipv4(column: str) -> str:
    """XQL condition: the column is a public IPv4 address."""
    ranges = " and ".join(f'not incidr({column}, "{cidr}")' for cidr in NON_PUBLIC_RANGES)
    return f"is_ipv4({column}) and {ranges}"


def normalized_org(column: str) -> str:
    """XQL expression: the organization name lowercased, without punctuation, a leading 'the' or corporate
    suffixes, so 'Getty Images' matches 'Getty Images Holdings, Inc.'."""
    cleaned = f'trim(replex(replex(replex(lowercase({column}), "[.]", ""), "[,&\'/()!:;+_-]", " "), "[ ]+", " "))'
    return f'trim(replex(replex({cleaned}, "^the ", ""), "( ({ORG_SUFFIXES}))+$", ""))'


def issue_fields_stage() -> str:
    """One alter that copies every Dataminr CTTI issue field out of _alert_data."""
    columns = []
    for field in ISSUE_FIELDS:
        value = f'json_extract_scalar(_alert_data, "$.{field}")'
        if field in NUMBER_FIELDS:
            value = f"to_float({value})"
        if field in LONG_TEXT_FIELDS:
            value = f'arrayindex(regextract({value}, "(?s)^.{{0,1000}}"), 0)'
        columns.append(f"{field} = {value}")
    return "| alter " + ", ".join(columns)


def asset_query(source_filter: str, *stages: str, category: str, name_prefix: str, description: str, extra: tuple = ()) -> str:
    """An asset rule: High and above alerts, the rule's own match and ``comp ... by`` stages, then the issue's
    fields, severity (Critical for Critical and Urgent alerts, else High), category, name and description."""
    return xql(
        f"dataset = {DATASET}",
        f"| filter {source_filter}",
        LEVEL,
        "| filter ctti_level >= 3",
        *stages,
        issue_fields_stage(),
        '| alter alert_severity = if(ctti_level >= 4, "critical", "high")',
        f'| alter alert_category = "{category}"',
        f'| alter alert_name = concat("{name_prefix}", json_extract_scalar(_alert_data, "$.alert_name"))',
        *extra,
        f"| alter alert_description = {description}",
    )


def asset_fields(**endpoint: str) -> dict:
    """Custom mapping: every Dataminr CTTI issue field, plus the endpoint columns the rule names."""
    return {**endpoint, **{field: field for field in ISSUE_FIELDS}}


ORG_JOIN = (
    f"| join type = inner (dataset = dataminr_ctti_assets | filter org_name != null | alter asset_org = "
    f"{normalized_org('org_name')} | fields asset_org, org_name) as assets assets.asset_org = org"
)
VA_JOIN = (
    "join type = inner (dataset = va_endpoints | arrayexpand cves | alter va_cve = uppercase(cves) | fields {}) "
    "as endpoints endpoints.va_cve = cve"
)
NET_JOIN = (
    "| join type = inner (dataset = xdr_data | filter event_type = ENUM.NETWORK and action_remote_ip != null and "
    f"{public_ipv4('action_remote_ip')} | comp count() as connections by agent_id, agent_hostname, action_remote_ip) "
    "as net net.action_remote_ip = ip"
)

RULES: list[dict[str, Any]] = [
    {
        "title": "Monitored Organization Named in Alert",
        "raises": "A High or above CTTI alert names an organization in your own list.",
        "needs": "A lookup dataset `dataminr_ctti_assets` with one column, `org_name`. You create it.",
        "check": "dataset = dataminr_ctti_assets | fields org_name | limit 5",
        "before": [
            "Make a CSV file with one column, `org_name`, and one organization per row (the **Dataminr CTTI Matched "
            "Companies** field on an issue shows how CTTI names them). Case, punctuation, a leading *The* and "
            "corporate suffixes such as Inc, Ltd, LLC, plc, Holdings, Group or GmbH do not matter. Include suppliers "
            "and vendors you track.",
            "In **Settings > Configurations > Data Management > Dataset Management**, add a **Lookup** dataset named "
            "`dataminr_ctti_assets` and upload the file.",
            "Run the check query below. It must return your organizations. The rule cannot be imported or saved "
            "while the lookup is missing.",
            ASSET_BEFORE,
        ],
        "preset": "**Preset:** runs every hour over the last 24 hours on High, Critical and Urgent CTTI alerts, one "
        "issue per alert (24-hour suppression on `alertId`). The issue is a Dataminr CTTI Alert issue, Critical for "
        "Critical and Urgent alerts and High otherwise, with the alert's Dataminr CTTI fields. Its name and "
        "description name the matched organizations.",
        "change": ASSET_CHANGE,
        "rule": {
            "name": "Dataminr CTTI - Monitored Organization Named in Alert",
            "description": "Raises a Dataminr CTTI Alert issue when a Dataminr CTTI alert at High or above names an "
            "organization in your own lookup dataset dataminr_ctti_assets (column org_name). Create the lookup "
            "dataset before importing this rule; the import is rejected without it. Organization names are matched "
            "after lowercasing, stripping punctuation, a leading 'The' and common corporate suffixes (Inc, Ltd, LLC, "
            "plc, Holdings, Group, S.A., GmbH and similar), so 'Getty Images' matches 'Getty Images Holdings, Inc.'.",
            "xql_query": asset_query(
                "_alert_data != null and classification != null",
                '| alter company = json_extract_array(classification, "$.companies")',
                "| filter company != null",
                "| arrayexpand company",
                '| alter company_name = json_extract_scalar(company, "$.name")',
                "| filter company_name != null",
                f"| alter org = {normalized_org('company_name')}",
                '| filter org != null and org != ""',
                ORG_JOIN,
                "| comp values(org_name) as matched_orgs, values(company_name) as dataminr_names by alertId, ctti_level, "
                "_alert_data",
                category="Other",
                name_prefix="Monitored organization: ",
                description='concat("Names ", arraystring(matched_orgs, ", "), " (Dataminr entity: ", '
                f'arraystring(dataminr_names, ", "), ") from your monitored organizations. ", {ALERT_DESCRIPTION})',
            ),
            "investigation_query_link": f'dataset = {DATASET} | filter alertId = "$alertId" '
            '| alter company = json_extract_array(classification, "$.companies") | arrayexpand company '
            '| alter company_name = json_extract_scalar(company, "$.name") '
            f"| alter org = {normalized_org('company_name')} {ORG_JOIN} "
            "| fields alertId, company_name, org_name, issue_name, appLinks",
            "alert_fields": asset_fields(),
            "suppression_fields": ["alertId"],
            **SCHEDULED,
        },
    },
    {
        "title": "Vulnerability Matching Asset Inventory",
        "raises": "A CVE in a High or above CTTI alert is present on one of your endpoints.",
        "needs": "Cortex agents with vulnerability assessment (`va_endpoints`).",
        "check": "dataset = va_endpoints | arrayexpand cves | fields endpoint_name, cves | limit 5",
        "before": [
            "Run the check query below. It must return endpoints with CVEs. If it returns nothing, turn on "
            "vulnerability assessment for your Cortex agents first.",
            ASSET_BEFORE,
        ],
        "preset": "**Preset:** runs every hour over the last 24 hours on High, Critical and Urgent CTTI alerts, one "
        "issue per alert and endpoint (24-hour suppression on `alertId` and `endpoint_name`). The issue is a Dataminr "
        "CTTI Alert issue on the endpoint, Critical for Critical and Urgent alerts and High otherwise, with the "
        "alert's Dataminr CTTI fields. Its description lists the CVEs found on the endpoint.",
        "change": ASSET_CHANGE,
        "rule": {
            "name": "Dataminr CTTI - Vulnerability Matching Asset Inventory",
            "description": "Raises a Dataminr CTTI Alert issue when a CVE named in a Dataminr CTTI alert at High or "
            "above is present on one of your endpoints, using the vulnerability assessment dataset va_endpoints.",
            # An alert can name 50+ CVEs. Carrying _alert_data through the expand and the join made the rule
            # time out ("a server error occurred while generating the alert"), so only the alert id goes
            # through them and _alert_data is joined back once per alert and endpoint.
            "xql_query": xql(
                asset_query(
                    "_alert_data != null and cyberEntities != null",
                    '| alter vulnerability = json_extract_array(cyberEntities, "$.vulnerability")',
                    "| filter vulnerability != null",
                    "| fields alertId, ctti_level, vulnerability",
                    "| arrayexpand vulnerability",
                    '| alter cve = uppercase(json_extract_scalar(vulnerability, "$.id")), '
                    'cve_cvss = to_float(json_extract_scalar(vulnerability, "$.cvssScore"))',
                    "| filter cve != null",
                    "| fields alertId, ctti_level, cve, cve_cvss",
                    "| " + VA_JOIN.format("endpoint_id, endpoint_name, va_cve"),
                    '| comp values(if(cve_cvss >= 9, cve, "")) as crit_cves, '
                    'values(if(cve_cvss >= 7 and cve_cvss < 9, cve, "")) as high_cves, '
                    'values(if(cve_cvss >= 7, "", cve)) as other_cves, count_distinct(cve) as cve_count, '
                    "max(cve_cvss) as max_cve_cvss by alertId, ctti_level, endpoint_id, endpoint_name",
                    f"| join type = inner (dataset = {DATASET} | alter src_id = alertId | fields src_id, _alert_data) "
                    "as src src.src_id = alertId",
                    '| alter crit_count = array_length(arrayfilter(crit_cves, "@element" != ""))',
                    "| alter matched_cves = arrayrange(arrayfilter(arrayconcat(arrayconcat(crit_cves, high_cves), "
                    'other_cves), "@element" != ""), 0, 10)',
                    category="Vulnerability",
                    name_prefix="Vulnerable endpoint: ",
                    extra=(
                        '| alter more_cves = if(cve_count > 10, concat(" (+", to_string(subtract(cve_count, 10)), " more)"), "")',
                    ),
                    description='concat(endpoint_name, " is vulnerable to ", to_string(cve_count), " CVE(s) (", '
                    'to_string(crit_count), " critical, highest CVSS ", to_string(max_cve_cvss), ") named in this '
                    'Dataminr alert: ", arraystring(matched_cves, ", "), more_cves, ". ", '
                    'arrayindex(regextract(json_extract_scalar(_alert_data, "$.alert_description"), "(?s)^.{0,500}"), 0))',
                ),
                '| alter matched_cves = arraystring(matched_cves, ", ")',
                "| fields alertId, endpoint_id, endpoint_name, matched_cves, cve_count, crit_count, max_cve_cvss, "
                "alert_severity, alert_category, alert_name, alert_description, " + ", ".join(ISSUE_FIELDS),
            ),
            "alert_type": "Dataminr CTTI Alert",
            "investigation_query_link": f'dataset = {DATASET} | filter alertId = "$alertId" '
            '| alter vulnerability = json_extract_array(cyberEntities, "$.vulnerability") | arrayexpand vulnerability '
            '| alter cve = uppercase(json_extract_scalar(vulnerability, "$.id")) '
            "| " + VA_JOIN.format("endpoint_name, va_cve") + " | fields cve, endpoint_name, issue_name",
            "alert_fields": asset_fields(agent_id="endpoint_id", agent_hostname="endpoint_name"),
            "suppression_fields": ["alertId", "endpoint_name"],
            **SCHEDULED,
        },
    },
    {
        "title": "Indicator Observed In Telemetry",
        "raises": "A public IP address in a High or above CTTI alert shows up in your endpoint network events.",
        "needs": "Cortex agents sending network events (`xdr_data`).",
        "check": "dataset = xdr_data | filter event_type = ENUM.NETWORK and action_remote_ip != null "
        "| fields agent_hostname, action_remote_ip | limit 5",
        "before": [
            "Run the check query below. It must return network events. If it returns nothing, this rule cannot "
            "raise issues on your tenant.",
            ASSET_BEFORE,
        ],
        "preset": "**Preset:** runs every hour over the last 24 hours on High, Critical and Urgent CTTI alerts, public "
        "IPv4 addresses only (private, loopback and multicast ranges are skipped), one issue per alert and endpoint "
        "(24-hour suppression on `alertId` and `agent_hostname`). The issue is a Dataminr CTTI Alert issue on the "
        "endpoint, Critical for Critical and Urgent alerts and High otherwise, with the alert's Dataminr CTTI fields "
        "and the remote IP address. Its description counts the endpoint's connections to the alert's addresses.",
        "change": ASSET_CHANGE,
        "rule": {
            "name": "Dataminr CTTI - Indicator Observed In Telemetry",
            "description": "Raises a Dataminr CTTI Alert issue when an IP address from a Dataminr CTTI alert at High or "
            "above appears in your endpoint network events (xdr_data) in the same 24 hours.",
            "xql_query": asset_query(
                '_alert_data != null and cyberEntities != null and json_extract_scalar(_alert_data, "$.alert_type") '
                '= "Dataminr CTTI Alert"',
                '| alter address = json_extract_array(cyberEntities, "$.ipAddress")',
                "| filter address != null",
                "| arrayexpand address",
                '| alter ip = json_extract_scalar(address, "$.id")',
                f"| filter ip != null and {public_ipv4('ip')}",
                NET_JOIN,
                "| comp values(ip) as matched_ips, sum(connections) as connection_count by alertId, ctti_level, "
                "_alert_data, agent_id, agent_hostname",
                category="Other",
                name_prefix="Indicator seen in your traffic: ",
                extra=("| alter remote_ip = arrayindex(matched_ips, 0)",),
                description='concat(agent_hostname, " made ", to_string(connection_count), " connection(s) to ", '
                f'arraystring(matched_ips, ", "), ". ", {ALERT_DESCRIPTION})',
            ),
            "investigation_query_link": "dataset = xdr_data | filter event_type = ENUM.NETWORK and action_remote_ip != null "
            f'| join type = inner (dataset = {DATASET} | filter alertId = "$alertId" '
            '| alter address = json_extract_array(cyberEntities, "$.ipAddress") | arrayexpand address '
            '| alter ip = json_extract_scalar(address, "$.id") | filter ip != null | fields ip) as ctti ctti.ip = '
            "action_remote_ip | fields _time, agent_hostname, action_local_ip, action_remote_ip, action_remote_port, "
            "actor_process_image_name | sort desc _time",
            "alert_fields": asset_fields(agent_id="agent_id", agent_hostname="agent_hostname", action_remote_ip="remote_ip"),
            "suppression_fields": ["alertId", "agent_hostname"],
            **SCHEDULED,
        },
    },
]


def rule_definition(rule: dict) -> dict:
    """The rule in the correlation rules API format, as the Import button reads it."""
    return {**RULE_DEFAULTS, **rule["rule"]}


def file_name(rule: dict) -> str:
    return f"{rule['rule']['name']}.json"


def _bullets(items: list[str], numbered: bool = False) -> str:
    return "\n".join(f"{i}. {item}" if numbered else f"- {item}" for i, item in enumerate(items, 1))


def overview() -> str:
    """Markdown for a run without a name: the rules, what each needs, and how to get one."""
    rows = [{"Rule": r["title"], "Raises an issue when": r["raises"], "Needs": r["needs"].replace("`", "")} for r in RULES]
    return "\n\n".join(
        [
            "### Dataminr CTTI correlation rules",
            "The integration creates an issue for each fetched CTTI alert (pick the levels in its **Alert Severities** "
            "setting). These optional rules match alerts against your own data and raise a second issue for a match, "
            "next to the alert's own.",
            tableToMarkdown("Rules", rows, headers=["Rule", "Raises an issue when", "Needs"]),  # noqa: F405
            '**Next:** run `!DataminrCTTICorrelationRules name="<rule>"` (or `name=all`) for the rule\'s import file, a '
            "query that checks you have its data, and its setup steps.",
        ]
    )


def guidance(rule: dict) -> str:
    """Markdown with one rule's setup steps."""
    return "\n\n".join(
        [
            f"### {rule['rule']['name']}",
            f"**Rule file:** **{file_name(rule)}** is in a file entry below. Select **Download** there.",
            f"**Raises an issue when:** {rule['raises']} **Needs:** {rule['needs']}",
            "#### 1. Before you import\n" + _bullets(rule["before"], True) + f"\n```\n{rule['check']}\n```",
            "#### 2. Import\nDownload the rule file from its file entry, then open **Threat Management > Detection Rules > "
            "Correlations > Import** and choose it. The rule arrives **disabled**: check it, then enable it.",
            "#### 3. After the first issue\nOn **Alert Data**, the **Alert Info** card must show the **Dataminr CTTI Alert ID**. "
            "If it is empty, the issue was not mapped by the Dataminr CTTI incoming mapper.",
            rule["preset"],
            rule["change"],
        ]
    )


def find_rules(name: str) -> list[dict]:
    """The rules for ``name`` (a title, a full rule name, or ``all``), case-insensitive."""
    wanted = name.strip().lower()
    if wanted == ALL:
        return RULES
    found = [r for r in RULES if wanted in (r["title"].lower(), r["rule"]["name"].lower())]
    if not found:
        titles = ", ".join(r["title"] for r in RULES)
        raise DemistoException(f"Unknown rule '{name}'. Use one of: {titles}, or all.")  # noqa: F405
    return found


def correlation_rules(name: str | None) -> list:
    """The overview without a name; with one, each rule's setup steps followed by its file."""
    if not name:
        return [CommandResults(readable_output=overview())]  # noqa: F405
    results: list = []
    for rule in find_rules(name):
        content = json.dumps([rule_definition(rule)], indent=2, ensure_ascii=False)
        results.append(CommandResults(readable_output=guidance(rule)))  # noqa: F405
        results.append(fileResult(file_name(rule), content))  # noqa: F405
    return results


def main() -> None:  # pragma: no cover
    try:
        return_results(correlation_rules(demisto.args().get("name")))  # noqa: F405
    except Exception as e:
        demisto.error(traceback.format_exc())
        return_error(f"Failed to execute DataminrCTTICorrelationRules. Error: {e}", error=e)  # noqa: F405


if __name__ in ("__main__", "__builtin__", "builtins"):  # pragma: no cover
    main()
