"""Dataminr CTTI Correlation Rules.

Lists the example correlation rules for Dataminr CTTI and hands out each one as a file to import
on the Correlation Rules page, with its setup steps. A content pack cannot ship a correlation rule
turned off, so the pack ships the rules as files instead. The script creates nothing on the tenant.
"""

import json
import traceback
from typing import Any

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F403
from CommonServerUserPython import *  # noqa: F401,F403

ALL = "all"

# Issue field (CLI name) -> query column. Every rule maps these, so the layout, script and playbook work.
ISSUE_FIELDS = {
    "externallink": "alert_url",
    "eventid": "event_id",
    "dataminrcttialertid": "alert_id",
    "dataminrcttialertseverity": "severity_name",
    "dataminrcttialerttopics": "topic_list",
    "dataminrcttientityvulnerabilities": "entity_vulnerability",
    "dataminrcttientitythreatactors": "entity_threatActor",
    "dataminrcttientitymalware": "entity_malware",
    "dataminrcttientityipaddresses": "entity_ipAddress",
    "dataminrcttientityurls": "entity_url",
    "dataminrcttientityasns": "entity_asOrg",
    "dataminrcttientityhashes": "entity_hashValue",
    "dataminrcttimatchedsavedsearches": "search_list",
    "dataminrcttialerttimestamp": "alert_time_text",
    "dataminrcttisourcename": "source_name",
    "dataminrcttisourceurl": "source_url",
    "dataminrcttisourcechannels": "source_channel_list",
    "dataminrcttisourcetext": "source_text",
    "dataminrcttieventlocationname": "location_name",
    "dataminrcttieventlocationcoordinates": "location_coords",
    "dataminrcttieventlocationradius": "location_radius",
    "dataminrcttieventlocationplaces": "location_place_list",
}

# Settings shared by every rule, in the correlation rules API format (what Import reads).
RULE_DEFAULTS = {
    "is_enabled": False,
    "severity": "User Defined",
    "user_defined_severity": "ctti_severity",
    "alert_name": "$alert_title",
    "alert_category": "DISCOVERY",
    "alert_type": None,
    "alert_domain": "DOMAIN_SECURITY",
    "execution_mode": "SCHEDULED",
    "search_window": "24 hours",
    "simple_schedule": "1 hour",
    "crontab": "0 * * * *",
    "timezone": "UTC",
    "suppression_enabled": True,
    "suppression_duration": "24 hours",
    "suppression_fields": ["alert_id"],
    "dataset": "alerts",
    "user_defined_category": None,
    "drilldown_query_timeframe": "ALERT",
    "mapping_strategy": "CUSTOM",
    "action": "ALERTS",
    "lookup_mapping": [],
    "mitre_defs": {},
}

QUERY_TAIL = "\n".join(
    [
        '| alter topic_list = arraystring(json_extract_scalar_array(topics, "$"), ", "), '
        'search_list = arraystring(json_extract_scalar_array(matched_searches, "$"), ", ")',
        '| alter topic_list = if(topic_list = null or topic_list = "", "none", topic_list), '
        'search_list = if(search_list = null or search_list = "", "none", search_list)',
        '| alter source_channel_list = arraystring(json_extract_scalar_array(source_channels, "$"), ", "), '
        'location_place_list = arraystring(json_extract_scalar_array(location_places, "$"), ", "), '
        'alert_time_text = format_timestamp("%Y-%m-%dT%H:%M:%SZ", alert_timestamp), '
        "location_coords = if(latitude != null and longitude != null, "
        'concat(to_string(latitude), ", ", to_string(longitude)), null), '
        'alert_title = if(has_intel_agents = true, concat("✨ ", headline), headline)',
        "| comp max(severity_level) as severity_level, max(_time) as lastTime by alert_id, headline, alert_title, "
        "alert_url, {keys}, event_id, severity_name, topic_list, search_list, entity_vulnerability, entity_threatActor, "
        "entity_malware, entity_ipAddress, entity_url, entity_asOrg, entity_hashValue, matched_searches, alert_time_text, "
        "source_name, source_url, source_channel_list, source_text, location_name, location_coords, location_radius, "
        "location_place_list",
        '| alter ctti_severity = if(severity_level >= 4, "critical", "high")',
    ]
)


def query(*stages: str, keys: str) -> str:
    """A rule query: the newest copy of each alert, the rule's own stages, then the shared tail.

    Built from single-line strings: a multi-line literal gets re-indented when the script is packaged.
    """
    head = ["dataset = dataminr_ctti_raw", "| dedup alert_id by desc updated_at"]
    return "\n".join([*head, *stages, QUERY_TAIL.format(keys=keys)])


RULES: list[dict[str, Any]] = [
    {
        "title": "Monitored Organisation Named in Critical or High Alert",
        "raises": "A High or Critical CTTI alert names an organization in your own list.",
        "needs": "A lookup dataset `dataminr_ctti_assets` with one column, `org_name`. You create it.",
        "check": "dataset = dataminr_ctti_assets | fields org_name | limit 5",
        "before": [
            "Make a CSV file with one column, `org_name`, and one organization per row, spelled the way CTTI "
            "names it (check `matched_companies` in `dataminr_ctti_raw`). Include suppliers and vendors you track.",
            "In **Settings > Configurations > Data Management > Dataset Management**, add a **Lookup** dataset named "
            "`dataminr_ctti_assets` and upload the file.",
            "Run the check query below. It must return your organizations. The rule cannot be imported or saved "
            "while the lookup is missing.",
        ],
        "rule": {
            "name": "Dataminr CTTI - Monitored Organisation Named in Critical or High Alert",
            "description": "Raises an issue when a Dataminr CTTI alert at High or above names an organization listed in "
            "your own lookup dataset dataminr_ctti_assets (column org_name). Create that lookup dataset before "
            "importing this rule; the import is rejected without it.",
            "alert_description": "$headline\nMatched company: $matched_company (your dataminr_ctti_assets lookup). "
            "Topics: $topic_list. Saved searches: $search_list.",
            "investigation_query_link": 'dataset = dataminr_ctti_raw | filter alert_id = "$alert_id" | sort desc _time '
            "| fields _time, source_log_type, severity_name, headline, matched_companies, topics, matched_searches, "
            "alert_url, source_url",
            "xql_query": query(
                "| filter severity_level >= 3 and matched_companies != null",
                '| alter companies_arr = json_extract_scalar_array(matched_companies, "$")',
                "| arrayexpand companies_arr",
                "| alter matched_company = companies_arr",
                "| join type = inner (dataset = dataminr_ctti_assets | fields org_name) as orgs orgs.org_name = matched_company",
                keys="matched_company",
            ),
            "extra_fields": {"dataminrcttimatchedcompanies": "matched_company"},
        },
    },
    {
        "title": "Vulnerability Matching Asset Inventory",
        "raises": "A CVE in a High or Critical CTTI alert is present on one of your endpoints.",
        "needs": "Cortex agents with vulnerability assessment (`va_endpoints`).",
        "check": "dataset = va_endpoints | arrayexpand cves | fields endpoint_name, cves | limit 5",
        "before": [
            "Run the check query below. It must return endpoints with CVEs. If it returns nothing, turn on "
            "vulnerability assessment for your Cortex agents first.",
        ],
        "rule": {
            "name": "Dataminr CTTI - Vulnerability Matching Asset Inventory",
            "description": "Raises an issue when a CVE named in a Dataminr CTTI alert at High or above is present on "
            "one of your endpoints, using the XSIAM vulnerability assessment dataset va_endpoints. Needs vulnerability "
            "assessment data on the tenant.",
            "alert_description": "$headline\n$cve is present on endpoint $endpoint_name (va_endpoints). "
            "Topics: $topic_list. Saved searches: $search_list.",
            "investigation_query_link": 'dataset = dataminr_ctti_raw | filter alert_id = "$alert_id" '
            '| dedup alert_id by desc updated_at | alter cve = json_extract_scalar_array(entity_vulnerability, "$") '
            "| arrayexpand cve | join type = inner (dataset = va_endpoints | arrayexpand cves "
            "| fields endpoint_name, cves) as ep ep.cves = cve | fields cve, endpoint_name, severity_name, headline, alert_url",
            "xql_query": query(
                "| filter severity_level >= 3 and entity_vulnerability != null",
                '| alter cve = json_extract_scalar_array(entity_vulnerability, "$")',
                "| arrayexpand cve",
                "| join type = inner (dataset = va_endpoints | arrayexpand cves | fields endpoint_name, cves) "
                "as ep ep.cves = cve",
                keys="cve, endpoint_name",
            ),
            "extra_fields": {"agent_hostname": "endpoint_name"},
        },
    },
    {
        "title": "Indicator Observed In Telemetry",
        "raises": "An IP address in a High or Critical CTTI alert shows up in your endpoint network events.",
        "needs": "Cortex agents sending network events (`xdr_data`).",
        "check": "dataset = xdr_data | filter event_type = ENUM.NETWORK and action_remote_ip != null "
        "| fields agent_hostname, action_remote_ip | limit 5",
        "before": [
            "Run the check query below. It must return network events. If it returns nothing, this rule cannot "
            "raise issues on your tenant.",
        ],
        "rule": {
            "name": "Dataminr CTTI - Indicator Observed In Telemetry",
            "description": "Raises an issue (High, or Critical for a Critical alert) when an IP address from a Dataminr "
            "CTTI alert at High or above appears in your endpoint network telemetry (xdr_data). Needs Cortex agents or "
            "other data in xdr_data.",
            "alert_description": "$headline\nIP $ip was seen in network traffic from endpoint $agent_hostname (xdr_data). "
            "Topics: $topic_list. Saved searches: $search_list.",
            "investigation_query_link": 'dataset = xdr_data | filter event_type = ENUM.NETWORK and action_remote_ip = "$ip" '
            "| fields _time, agent_hostname, action_local_ip, action_remote_ip, action_remote_port, "
            "actor_process_image_name | sort desc _time",
            "xql_query": query(
                "| filter severity_level >= 3 and entity_ipAddress != null",
                '| alter ip = json_extract_scalar_array(entity_ipAddress, "$")',
                "| arrayexpand ip",
                "| join type = inner (dataset = xdr_data | filter event_type = ENUM.NETWORK and action_remote_ip != null "
                "| fields agent_hostname, action_remote_ip) as net net.action_remote_ip = ip",
                keys="ip, agent_hostname",
            ),
            "extra_fields": {"agent_hostname": "agent_hostname", "action_remote_ip": "ip"},
        },
    },
]

PRESET = (
    "**Preset:** runs every hour over the last 24 hours, High and Critical CTTI alerts only (the issue is Critical for "
    "a Critical alert), one issue per alert (24-hour suppression on `alert_id`), and every issue field the layout and "
    "the enrichment playbook read already mapped."
)
SAFE_TO_CHANGE = (
    "**You can change:** the name, the schedule (keep the time frame at least as long as the gap between runs) and the "
    "severity floor (`severity_level >= 3`; 4 is Critical only). **Do not remove** a mapped column from the query or a "
    "field from the mapping: the issue would show no CTTI context."
)


def rule_definition(rule: dict) -> dict:
    """The rule in the correlation rules API format, as the Import button reads it."""
    settings = {k: v for k, v in rule["rule"].items() if k != "extra_fields"}
    return {**RULE_DEFAULTS, **settings, "alert_fields": {**ISSUE_FIELDS, **rule["rule"]["extra_fields"]}}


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
            "Correlation rules decide which CTTI alerts become issues. The pack does not install them: import the ones "
            "you want. Without a rule, CTTI alerts still reach `dataminr_ctti_raw` and TIM, but no issues are raised.",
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
            f"**Rule file:** **{file_name(rule)}** is in the next entry, right below these steps. Select **Download** there.",
            f"**Raises an issue when:** {rule['raises']} **Needs:** {rule['needs']}",
            "#### 1. Before you import\n" + _bullets(rule["before"], True) + f"\n```\n{rule['check']}\n```",
            "#### 2. Import\nDownload the rule file from the next entry, then open **Threat Management > Detection Rules > "
            "Correlations > Import** and choose it. The rule arrives **disabled**: check it, then enable it.",
            "#### 3. After the first issue\nOn **Alert Data**, the **Alert Info** card must show the **Dataminr CTTI Alert ID**. "
            "If it is empty, the rule's issue field mapping was changed or lost.",
            PRESET,
            SAFE_TO_CHANGE,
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
