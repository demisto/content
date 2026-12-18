"""Unit tests for DataminrCTTICorrelationRules."""

import json

import pytest

import DataminrCTTICorrelationRules as m


def test_no_name_lists_every_rule_and_how_to_get_one():
    (result,) = m.correlation_rules(None)
    text = result.readable_output
    for rule in m.RULES:
        assert rule["title"] in text
    assert 'name="<rule>"' in text
    assert "Alert Severities" in text
    assert "`" not in text.split("**Next:**")[0].split("Rules", 1)[1], "backticks do not render in table cells"


def test_a_name_returns_the_file_and_its_steps(mocker):
    file_result = mocker.patch.object(m, "fileResult", return_value={"File": "f"})
    results = m.correlation_rules("Monitored Organization Named in Alert")
    assert len(results) == 2
    filename, content = file_result.call_args.args
    assert filename == "Dataminr CTTI - Monitored Organization Named in Alert.json"
    (rule,) = json.loads(content)
    assert rule["name"] == "Dataminr CTTI - Monitored Organization Named in Alert"
    assert rule["is_enabled"] is False
    steps = results[0].readable_output
    assert results[1] == {"File": "f"}, "the file comes right after its steps"
    assert "Dataminr CTTI - Monitored Organization Named in Alert.json** is in a file entry below" in steps
    assert m.RULES[0]["check"] in steps
    assert "disabled" in steps
    assert "Detection Rules > Correlations > Import" in steps


def test_all_returns_every_file(mocker):
    file_result = mocker.patch.object(m, "fileResult", return_value={"File": "f"})
    assert len(m.correlation_rules("all")) == 2 * len(m.RULES)
    assert file_result.call_count == len(m.RULES) == 3


def test_names_match_case_insensitively_and_by_full_name():
    assert m.find_rules("monitored organization named in alert") == [m.RULES[0]]
    assert m.find_rules("Dataminr CTTI - Monitored Organization Named in Alert") == [m.RULES[0]]


def test_unknown_name_lists_the_choices():
    with pytest.raises(m.DemistoException, match="Use one of: Monitored Organization Named in Alert"):
        m.find_rules("nope")


def test_critical_and_urgent_rule_is_gone():
    """Critical and Urgent only is the integration's Alert Severities setting now, not a rule."""
    assert [r["title"] for r in m.RULES] == [
        "Monitored Organization Named in Alert",
        "Vulnerability Matching Asset Inventory",
        "Indicator Observed In Telemetry",
    ]


ASSET_RULES = m.RULES


SUPPRESSION = {
    "Monitored Organization Named in Alert": ["alertId"],
    "Vulnerability Matching Asset Inventory": ["alertId", "endpoint_name"],
    "Indicator Observed In Telemetry": ["alertId", "agent_hostname"],
}


@pytest.mark.parametrize("rule", ASSET_RULES, ids=lambda r: r["title"])
def test_asset_rules_are_scheduled_suppressed_custom_mapped_and_disabled(rule):
    definition = m.rule_definition(rule)
    assert definition["execution_mode"] == "SCHEDULED", "a real-time rule cannot join another dataset"
    assert definition["search_window"] == "24 hours"
    assert definition["simple_schedule"] == "1 hour"
    assert definition["suppression_enabled"] is True
    assert definition["suppression_fields"] == SUPPRESSION[rule["title"]]
    assert definition["mapping_strategy"] == "CUSTOM"
    assert definition["is_enabled"] is False


@pytest.mark.parametrize("rule", ASSET_RULES, ids=lambda r: r["title"])
def test_asset_rules_map_every_issue_field_from_a_query_column(rule):
    """Custom mapping: each mapped column must be one the query makes, or the issue field stays empty."""
    definition = m.rule_definition(rule)
    query = definition["xql_query"]
    for field in m.ISSUE_FIELDS:
        assert definition["alert_fields"][field] == field
        assert f"{field} = " in query, field
    for column in definition["alert_fields"].values():
        assert column in query, column


@pytest.mark.parametrize("rule", ASSET_RULES, ids=lambda r: r["title"])
def test_asset_rules_keep_alert_data_and_set_the_issue_columns(rule):
    lines = m.rule_definition(rule)["xql_query"].splitlines()
    assert lines[0] == "dataset = dataminr_ctti_generic_alert_raw"
    assert "| filter ctti_level >= 3" in lines
    # _alert_data is kept in the comp, or (vulnerability rule) joined back by alertId after it.
    keeps = any(line.startswith("| comp ") and "by alertId, ctti_level, _alert_data" in line for line in lines)
    joins_back = any("fields src_id, _alert_data" in line and "src.src_id = alertId" in line for line in lines)
    assert keeps or joins_back
    for column in ("alert_severity", "alert_category", "alert_name", "alert_description"):
        assert any(line.startswith(f"| alter {column} = ") for line in lines), column
    assert '| alter alert_severity = if(ctti_level >= 4, "critical", "high")' in lines
    assert "$alertId" in rule["rule"]["investigation_query_link"]


def test_telemetry_rule_skips_non_public_addresses_on_both_sides():
    query = m.rule_definition(m.RULES[2])["xql_query"]
    for cidr in m.NON_PUBLIC_RANGES:
        assert query.count(f'"{cidr}"') == 2, cidr


def test_organization_names_are_normalized_the_same_on_both_sides():
    query = m.rule_definition(m.RULES[0])["xql_query"]
    assert f"alter org = {m.normalized_org('company_name')}" in query
    assert f"alter asset_org = {m.normalized_org('org_name')}" in query


def test_asset_rules_say_to_keep_high_and_up_fetched():
    for rule in ASSET_RULES:
        assert m.ASSET_BEFORE in rule["before"]
    assert "Alert Severities" in m.ASSET_BEFORE


def test_no_query_line_is_indented():
    """The deployed script once re-indented multi-line literals, which changed the imported queries."""
    for rule in m.RULES:
        for line in m.rule_definition(rule)["xql_query"].splitlines():
            assert line == line.lstrip(), line


def test_the_predefined_names_match_the_rules():
    yml = m.__file__.rsplit("/", 1)[0] + "/DataminrCTTICorrelationRules.yml"
    with open(yml) as f:
        text = f.read()
    for rule in m.RULES:
        assert f"  - {rule['title']}\n" in text


# Every key Import requires (from its error when one is missing); rule_id is assigned on import.
IMPORT_KEYS = {
    "alert_category",
    "dataset",
    "investigation_query_link",
    "suppression_enabled",
    "simple_schedule",
    "execution_mode",
    "alert_type",
    "xql_query",
    "severity",
    "mitre_defs",
    "mapping_strategy",
    "name",
    "crontab",
    "suppression_fields",
    "lookup_mapping",
    "alert_description",
    "timezone",
    "alert_name",
    "search_window",
    "user_defined_category",
    "suppression_duration",
    "user_defined_severity",
    "is_enabled",
    "alert_domain",
    "description",
    "alert_fields",
    "action",
    "drilldown_query_timeframe",
}


@pytest.mark.parametrize("rule", m.RULES, ids=lambda r: r["title"])
def test_every_rule_file_has_every_key_import_requires(rule):
    """Import rejects a file without them: "Missing the fields: ['alert_fields']"."""
    assert set(m.rule_definition(rule)) >= IMPORT_KEYS


def test_vulnerability_rule_keeps_alert_data_out_of_the_expand():
    """An alert with 50+ CVEs timed out when _alert_data went through the expand and the join."""
    lines = m.rule_definition(ASSET_RULES[1])["xql_query"].splitlines()
    expand = lines.index("| arrayexpand vulnerability")
    assert lines[expand - 1] == "| fields alertId, ctti_level, vulnerability"
    comp = next(i for i, line in enumerate(lines) if line.startswith("| comp "))
    assert "_alert_data" not in lines[comp]
    assert "arrayrange(" in "".join(lines)  # at most 10 CVEs named in the description
