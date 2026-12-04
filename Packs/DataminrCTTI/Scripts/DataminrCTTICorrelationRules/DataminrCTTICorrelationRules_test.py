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
    assert "`" not in text.split("**Next:**")[0].split("Rules", 1)[1], "backticks do not render in table cells"


def test_a_name_returns_the_file_and_its_steps(mocker):
    file_result = mocker.patch.object(m, "fileResult", return_value={"File": "f"})
    results = m.correlation_rules("Vulnerability Matching Asset Inventory")
    assert len(results) == 2
    filename, content = file_result.call_args.args
    assert filename == "Dataminr CTTI - Vulnerability Matching Asset Inventory.json"
    (rule,) = json.loads(content)
    assert rule["name"] == "Dataminr CTTI - Vulnerability Matching Asset Inventory"
    assert rule["is_enabled"] is False
    steps = results[0].readable_output
    assert results[1] == {"File": "f"}, "the file comes right after its steps"
    assert "Dataminr CTTI - Vulnerability Matching Asset Inventory.json** is in the next entry" in steps
    assert m.RULES[1]["check"] in steps
    assert "disabled" in steps
    assert "Detection Rules > Correlations > Import" in steps


def test_all_returns_three_files(mocker):
    file_result = mocker.patch.object(m, "fileResult", return_value={"File": "f"})
    assert len(m.correlation_rules("all")) == 6
    assert file_result.call_count == 3


def test_names_match_case_insensitively_and_by_full_name():
    assert m.find_rules("indicator observed in telemetry") == [m.RULES[2]]
    assert m.find_rules("Dataminr CTTI - Indicator Observed In Telemetry") == [m.RULES[2]]


def test_unknown_name_lists_the_choices():
    with pytest.raises(m.DemistoException, match="Use one of: Monitored Organisation"):
        m.find_rules("nope")


@pytest.mark.parametrize("rule", m.RULES, ids=lambda r: r["title"])
def test_every_rule_maps_the_enrichment_fields_and_keeps_their_columns(rule):
    definition = m.rule_definition(rule)
    assert definition["alert_fields"].items() >= m.ISSUE_FIELDS.items()
    comp = next(line for line in definition["xql_query"].splitlines() if line.startswith("| comp"))
    for column in definition["alert_fields"].values():
        assert column in definition["xql_query"], column
    for column in m.ISSUE_FIELDS.values():
        assert column in comp, column


def test_every_rule_is_hourly_in_the_editor():
    """Without simple_schedule the rule editor shows no Time Schedule and will not save."""
    for rule in m.RULES:
        definition = m.rule_definition(rule)
        assert (definition["simple_schedule"], definition["crontab"]) == ("1 hour", "0 * * * *")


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
