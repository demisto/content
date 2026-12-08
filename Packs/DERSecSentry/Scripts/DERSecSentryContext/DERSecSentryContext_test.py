import demistomock as demisto
import pytest

from DERSecSentryContext import (
    build_outputs,
    build_summary,
    collect_context,
    field_updates,
    issue_description,
    parse_description,
    set_fields,
)

SENTRY_DESCRIPTION = (
    "Write outside the permitted range [sentry alert id=4711; source port=50211; site=Plant 7; "
    "sentry=edge-01; protocol=SunSpec Modbus; device=inv-12; device name=Inverter 12; "
    "device type=PV Inverter; category=Policy; signature=9100042; rule group=Power limits; "
    "action=alert; mitre=T0836 - Modify Parameter]"
)


def test_parse_description_splits_message_and_context():
    message, pairs = parse_description(SENTRY_DESCRIPTION)
    assert message == "Write outside the permitted range"
    assert pairs["sentry alert id"] == "4711"
    assert pairs["site"] == "Plant 7"
    assert pairs["device type"] == "PV Inverter"
    assert pairs["mitre"] == "T0836 - Modify Parameter"


def test_parse_description_keeps_brackets_inside_a_value():
    description = 'Unauthorized command [sentry severity=Informational; source ip=2001:db8::10; mitre=["T0855"]]'
    message, pairs = parse_description(description)
    assert message == "Unauthorized command"
    assert pairs["source ip"] == "2001:db8::10"
    assert pairs["mitre"] == '["T0855"]'


def test_parse_description_keeps_semicolons_inside_a_value():
    _, pairs = parse_description("Alert [site=North; East yard; protocol=DNP3]")
    assert pairs["site"] == "North; East yard"
    assert pairs["protocol"] == "DNP3"


def test_parse_description_without_context_returns_the_whole_text():
    assert parse_description("Plain message [not a context block]") == ("Plain message [not a context block]", {})
    assert parse_description("") == ("", {})


def test_parse_description_drops_placeholder_values():
    _, pairs = parse_description("Alert [site=null; protocol=; device=inv-1]")
    assert pairs == {"device": "inv-1"}


def test_collect_context_prefers_custom_fields_over_description():
    issue = {"CustomFields": {"dersecsentrysite": "Plant 9"}, "severity": 3}
    context = collect_context(issue, SENTRY_DESCRIPTION)
    assert context["dersecsentrysite"] == "Plant 9"
    assert context["dersecsentryprotocol"] == "SunSpec Modbus"
    assert context["dersecsentrysourceport"] == 50211
    assert context["dersecsentryseverity"] == "High"
    assert context["message"] == "Write outside the permitted range"


def test_collect_context_reads_source_ip_from_platform_field():
    issue = {"sourceip": "192.0.2.10", "CustomFields": {"destinationip": ["192.0.2.20"]}}
    context = collect_context(issue, "Alert [protocol=DNP3]")
    assert context["dersecsentrysourceip"] == "192.0.2.10"
    assert context["dersecsentrydestinationip"] == "192.0.2.20"


def test_collect_context_reads_xsiam_local_and_remote_ip():
    issue = {"localip": ["192.0.2.10"], "remoteip": ["192.0.2.20"]}
    context = collect_context(issue, "Alert [protocol=DNP3]")
    assert context["dersecsentrysourceip"] == "192.0.2.10"
    assert context["dersecsentrydestinationip"] == "192.0.2.20"


def test_collect_context_drops_invalid_ports():
    context = collect_context({}, "Alert [source port=99999; destination port=abc]")
    assert "dersecsentrysourceport" not in context
    assert "dersecsentrydestinationport" not in context


def test_collect_context_keeps_informational_severity_from_description():
    context = collect_context({"severity": 1}, "Alert [sentry severity=Informational]")
    assert context["dersecsentryseverity"] == "Informational"


def test_field_updates_fill_only_empty_fields():
    issue = {"CustomFields": {"dersecsentrysite": "Plant 9", "dersecsentryprotocol": ""}}
    updates = field_updates(issue, collect_context(issue, SENTRY_DESCRIPTION))
    assert "dersecsentrysite" not in updates
    assert updates["dersecsentryprotocol"] == "SunSpec Modbus"
    assert "message" not in updates


def test_issue_description_reads_details_then_description():
    assert issue_description({"details": "from details", "description": "other"}) == "from details"
    assert issue_description({"description": "from description"}) == "from description"
    assert issue_description({"details": "x"}, override="from argument") == "from argument"


def test_build_outputs_uses_context_keys():
    outputs = build_outputs(collect_context({}, SENTRY_DESCRIPTION))
    assert outputs["AlertID"] == "4711"
    assert outputs["DeviceType"] == "PV Inverter"
    assert outputs["MITRE"] == "T0836 - Modify Parameter"
    assert outputs["Message"] == "Write outside the permitted range"


def test_build_summary_lists_only_values_that_are_set():
    summary = build_summary(collect_context({"sourceip": "192.0.2.10"}, SENTRY_DESCRIPTION))
    assert "DERSec Sentry context" in summary
    assert "Plant 7" in summary
    assert "192.0.2.10:50211" in summary
    assert "Impact" not in summary


@pytest.mark.parametrize(
    "xsiam, failing, expected_calls",
    [
        (False, set(), ["setIncident"]),
        (True, set(), ["setAlert"]),
        (True, {"setAlert"}, ["setAlert", "setIssue"]),
    ],
)
def test_set_fields_uses_the_platform_command(mocker, xsiam, failing, expected_calls):
    import DERSecSentryContext

    mocker.patch.object(DERSecSentryContext, "is_xsiam", return_value=xsiam)
    mocker.patch.object(DERSecSentryContext, "is_platform", return_value=False)
    calls = []

    def execute(command, args):
        calls.append(command)
        if command in failing:
            return [{"Type": 4, "Contents": "Unsupported Command"}]
        return [{"Type": 1, "Contents": "done"}]

    mocker.patch.object(demisto, "executeCommand", side_effect=execute)
    set_fields({"dersecsentrysite": "Plant 7"})
    assert calls == expected_calls


def test_set_fields_does_nothing_without_updates(mocker):
    execute = mocker.patch.object(demisto, "executeCommand")
    set_fields({})
    execute.assert_not_called()
