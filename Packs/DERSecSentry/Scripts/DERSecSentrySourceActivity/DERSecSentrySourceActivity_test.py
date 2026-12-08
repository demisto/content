from datetime import datetime, UTC

import demistomock as demisto
import pytest

from DERSecSentrySourceActivity import (
    build_query,
    field_value,
    severity_number,
    source_activity,
    summarize,
)

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def issue(issue_id, device, severity=2, site="Plant 7", protocol="DNP3", source="192.0.2.10"):
    return {
        "id": issue_id,
        "severity": severity,
        "CustomFields": {
            "dersecsentrysourceip": source,
            "dersecsentrydeviceid": device,
            "dersecsentrysite": site,
            "dersecsentryprotocol": protocol,
        },
    }


def mock_platform(mocker, found, set_result=None):
    """Mock the issue search and the severity update. Return the executeCommand mock."""

    def execute(command, args):
        if command == "getIncidents":
            return [{"Type": 1, "Contents": {"data": found, "total": len(found)}}]
        if command == "setIncident":
            return set_result or [{"Type": 1, "Contents": "done"}]
        raise AssertionError(f"unexpected command {command}")

    return mocker.patch.object(demisto, "executeCommand", side_effect=execute)


def test_build_query_filters_on_type_and_source_address():
    assert build_query("192.0.2.10") == 'type:"DERSec Sentry Alert" and dersecsentrysourceip:"192.0.2.10"'


def test_build_query_escapes_quotes():
    assert build_query('a"b') == 'type:"DERSec Sentry Alert" and dersecsentrysourceip:"a\\"b"'


@pytest.mark.parametrize(
    "value, expected",
    [(3, 3.0), (0.5, 0.5), ("High", 3), ("informational", 0.5), ("2", 2.0), ("", 0.0), (None, 0.0), (True, 0.0)],
)
def test_severity_number_reads_numbers_and_names(value, expected):
    assert severity_number(value) == expected


def test_field_value_prefers_custom_fields_and_skips_placeholders():
    assert field_value({"CustomFields": {"localip": "null"}, "localip": "192.0.2.20"}, "localip") == "192.0.2.20"
    assert field_value({"CustomFields": {"localip": ["192.0.2.46"]}}, "localip") == "192.0.2.46"
    assert field_value({}, "localip") == ""


def test_summarize_counts_current_issue_once_and_skips_low_severity():
    current = issue("1", "inv-1")
    found = [current, issue("2", "inv-2"), issue("3", "inv-2", severity=1), issue("4", "bess-1", protocol="Modbus")]
    summary = summarize(found, current, 2)
    assert summary["Detections"] == 3
    assert summary["Devices"] == ["bess-1", "inv-1", "inv-2"]
    assert summary["Protocols"] == ["DNP3", "Modbus"]
    assert summary["IssueIDs"] == ["1", "2", "4"]


def test_source_activity_reads_every_page_of_matching_issues(mocker):
    mocker.patch("DERSecSentrySourceActivity.SEARCH_SIZE", 2)
    pages = [[issue("2", "inv-1"), issue("3", "inv-1")], [issue("4", "inv-1"), issue("5", "inv-1")], [issue("6", "bess-1")]]

    def execute(command, args):
        if command == "getIncidents":
            return [{"Type": 1, "Contents": {"data": pages[args["page"]], "total": 5}}]
        return [{"Type": 1, "Contents": "done"}]

    execute_mock = mocker.patch.object(demisto, "executeCommand", side_effect=execute)
    result = source_activity({}, issue("1", "inv-1"), now=NOW)
    pages_read = [call.args[1]["page"] for call in execute_mock.call_args_list if call.args[0] == "getIncidents"]
    assert pages_read == [0, 1, 2]
    assert result.outputs["Detections"] == 6
    assert result.outputs["Devices"] == ["bess-1", "inv-1"]
    assert result.outputs["ThresholdMet"] is True


def test_source_activity_does_not_count_the_current_issue_for_another_source_address(mocker):
    current = issue("1", "bess-1", source="192.0.2.99")
    mock_platform(mocker, [issue(str(n), "inv-1") for n in range(2, 6)])
    result = source_activity({"source_ip": "192.0.2.10"}, current, now=NOW)
    assert result.outputs["Detections"] == 4
    assert result.outputs["Devices"] == ["inv-1"]
    assert result.outputs["ThresholdMet"] is False
    assert result.outputs["SeverityRaised"] is False


def test_source_activity_counts_the_current_issue_when_source_ip_matches_it(mocker):
    current = issue("1", "bess-1")
    mock_platform(mocker, [issue(str(n), "inv-1") for n in range(2, 6)])
    result = source_activity({"source_ip": "192.0.2.10"}, current, now=NOW)
    assert result.outputs["Detections"] == 5
    assert result.outputs["ThresholdMet"] is True


def test_summarize_counts_an_unindexed_current_issue():
    summary = summarize([], {"severity": 3, "CustomFields": {"dersecsentrydeviceid": "inv-1"}}, 2)
    assert summary["Detections"] == 1
    assert summary["IssueIDs"] == []


def test_source_activity_raises_issue_when_thresholds_are_met(mocker):
    current = issue("1", "inv-1")
    found = [current] + [issue(str(n), f"inv-{n % 3}") for n in range(2, 7)]
    execute = mock_platform(mocker, found)
    result = source_activity({}, current, now=NOW)
    assert result.outputs["ThresholdMet"] is True
    assert result.outputs["SeverityRaised"] is True
    assert result.outputs["Detections"] == 6
    search_args = execute.call_args_list[0].args[1]
    assert search_args["fromdate"] == "2026-12-06T11:00:00Z"
    assert search_args["todate"] == "2026-12-06T12:00:00Z"
    assert 'dersecsentrysourceip:"192.0.2.10"' in search_args["query"]
    assert execute.call_args_list[1].args == ("setIncident", {"severity": 3})
    assert "raised from Medium to High" in result.readable_output


def test_source_activity_does_not_raise_when_one_device_is_targeted(mocker):
    current = issue("1", "inv-1")
    execute = mock_platform(mocker, [issue(str(n), "inv-1") for n in range(1, 8)])
    result = source_activity({}, current, now=NOW)
    assert result.outputs["ThresholdMet"] is False
    assert result.outputs["SeverityRaised"] is False
    assert all(call.args[0] != "setIncident" for call in execute.call_args_list)
    assert "below the thresholds" in result.readable_output


def test_source_activity_does_not_lower_or_repeat_a_high_issue(mocker):
    current = issue("1", "inv-1", severity=4)
    execute = mock_platform(mocker, [current] + [issue(str(n), f"inv-{n}") for n in range(2, 7)])
    result = source_activity({}, current, now=NOW)
    assert result.outputs["ThresholdMet"] is True
    assert result.outputs["SeverityRaised"] is False
    assert all(call.args[0] != "setIncident" for call in execute.call_args_list)


def test_source_activity_leaves_severity_when_raise_is_off(mocker):
    current = issue("1", "inv-1")
    execute = mock_platform(mocker, [current] + [issue(str(n), f"inv-{n}") for n in range(2, 7)])
    result = source_activity({"raise_severity": "false"}, current, now=NOW)
    assert result.outputs["ThresholdMet"] is True
    assert result.outputs["SeverityRaised"] is False
    assert all(call.args[0] != "setIncident" for call in execute.call_args_list)


def test_source_activity_uses_arguments_for_thresholds_and_window(mocker):
    current = issue("1", "inv-1", severity=1)
    execute = mock_platform(mocker, [current, issue("2", "inv-2", severity=1)])
    result = source_activity(
        {"window_minutes": "15", "min_detections": "2", "min_devices": "2", "min_severity": "Low"}, current, now=NOW
    )
    assert result.outputs["ThresholdMet"] is True
    assert result.outputs["WindowMinutes"] == 15
    assert execute.call_args_list[0].args[1]["fromdate"] == "2026-12-06T11:45:00Z"


def test_source_activity_reads_localip_when_the_custom_field_is_empty(mocker):
    current = {"id": "1", "severity": 2, "localip": "198.51.100.7", "CustomFields": {}}
    execute = mock_platform(mocker, [])
    result = source_activity({}, current, now=NOW)
    assert result.outputs["SourceIP"] == "198.51.100.7"
    assert 'dersecsentrysourceip:"198.51.100.7"' in execute.call_args_list[0].args[1]["query"]


def test_source_activity_skips_an_issue_without_a_source_address(mocker):
    execute = mocker.patch.object(demisto, "executeCommand")
    result = source_activity({}, {"id": "1", "severity": 2, "CustomFields": {}}, now=NOW)
    assert result.outputs is None
    assert "skipped" in result.readable_output
    execute.assert_not_called()


def test_source_activity_reports_a_failed_search(mocker):
    mocker.patch.object(demisto, "executeCommand", return_value=[{"Type": 4, "Contents": "search unavailable"}])
    with pytest.raises(Exception, match="The issue search failed: search unavailable"):
        source_activity({}, issue("1", "inv-1"), now=NOW)


def test_source_activity_keeps_going_when_the_severity_update_fails(mocker):
    current = issue("1", "inv-1")
    mock_platform(
        mocker,
        [current] + [issue(str(n), f"inv-{n}") for n in range(2, 7)],
        set_result=[{"Type": 4, "Contents": "not permitted"}],
    )
    result = source_activity({}, current, now=NOW)
    assert result.outputs["ThresholdMet"] is True
    assert result.outputs["SeverityRaised"] is False


def test_source_activity_ends_the_window_at_the_issue_creation_time(mocker):
    """A re-run on an older issue searches the window before that issue, not the window before now."""
    current = issue("10", "inv-1") | {"created": "2026-12-06T08:30:00.152Z"}
    execute = mock_platform(mocker, [])

    result = source_activity({"raise_severity": "false"}, current, now=NOW)

    search_args = execute.call_args_list[0].args[1]
    assert search_args["fromdate"] == "2026-12-06T07:30:00Z"
    assert search_args["todate"] == "2026-12-06T08:30:00Z"
    assert "in the 60 minutes before this issue" in result.readable_output


@pytest.mark.parametrize("created", ["0001-01-01T00:00:00Z", "not a time", "2026-12-07T12:00:00Z"])
def test_source_activity_ends_the_window_now_for_a_missing_or_future_creation_time(mocker, created):
    current = issue("10", "inv-1") | {"created": created}
    execute = mock_platform(mocker, [])

    source_activity({"raise_severity": "false"}, current, now=NOW)

    assert execute.call_args_list[0].args[1]["todate"] == "2026-12-06T12:00:00Z"
