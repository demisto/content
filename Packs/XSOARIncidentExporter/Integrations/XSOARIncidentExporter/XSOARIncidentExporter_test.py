import json
import pytest
import XSOARIncidentExporter
from XSOARIncidentExporter import (
    map_severity,
    parse_date_to_epoch_ms,
    build_description,
    build_raw_context,
    map_incident_to_alert,
    push_incidents_command,
    push_single_incident_command,
    sync_new_incidents_command,
    reset_sync_command,
    extract_alert_field,
    format_war_room_entry,
    map_xsiam_resolution,
    sync_close_status_command,
    sync_war_room_command,
    sync_war_room_for_incident,
    collect_synced_file_md5s,
    entry_file_md5,
    is_file_entry,
    is_syncable_entry,
    push_war_room_entry,
)


def make_file_entry(entry_id="7@300", filename="ioc-report.csv", md5="6346d5d72c39911f4fe203251478e131"):
    """A War Room attachment as XSOAR returns it: type 3, empty contents, hashes in fileMetadata."""
    return {
        "id": entry_id,
        "type": 3,
        "contents": "",
        "file": filename,
        "fileID": "e5267e5b-281e-45bc-82ee-ae911dddc2a6",
        "fileMetadata": {"md5": md5, "size": 62, "type": "text/csv"},
        "category": "attachments",
        "user": "admin",
        "created": "2026-12-14T17:13:02Z",
    }


def load_test_data(filename):
    with open(f"test_data/{filename}") as f:
        return json.load(f)


MOCK_INCIDENTS = load_test_data("search_incidents_response.json")["data"]


class TestMapSeverity:
    def test_low_severity(self):
        assert map_severity(1) == "Low"

    def test_medium_severity(self):
        assert map_severity(2) == "Medium"

    def test_high_severity(self):
        assert map_severity(3) == "High"

    def test_critical_severity(self):
        assert map_severity(4) == "Critical"

    def test_unknown_defaults_to_low(self):
        assert map_severity(99) == "Low"

    def test_elevate_low_to_medium(self):
        assert map_severity(1, elevate_low=True) == "Medium"

    def test_elevate_low_does_not_affect_medium(self):
        assert map_severity(2, elevate_low=True) == "Medium"


class TestParseDateToEpochMs:
    def test_valid_date(self):
        result = parse_date_to_epoch_ms("2026-09-01T12:00:00Z")
        assert isinstance(result, int)
        assert result > 0

    def test_none_returns_current_time(self):
        result = parse_date_to_epoch_ms(None)
        assert isinstance(result, int)
        assert result > 0

    def test_empty_string_returns_current_time(self):
        result = parse_date_to_epoch_ms("")
        assert isinstance(result, int)
        assert result > 0


class TestBuildDescription:
    def test_contains_incident_id(self):
        desc = build_description(MOCK_INCIDENTS[0])
        assert "XSOAR Incident ID: 100" in desc

    def test_contains_name(self):
        desc = build_description(MOCK_INCIDENTS[0])
        assert "Name: Test Incident 1" in desc

    def test_contains_close_reason_when_closed(self):
        desc = build_description(MOCK_INCIDENTS[1])
        assert "Close Reason: Resolved" in desc

    def test_contains_labels(self):
        desc = build_description(MOCK_INCIDENTS[0])
        assert "Brand: Manual" in desc

    @pytest.mark.parametrize(
        "status_value,expected",
        [(0, "Status: Pending"), (1, "Status: Active"), (2, "Status: Done"), (3, "Status: Archive")],
    )
    def test_status_matches_incidentstatus_enum(self, status_value, expected):
        # CommonServerPython IncidentStatus: PENDING=0, ACTIVE=1, DONE=2, ARCHIVE=3.
        desc = build_description({**MOCK_INCIDENTS[0], "status": status_value})
        assert expected in desc

    @pytest.mark.parametrize("status_value", [0, 1])
    def test_open_statuses_are_not_treated_as_closed(self, status_value):
        # sync_close_status_command resolves on "Done"/"Archive"; Pending and
        # Active must never render as either, or live incidents get auto-resolved.
        desc = build_description({**MOCK_INCIDENTS[0], "status": status_value})
        assert extract_alert_field(desc, "Status") not in ("Done", "Archive")

    @pytest.mark.parametrize("status_value", [2, 3])
    def test_closed_statuses_are_treated_as_closed(self, status_value):
        desc = build_description({**MOCK_INCIDENTS[0], "status": status_value})
        assert extract_alert_field(desc, "Status") in ("Done", "Archive")


class TestBuildRawContext:
    def test_returns_valid_json(self):
        raw = build_raw_context(MOCK_INCIDENTS[0])
        parsed = json.loads(raw)
        assert isinstance(parsed, dict)

    def test_excludes_internal_keys(self):
        incident = {**MOCK_INCIDENTS[0], "ShardID": "123", "allRead": True}
        raw = build_raw_context(incident)
        parsed = json.loads(raw)
        assert "ShardID" not in parsed
        assert "allRead" not in parsed


class TestMapIncidentToAlert:
    def test_required_fields_present(self):
        alert = map_incident_to_alert(MOCK_INCIDENTS[0])
        assert alert["product"] == "XSOAR"
        assert alert["vendor"] == "Palo Alto Networks"
        assert "event_timestamp" in alert
        assert "severity" in alert
        assert "alert_name" in alert

    def test_timestamp_offset_applied(self):
        alert_no_offset = map_incident_to_alert(MOCK_INCIDENTS[0], timestamp_offset=0)
        alert_with_offset = map_incident_to_alert(MOCK_INCIDENTS[0], timestamp_offset=60)
        assert alert_with_offset["event_timestamp"] == alert_no_offset["event_timestamp"] + 60 * 60 * 1000

    def test_elevate_low(self):
        low_incident = {**MOCK_INCIDENTS[0], "severity": 1}
        alert = map_incident_to_alert(low_incident, elevate_low=True)
        assert alert["severity"] == "Medium"

    def test_xsoar_fields_mapped(self):
        alert = map_incident_to_alert(MOCK_INCIDENTS[0])
        assert alert["xsoar_incident_id"] == "100"
        assert alert["xsoar_incident_type"] == "Unclassified"


class TestPushIncidentsCommand:
    def test_no_incidents_found(self, mocker):
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.search_incidents.return_value = []
        mock_xsiam = mocker.MagicMock()

        result = push_incidents_command(mock_xsiam, mock_xsoar, {}, None, 100)
        assert "No incidents found" in result.readable_output

    def test_pushes_incidents(self, mocker):
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.search_incidents.return_value = MOCK_INCIDENTS
        mock_xsiam = mocker.MagicMock()

        result = push_incidents_command(mock_xsiam, mock_xsoar, {}, None, 100)
        assert mock_xsiam.insert_parsed_alerts.called
        assert "2 incident(s)" in result.readable_output


class TestPushSingleIncidentCommand:
    def test_missing_incident_id(self, mocker):
        mock_xsoar = mocker.MagicMock()
        mock_xsiam = mocker.MagicMock()

        with pytest.raises(Exception, match="incident_id"):
            push_single_incident_command(mock_xsiam, mock_xsoar, {})

    def test_incident_not_found(self, mocker):
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.search_incidents.return_value = []
        mock_xsiam = mocker.MagicMock()

        with pytest.raises(Exception, match="not found"):
            push_single_incident_command(mock_xsiam, mock_xsoar, {"incident_id": "999"})

    def test_pushes_single_incident(self, mocker):
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.search_incidents.return_value = [MOCK_INCIDENTS[0]]
        mock_xsiam = mocker.MagicMock()

        result = push_single_incident_command(mock_xsiam, mock_xsoar, {"incident_id": "100"})
        assert mock_xsiam.insert_parsed_alerts.called
        assert "100" in result.readable_output


class TestSyncNewIncidentsCommand:
    def test_no_new_incidents(self, mocker):
        mocker.patch("XSOARIncidentExporter.demisto")
        from XSOARIncidentExporter import demisto as mock_demisto

        mock_demisto.getIntegrationContext.return_value = {"last_synced_id": 999}

        mock_xsoar = mocker.MagicMock()
        mock_xsoar.search_incidents.return_value = []
        mock_xsiam = mocker.MagicMock()

        result = sync_new_incidents_command(mock_xsiam, mock_xsoar, {}, None, 100)
        assert "No new incidents" in result.readable_output


class TestResetSyncCommand:
    def test_reset(self, mocker):
        mocker.patch("XSOARIncidentExporter.demisto")
        result = reset_sync_command()
        assert "reset" in result.readable_output.lower()


class TestTestModule:
    def test_ok(self, mocker):
        mock_xsoar = mocker.MagicMock()
        mock_xsiam = mocker.MagicMock()
        assert XSOARIncidentExporter.test_module(mock_xsiam, mock_xsoar) == "ok"


class TestExtractAlertField:
    def test_extracts_simple_field(self):
        desc = "XSOAR Incident ID: 123\nName: Test"
        assert extract_alert_field(desc, "XSOAR Incident ID") == "123"

    def test_returns_empty_when_missing(self):
        assert extract_alert_field("Name: Test", "Status") == ""

    def test_extracts_field_at_end(self):
        assert extract_alert_field("Status: Done", "Status") == "Done"

    def test_extracts_multiword_value(self):
        desc = "Close Reason: False Positive\nNext: field"
        assert extract_alert_field(desc, "Close Reason") == "False Positive"


class TestMapXsiamResolution:
    def test_resolved(self):
        assert map_xsiam_resolution("Resolved") == "resolved_true_positive"

    def test_false_positive(self):
        assert map_xsiam_resolution("False Positive") == "resolved_false_positive"

    def test_duplicate(self):
        assert map_xsiam_resolution("Duplicate") == "resolved_duplicate"

    def test_other(self):
        assert map_xsiam_resolution("Other") == "resolved_other"

    def test_case_insensitive(self):
        assert map_xsiam_resolution("RESOLVED") == "resolved_true_positive"

    def test_empty_maps_to_other(self):
        assert map_xsiam_resolution("") == "resolved_other"

    def test_unknown_maps_to_other(self):
        assert map_xsiam_resolution("Custom") == "resolved_other"


CLOSED_ALERT_DESC = "XSOAR Incident ID: 42\nStatus: Done\nClose Reason: Resolved\nClose Notes: Fixed the issue"

OPEN_ALERT_DESC = "XSOAR Incident ID: 43\nStatus: Active\nClose Reason: \nClose Notes: "


def _make_alert(alert_id, description, name="Test Alert"):
    return {
        "alert_id": alert_id,
        "name": name,
        "description": description,
        "events": [],
    }


class TestSyncCloseStatusCommand:
    def test_no_alerts_found(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.get_alerts.return_value = {"reply": {"alerts": [], "total_count": 0}}

        result = sync_close_status_command(mock_xsiam, {})
        assert "No open" in result.readable_output

    def test_closes_resolved_alerts(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.get_alerts.return_value = {
            "reply": {"alerts": [_make_alert(1001, CLOSED_ALERT_DESC)], "total_count": 1},
        }
        mock_xsiam.update_alerts.return_value = {"reply": True}

        result = sync_close_status_command(mock_xsiam, {})
        mock_xsiam.update_alerts.assert_called_once()
        call_args = mock_xsiam.update_alerts.call_args
        assert call_args[0][0] == [1001]
        assert call_args[0][1] == "resolved_true_positive"
        assert result.outputs["ClosedCount"] == 1

    def test_skips_open_alerts(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.get_alerts.return_value = {
            "reply": {"alerts": [_make_alert(1002, OPEN_ALERT_DESC)], "total_count": 1},
        }

        result = sync_close_status_command(mock_xsiam, {})
        mock_xsiam.update_alerts.assert_not_called()
        assert result.outputs["ClosedCount"] == 0
        assert result.outputs["SkippedCount"] == 1

    def test_mixed_alerts(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.get_alerts.return_value = {
            "reply": {
                "alerts": [
                    _make_alert(1001, CLOSED_ALERT_DESC),
                    _make_alert(1002, OPEN_ALERT_DESC),
                ],
                "total_count": 2,
            },
        }
        mock_xsiam.update_alerts.return_value = {"reply": True}

        result = sync_close_status_command(mock_xsiam, {})
        assert result.outputs["ClosedCount"] == 1
        assert result.outputs["SkippedCount"] == 1

    def test_description_from_events_fallback(self, mocker):
        mock_xsiam = mocker.MagicMock()
        alert = {
            "alert_id": 2001,
            "name": "Event Alert",
            "description": "",
            "events": [{"alert_description": CLOSED_ALERT_DESC}],
        }
        mock_xsiam.get_alerts.return_value = {
            "reply": {"alerts": [alert], "total_count": 1},
        }
        mock_xsiam.update_alerts.return_value = {"reply": True}

        result = sync_close_status_command(mock_xsiam, {})
        assert result.outputs["ClosedCount"] == 1

    def test_update_failure_recorded(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.get_alerts.return_value = {
            "reply": {"alerts": [_make_alert(1001, CLOSED_ALERT_DESC)], "total_count": 1},
        }
        mock_xsiam.update_alerts.side_effect = Exception("API error")

        result = sync_close_status_command(mock_xsiam, {})
        assert result.outputs["ClosedCount"] == 1
        assert "Failed" in result.outputs["ClosedAlerts"][0]["result"]


class TestFormatWarRoomEntry:
    def test_basic_formatting(self):
        entry = {
            "id": "42",
            "type": 1,
            "user": "admin",
            "category": "notes",
            "created": "2026-10-01T10:30:00Z",
            "contents": "test",
        }
        result = format_war_room_entry(entry)
        assert "**[XSOAR War Room]**" in result
        assert "42" in result
        assert "admin" in result
        assert "test" in result

    def test_missing_user_defaults_to_system(self):
        entry = {"id": "1", "type": 1, "user": "", "category": "", "created": "", "contents": "msg"}
        result = format_war_room_entry(entry)
        assert "system" in result

    def test_unknown_entry_type(self):
        entry = {"id": "1", "type": 99, "user": "admin", "category": "", "created": "", "contents": "msg"}
        result = format_war_room_entry(entry)
        assert "Unknown" in result


class TestSyncWarRoomForIncident:
    def test_alert_not_found(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = None
        mock_xsoar = mocker.MagicMock()

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "123")
        assert result["status"] == "alert_not_found"

    def test_missing_external_id(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": ""}
        mock_xsoar = mocker.MagicMock()

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "123")
        assert result["status"] == "missing_external_id"

    def test_syncs_entries(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsiam.get_war_room_entries.return_value = []
        mock_xsiam.insert_war_room_entry.return_value = {}

        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [
            {"id": "1", "type": 1, "user": "admin", "category": "notes", "created": "", "contents": "entry 1"},
            {"id": "2", "type": 1, "user": "admin", "category": "notes", "created": "", "contents": "entry 2"},
        ]

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "100")
        assert result["synced"] == 2
        assert result["skipped"] == 0

    def test_skips_already_synced(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsiam.get_war_room_entries.return_value = [
            {"contents": "**[XSOAR War Room]** 1 | Standard | notes | by admin | \n\nentry 1"},
        ]
        mock_xsiam.insert_war_room_entry.return_value = {}

        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [
            {"id": "1", "type": 1, "user": "admin", "category": "notes", "created": "", "contents": "entry 1"},
            {"id": "2", "type": 1, "user": "admin", "category": "notes", "created": "", "contents": "entry 2"},
        ]

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "100")
        assert result["synced"] == 1
        assert result["skipped"] == 1

    def test_empty_entries_skipped(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsiam.get_war_room_entries.return_value = []

        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [
            {"id": "1", "type": 1, "user": "admin", "category": "", "created": "", "contents": ""},
            {"id": "2", "type": 1, "user": "admin", "category": "", "created": "", "contents": "   "},
        ]

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "100")
        assert result["synced"] == 0


class TestSyncWarRoomCommand:
    def test_missing_incident_id(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsoar = mocker.MagicMock()

        with pytest.raises(Exception, match="incident_id"):
            sync_war_room_command(mock_xsiam, mock_xsoar, {})

    def test_alert_not_found_raises(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = None
        mock_xsoar = mocker.MagicMock()

        with pytest.raises(Exception, match="No XSIAM alert found"):
            sync_war_room_command(mock_xsiam, mock_xsoar, {"incident_id": "123"})

    def test_no_entries(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = []

        result = sync_war_room_command(mock_xsiam, mock_xsoar, {"incident_id": "123"})
        assert result.outputs["SyncedCount"] == 0

    def test_syncs_and_returns_summary(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsiam.get_war_room_entries.return_value = []
        mock_xsiam.insert_war_room_entry.return_value = {}

        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [
            {"id": "10", "type": 1, "user": "admin", "category": "notes", "created": "", "contents": "hello"},
        ]

        result = sync_war_room_command(mock_xsiam, mock_xsoar, {"incident_id": "100"})
        assert result.outputs["SyncedCount"] == 1
        assert result.outputs["IncidentID"] == "100"
        assert result.outputs["XSIAMAlertID"] == "alert-1"

    def test_category_filter(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsiam.get_war_room_entries.return_value = []
        mock_xsiam.insert_war_room_entry.return_value = {}

        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [
            {"id": "1", "type": 1, "user": "admin", "category": "notes", "created": "", "contents": "note entry"},
            {"id": "2", "type": 1, "user": "admin", "category": "chat", "created": "", "contents": "chat entry"},
        ]

        result = sync_war_room_command(mock_xsiam, mock_xsoar, {"incident_id": "100", "categories": "notes"})
        assert result.outputs["SyncedCount"] == 1
        assert result.outputs["FilteredEntries"] == 1

    def test_provided_xsiam_alert_id(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.get_war_room_entries.return_value = []
        mock_xsiam.insert_war_room_entry.return_value = {}

        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [
            {"id": "1", "type": 1, "user": "admin", "category": "", "created": "", "contents": "test"},
        ]

        result = sync_war_room_command(mock_xsiam, mock_xsoar, {"incident_id": "100", "xsiam_alert_id": "custom-alert-id"})
        assert result.outputs["XSIAMAlertID"] == "custom-alert-id"
        mock_xsiam.find_alert_by_xsoar_id.assert_not_called()


# Documented update_data.status enum, mirrored from
# Packs/CortexXDR/Integrations/CortexXDRIR/CortexXDRIR.yml.
XDR_ALERT_STATUS_ENUM = {
    "new",
    "under_investigation",
    "resolved_threat_handled",
    "resolved_security_testing",
    "resolved_auto",
    "resolved_known_issue",
    "resolved_duplicate",
    "resolved_other",
    "resolved_false_positive",
    "resolved_true_positive",
}


class RecordingClientMixin:
    """Captures _http_request kwargs so tests can assert on the actual wire payload."""

    def __init__(self, *args, responses=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.calls = []
        self._responses = list(responses or [])

    def _http_request(self, *args, **kwargs):
        self.calls.append(kwargs)
        if self._responses:
            return self._responses.pop(0)
        return {}


class RecordingXSIAMClient(RecordingClientMixin, XSOARIncidentExporter.XSIAMClient):
    pass


class RecordingXSOARClient(RecordingClientMixin, XSOARIncidentExporter.XSOARClient):
    pass


def make_xsiam_client(responses=None):
    return RecordingXSIAMClient(
        base_url="https://xsiam.example.com",
        api_key="key",
        api_key_id="1",
        verify=False,
        proxy=False,
        responses=responses,
    )


def make_xsoar_client(responses=None, api_key_id=""):
    return RecordingXSOARClient(
        base_url="https://xsoar.example.com",
        api_key="key",
        verify=False,
        proxy=False,
        api_key_id=api_key_id,
        responses=responses,
    )


class TestResolutionValuesAreValid:
    def test_all_mapped_values_are_in_the_xdr_enum(self):
        # Regression guard: "resolved_duplicate_alert" is not a real status and silently
        # failed every close of an incident whose reason was "Duplicate".
        for reason, status in XSOARIncidentExporter.XSIAM_RESOLUTION_MAP.items():
            assert status in XDR_ALERT_STATUS_ENUM, f"{reason!r} maps to invalid status {status!r}"

    def test_default_fallback_is_valid(self):
        assert map_xsiam_resolution("something unmapped") in XDR_ALERT_STATUS_ENUM


class TestUpdateAlertsWireFormat:
    def test_sends_update_data_wrapper(self):
        client = make_xsiam_client()
        client.update_alerts(["a1", "a2"], "resolved_true_positive", "done")

        assert len(client.calls) == 1
        call = client.calls[0]
        assert call["method"] == "POST"
        assert call["url_suffix"] == "/public_api/v1/alerts/update_alerts"
        assert call["json_data"] == {
            "request_data": {
                "alert_id_list": ["a1", "a2"],
                "update_data": {"status": "resolved_true_positive", "comment": "done"},
            }
        }
        # The pre-fix top-level format must not reappear.
        assert "resolution_status" not in call["json_data"]["request_data"]

    def test_comment_omitted_when_empty(self):
        client = make_xsiam_client()
        client.update_alerts(["a1"], "resolved_other")
        assert client.calls[0]["json_data"]["request_data"]["update_data"] == {"status": "resolved_other"}

    def test_retry_defaults_applied(self):
        # _http_request is overridden in the recording mixin, so assert on the real class.
        import inspect

        source = inspect.getsource(XSOARIncidentExporter.XSIAMClient._http_request)
        assert "status_list_to_retry" in source
        assert "429" in source


class TestWarRoomEntryWireFormat:
    def test_insert_entry_payload(self):
        client = make_xsiam_client()
        client.insert_war_room_entry("alert-1", "hello")
        call = client.calls[0]
        assert call["url_suffix"] == "/xsoar/entry"
        assert call["json_data"] == {"investigationId": "alert-1", "data": "hello"}

    def test_get_entries_sends_page_size(self):
        client = make_xsiam_client(responses=[{"entries": [{"id": "1"}]}])
        entries = client.get_war_room_entries("alert-1")
        call = client.calls[0]
        assert call["json_data"]["pageSize"] == XSOARIncidentExporter.WAR_ROOM_PAGE_SIZE
        assert entries == [{"id": "1"}]

    def test_get_entries_does_not_page(self):
        # Verified against XSOAR 8: POST /investigation/{id} ignores "page" and returns the
        # same batch for every value, so looping would duplicate entries rather than page.
        full_page = [{"id": str(i)} for i in range(XSOARIncidentExporter.WAR_ROOM_PAGE_SIZE)]
        client = make_xsiam_client(responses=[{"entries": full_page}, {"entries": full_page}])
        entries = client.get_war_room_entries("alert-1")
        assert len(client.calls) == 1, "must issue exactly one request; page is not supported"
        assert "page" not in client.calls[0]["json_data"]
        assert len(entries) == XSOARIncidentExporter.WAR_ROOM_PAGE_SIZE

    @pytest.mark.parametrize(
        "api_key_id,expected",
        [("", "/investigation/100"), ("1", "/xsoar/public/v1/investigation/100")],
    )
    def test_xsoar_path_depends_on_version(self, api_key_id, expected):
        client = make_xsoar_client(responses=[{"entries": []}], api_key_id=api_key_id)
        client.get_war_room_entries("100")
        assert client.calls[0]["url_suffix"] == expected


class TestFindAlertPaging:
    def _alert(self, xsoar_id):
        return {"description": f"XSOAR Incident ID: {xsoar_id}\nName: test", "external_id": f"ext-{xsoar_id}"}

    def test_finds_alert_beyond_first_page(self):
        page_size = XSOARIncidentExporter.ALERT_SEARCH_PAGE_SIZE
        first_page = [self._alert(i) for i in range(page_size)]
        second_page = [self._alert(999)]
        client = make_xsiam_client(
            responses=[
                {"reply": {"alerts": first_page}},
                {"reply": {"alerts": second_page}},
            ]
        )
        alert = client.find_alert_by_xsoar_id("999")
        assert alert is not None
        assert alert["external_id"] == "ext-999"
        assert [c["json_data"]["request_data"]["search_from"] for c in client.calls] == [0, page_size]

    def test_stops_on_short_page(self):
        client = make_xsiam_client(responses=[{"reply": {"alerts": [self._alert(1)]}}])
        assert client.find_alert_by_xsoar_id("424242") is None
        assert len(client.calls) == 1


class TestDedupFailureDoesNotDuplicate:
    def test_sync_for_incident_skips_push_when_dedup_read_fails(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsoar = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsoar.get_war_room_entries.return_value = [{"id": "1", "contents": "note"}]
        mock_xsiam.get_war_room_entries.side_effect = Exception("boom")

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "100")

        assert result["status"] == "dedup_read_failed"
        assert result["synced"] == 0
        mock_xsiam.insert_war_room_entry.assert_not_called()

    def test_command_raises_when_dedup_read_fails(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [{"id": "1", "contents": "note"}]
        mock_xsiam.get_war_room_entries.side_effect = Exception("boom")

        with pytest.raises(XSOARIncidentExporter.DemistoException, match="deduplicated"):
            sync_war_room_command(mock_xsiam, mock_xsoar, {"incident_id": "100", "xsiam_alert_id": "alert-1"})
        mock_xsiam.insert_war_room_entry.assert_not_called()


class TestSyncWarRoomCommandGuards:
    def test_raises_when_alert_has_no_external_id(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsoar = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": ""}

        with pytest.raises(XSOARIncidentExporter.DemistoException, match="no external_id"):
            sync_war_room_command(mock_xsiam, mock_xsoar, {"incident_id": "100"})
        mock_xsiam.insert_war_room_entry.assert_not_called()

    @pytest.mark.parametrize(
        "entries,expected_total",
        [([], 0), ([{"id": "1", "contents": "   "}], 1)],
    )
    def test_early_returns_emit_full_output_set(self, mocker, entries, expected_total):
        mock_xsiam = mocker.MagicMock()
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = entries

        result = sync_war_room_command(mock_xsiam, mock_xsoar, {"incident_id": "100", "xsiam_alert_id": "alert-1"})

        assert set(result.outputs) == {
            "IncidentID",
            "XSIAMAlertID",
            "SyncedCount",
            "SkippedCount",
            "ErrorCount",
            "TotalEntries",
            "FilteredEntries",
        }
        assert result.outputs["TotalEntries"] == expected_total
        assert result.outputs["FilteredEntries"] == 0
        assert result.outputs["XSIAMAlertID"] == "alert-1"


class TestNoInvestigationIsEmptyWarRoom:
    # Verified against XSOAR 8: 47 of 50 incidents had no investigation, and
    # POST /investigation/{id} answers 400 {"id":"noInv","title":"Could not find investigations"}.
    NO_INV_ERROR = (
        'Error in API call [400] - Bad Request {"id":"noInv","status":400,'
        '"title":"Could not find investigations","detail":"Could not find investigation"}'
    )

    def _client(self, exc):
        client = make_xsoar_client()

        def boom(*args, **kwargs):
            raise exc

        client._http_request = boom
        return client

    def test_no_investigation_returns_no_entries(self):
        client = self._client(Exception(self.NO_INV_ERROR))
        assert client.get_war_room_entries("103") == []

    def test_other_errors_still_propagate(self):
        client = self._client(Exception("Error in API call [500] - Internal Server Error"))
        with pytest.raises(Exception, match="500"):
            client.get_war_room_entries("103")

    def test_incident_without_war_room_is_not_reported_as_failure(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsoar = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsoar.get_war_room_entries.return_value = []

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "103")

        assert result["status"] == "ok"
        assert result["errors"] == 0
        mock_xsiam.insert_war_room_entry.assert_not_called()


class TestFileEntryHelpers:
    def test_identifies_file_entry(self):
        assert is_file_entry(make_file_entry()) is True

    def test_type_three_without_filename_is_not_a_file_entry(self):
        assert is_file_entry({**make_file_entry(), "file": ""}) is False

    def test_text_entry_is_not_a_file_entry(self):
        assert is_file_entry({"id": "1@300", "type": 1, "contents": "hello"}) is False

    def test_file_entry_is_syncable_despite_empty_contents(self):
        # The regression this guards: a text-only filter drops attachments entirely.
        entry = make_file_entry()
        assert entry["contents"] == ""
        assert is_syncable_entry(entry) is True

    def test_empty_text_entry_is_not_syncable(self):
        assert is_syncable_entry({"id": "2@300", "type": 1, "contents": "   "}) is False

    def test_md5_extraction(self):
        assert entry_file_md5(make_file_entry(md5="abc123")) == "abc123"

    def test_md5_missing_metadata(self):
        assert entry_file_md5({"id": "1@300", "type": 1}) == ""

    def test_collect_md5s_from_existing(self):
        existing = [make_file_entry(md5="aaa"), {"type": 1, "contents": "text"}, make_file_entry(md5="bbb")]
        assert collect_synced_file_md5s(existing) == {"aaa", "bbb"}


class TestPushWarRoomEntry:
    def test_file_entry_downloads_then_uploads(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.download_entry_file.return_value = b"col-a,col-b\n1,2\n"
        entry = make_file_entry(entry_id="7@300", filename="ioc-report.csv")

        push_war_room_entry(mock_xsiam, mock_xsoar, "alert-1", entry)

        mock_xsoar.download_entry_file.assert_called_once_with("7@300")
        mock_xsiam.upload_war_room_file.assert_called_once_with("alert-1", "ioc-report.csv", b"col-a,col-b\n1,2\n")
        mock_xsiam.insert_war_room_entry.assert_not_called()

    def test_text_entry_posts_text(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsoar = mocker.MagicMock()

        push_war_room_entry(mock_xsiam, mock_xsoar, "alert-1", {"id": "1@300", "type": 1, "contents": "note"})

        mock_xsiam.insert_war_room_entry.assert_called_once()
        mock_xsiam.upload_war_room_file.assert_not_called()
        mock_xsoar.download_entry_file.assert_not_called()


class TestFileAttachmentSync:
    def test_attachment_is_uploaded(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsiam.get_war_room_entries.return_value = []
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [make_file_entry()]
        mock_xsoar.download_entry_file.return_value = b"payload"

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "300")

        assert result["synced"] == 1
        mock_xsiam.upload_war_room_file.assert_called_once_with("alert-1", "ioc-report.csv", b"payload")

    def test_attachment_deduplicated_by_md5(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        # Same bytes already on the XSIAM side, under a different entry id and filename.
        mock_xsiam.get_war_room_entries.return_value = [make_file_entry(entry_id="x@alert-1", filename="copy.csv")]
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [make_file_entry()]

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "300")

        assert result["synced"] == 0
        assert result["skipped"] == 1
        mock_xsiam.upload_war_room_file.assert_not_called()
        mock_xsoar.download_entry_file.assert_not_called()

    def test_duplicate_attachments_in_one_run_upload_once(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsiam.get_war_room_entries.return_value = []
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [
            make_file_entry(entry_id="7@300"),
            make_file_entry(entry_id="8@300", filename="same-bytes.csv"),
        ]
        mock_xsoar.download_entry_file.return_value = b"payload"

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "300")

        assert result["synced"] == 1
        assert result["skipped"] == 1

    def test_download_failure_counts_as_error(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsiam.get_war_room_entries.return_value = []
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [make_file_entry()]
        mock_xsoar.download_entry_file.side_effect = Exception("403 forbidden")

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "300")

        assert result["errors"] == 1
        assert result["synced"] == 0
        mock_xsiam.upload_war_room_file.assert_not_called()

    def test_mixed_text_and_attachment(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.find_alert_by_xsoar_id.return_value = {"external_id": "alert-1"}
        mock_xsiam.get_war_room_entries.return_value = []
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [
            {"id": "1@300", "type": 1, "contents": "analyst note", "category": "chat"},
            make_file_entry(),
        ]
        mock_xsoar.download_entry_file.return_value = b"payload"

        result = sync_war_room_for_incident(mock_xsiam, mock_xsoar, "300")

        assert result["synced"] == 2
        assert mock_xsiam.insert_war_room_entry.call_count == 1
        assert mock_xsiam.upload_war_room_file.call_count == 1

    def test_command_path_uploads_attachment(self, mocker):
        mock_xsiam = mocker.MagicMock()
        mock_xsiam.get_war_room_entries.return_value = []
        mock_xsoar = mocker.MagicMock()
        mock_xsoar.get_war_room_entries.return_value = [make_file_entry()]
        mock_xsoar.download_entry_file.return_value = b"payload"

        result = sync_war_room_command(mock_xsiam, mock_xsoar, {"incident_id": "300", "xsiam_alert_id": "alert-1"})

        assert result.outputs["SyncedCount"] == 1
        mock_xsiam.upload_war_room_file.assert_called_once_with("alert-1", "ioc-report.csv", b"payload")

    def test_entry_type_map_labels_file(self):
        formatted = format_war_room_entry({**make_file_entry(), "contents": "see attached"})
        assert "File" in formatted
