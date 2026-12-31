import demistomock as demisto
import json
import datetime
import pytest
import requests_mock
from freezegun import freeze_time

from CiscoWebexEventCollectorV2 import (
    ADMIN_AUDIT_EVENTS,
    COMPLIANCE_EVENTS,
    SECURITY_AUDIT_EVENTS,
    Client,
    add_fields_to_events,
    date_time_to_iso_format,
    fetch_events,
    get_events_command,
    get_events_with_pagination,
    increase_datetime_for_next_fetch,
    test_module as run_test_module,
)

BASE_URL = "https://url.com/"
ALL_EVENT_TYPES = [ADMIN_AUDIT_EVENTS, SECURITY_AUDIT_EVENTS, COMPLIANCE_EVENTS]
TYPE_TO_PATH = {
    ADMIN_AUDIT_EVENTS: "adminAudit/events",
    SECURITY_AUDIT_EVENTS: "admin/securityAudit/events",
    COMPLIANCE_EVENTS: "events",
}
TYPE_TO_FILE = {
    ADMIN_AUDIT_EVENTS: "admin_audits",
    SECURITY_AUDIT_EVENTS: "security_audits",
    COMPLIANCE_EVENTS: "events",
}


def util_load_text(path: str) -> str:
    with open(path) as f:
        return f.read()


def util_load_json(path: str) -> dict:
    return json.loads(util_load_text(path))


@pytest.fixture(autouse=True)
def quiet_ucp_lookup(mocker):
    """On a 401/403, CommonServerPython looks up the UCP profile and logs to stdout when no connector metadata exists."""
    mocker.patch.object(demisto, "error")


@pytest.fixture
def client() -> Client:
    return Client(base_url=BASE_URL, verify=False, proxy=False, org_id="1")


@freeze_time("2023-12-20 13:40:00 UTC")
def test_date_time_to_iso_format():
    """
    Given a frozen datetime, when formatting it, then an ISO string with milliseconds and Z is returned.
    """
    assert date_time_to_iso_format(datetime.datetime.utcnow()) == "2023-12-20T13:40:00.000Z"


def test_add_fields_to_events():
    """
    Given events of one type, when adding fields, then `_time` equals `created` and `source_log_type` is set.
    """
    events = util_load_json("test_data/admin_audits.json")["items"]
    add_fields_to_events(events, ADMIN_AUDIT_EVENTS)
    assert events[0]["_time"] == events[0]["created"]
    assert events[0]["source_log_type"] == ADMIN_AUDIT_EVENTS


@pytest.mark.parametrize(
    "latest_datetime_previous_fetch, expected_datetime",
    [
        ("2023-12-04T07:40:06.680Z", "2023-12-04T07:40:06.691Z"),
        ("2023-12-04T07:40:06.695Z", "2023-12-04T07:40:06.696Z"),
    ],
)
def test_increase_datetime_for_next_fetch(latest_datetime_previous_fetch, expected_datetime):
    """
    Given events and the previous checkpoint, when computing the next checkpoint,
    then the later of the two plus one millisecond is returned.
    """
    events = util_load_json("test_data/events.json")["items"]
    assert increase_datetime_for_next_fetch(events, latest_datetime_previous_fetch) == expected_datetime


@pytest.mark.parametrize("event_type", ALL_EVENT_TYPES)
def test_get_events_command(client, event_type):
    """
    Given each event type, when running the get events command, then events are returned and titled by type.
    """
    with requests_mock.Mocker() as m:
        m.get(f"{BASE_URL}{TYPE_TO_PATH[event_type]}", text=util_load_text(f"test_data/{TYPE_TO_FILE[event_type]}.json"))
        command_results, events = get_events_command(client, event_type, {})

    assert events
    assert all(event["source_log_type"] == event_type for event in events)
    assert event_type in command_results.readable_output


def test_get_events_sends_org_id_only_for_audit_types(client):
    """
    Given the admin audit and compliance event types, when querying, then only the audit request carries orgId.
    """
    with requests_mock.Mocker() as m:
        m.get(f"{BASE_URL}adminAudit/events", text=util_load_text("test_data/no_events.json"))
        m.get(f"{BASE_URL}events", text=util_load_text("test_data/no_events.json"))
        client.get_events(ADMIN_AUDIT_EVENTS, "2023-12-13T13:40:00.000Z", 1)
        client.get_events(COMPLIANCE_EVENTS, "2023-12-13T13:40:00.000Z", 1)

    assert m.request_history[0].qs["orgid"] == ["1"]
    assert "orgid" not in m.request_history[1].qs


def test_test_module_all_pass(client):
    """
    Given all selected event types succeed, when running test-module, then "ok" is returned.
    """
    with requests_mock.Mocker() as m:
        for path in TYPE_TO_PATH.values():
            m.get(f"{BASE_URL}{path}", text=util_load_text("test_data/no_events.json"))
        assert run_test_module(client, ALL_EVENT_TYPES) == "ok"


def test_test_module_reports_each_failure(client):
    """
    Given a missing compliance scope (403), no Pro Pack (403 on security audits) and a working admin audit,
    when running test-module, then one error lists a specific message per failed type and omits the working one.
    """
    with requests_mock.Mocker() as m:
        m.get(f"{BASE_URL}adminAudit/events", text=util_load_text("test_data/no_events.json"))
        m.get(f"{BASE_URL}admin/securityAudit/events", status_code=403, json={})
        m.get(f"{BASE_URL}events", status_code=403, json={})
        with pytest.raises(Exception) as error:
            run_test_module(client, ALL_EVENT_TYPES)

    message = str(error.value)
    assert "Webex Pro Pack license" in message
    assert "lacks the spark-compliance:events_read scope" in message
    assert ADMIN_AUDIT_EVENTS not in message


def test_test_module_unauthorized(client):
    """
    Given an expired or missing authorization (401), when running test-module, then the re-authorize message is shown.
    """
    with requests_mock.Mocker() as m:
        m.get(f"{BASE_URL}events", status_code=401, json={})
        with pytest.raises(Exception, match="Re-authorize"):
            run_test_module(client, [COMPLIANCE_EVENTS])


def test_test_module_only_checks_selected_types(client):
    """
    Given only Events is selected and security audits would fail, when running test-module, then it passes.
    """
    with requests_mock.Mocker() as m:
        m.get(f"{BASE_URL}admin/securityAudit/events", status_code=403, json={})
        m.get(f"{BASE_URL}events", text=util_load_text("test_data/no_events.json"))
        assert run_test_module(client, [COMPLIANCE_EVENTS]) == "ok"


@freeze_time("2023-12-20 13:40:00 UTC")
def test_fetch_events_with_pagination(client):
    """
    Given all event types and an empty last run, when fetching twice,
    then the first fetch returns events and stores next links, and the second follows them and clears them.
    """
    with requests_mock.Mocker() as m:
        for event_type, path in TYPE_TO_PATH.items():
            m.get(
                f"{BASE_URL}{path}",
                text=util_load_text(f"test_data/{TYPE_TO_FILE[event_type]}.json"),
                headers={"Link": f'<{BASE_URL}{path}?nexturl=true>; rel="next"'},
            )
        events, next_run = fetch_events(client, {}, 1, ALL_EVENT_TYPES)

    assert events
    assert next_run == {
        "admin_audits": {"next_url": f"{BASE_URL}adminAudit/events?nexturl=true", "since_datetime": "2023-12-20T09:33:26.409Z"},
        "security_audits": {
            "next_url": f"{BASE_URL}admin/securityAudit/events?nexturl=true",
            "since_datetime": "2023-12-19T07:01:26.487Z",
        },
        "compliance_officer_events": {"next_url": f"{BASE_URL}events?nexturl=true", "since_datetime": "2023-12-13T13:40:00.001Z"},
    }

    with requests_mock.Mocker() as m:
        for path in TYPE_TO_PATH.values():
            m.get(f"{BASE_URL}{path}?nexturl=true", text=util_load_text("test_data/no_events.json"))
        events, next_run = fetch_events(client, next_run, 1, ALL_EVENT_TYPES)

    assert events == []
    assert all(type_run["next_url"] == "" for type_run in next_run.values())


@freeze_time("2023-12-20 13:40:00 UTC")
def test_fetch_events_isolates_failures(client, mocker):
    """
    Given compliance events fail with 403, when fetching admin audits and compliance events,
    then admin audit events are still returned and the failed type keeps its original checkpoint.
    """
    error_log = mocker.patch("CiscoWebexEventCollectorV2.demisto.error")
    last_run = {"compliance_officer_events": {"since_datetime": "2023-12-13T13:40:00.000Z", "next_url": ""}}
    with requests_mock.Mocker() as m:
        m.get(f"{BASE_URL}adminAudit/events", text=util_load_text("test_data/admin_audits.json"))
        m.get(f"{BASE_URL}events", status_code=403, json={})
        events, next_run = fetch_events(client, last_run, 10, [ADMIN_AUDIT_EVENTS, COMPLIANCE_EVENTS])

    assert events
    assert all(event["source_log_type"] == ADMIN_AUDIT_EVENTS for event in events)
    assert next_run["compliance_officer_events"] == {"since_datetime": "2023-12-13T13:40:00.000Z", "next_url": ""}
    assert "security_audits" not in next_run
    error_log.assert_called_once()


def test_test_module_authorization_incomplete(client, mocker):
    """
    Given the connector has no authorized token yet (UcpException), when running test-module,
    then the PRD "Authorization incomplete" message is shown.
    """
    from CommonServerPython import UcpException

    mocker.patch.object(client, "_http_request", side_effect=UcpException())
    with pytest.raises(Exception, match="Authorization incomplete. Select Authorize"):
        run_test_module(client, [COMPLIANCE_EVENTS])


def test_client_uses_log_collection_profile(client):
    """
    Given the connector also has an automation profile, when resolving the UCP capability, then log-collection is used.
    """
    assert client._resolve_ucp_capability() == ("log-collection", None)


@pytest.fixture
def client_without_org() -> Client:
    return Client(base_url=BASE_URL, verify=False, proxy=False, org_id="")


@freeze_time("2023-12-20 13:40:00 UTC")
def test_fetch_events_without_org_id_skips_audit_types(client_without_org):
    """
    Given no Organization ID and all event types selected, when fetching,
    then only Events are collected and no audit request is sent.
    """
    with requests_mock.Mocker() as m:
        m.get(f"{BASE_URL}events", text=util_load_text("test_data/events.json"))
        events, next_run = fetch_events(client_without_org, {}, 10, ALL_EVENT_TYPES)

    assert events
    assert all(event["source_log_type"] == COMPLIANCE_EVENTS for event in events)
    assert list(next_run) == ["compliance_officer_events"]
    assert all("audit" not in request.url.lower() for request in m.request_history)


def test_test_module_without_org_id_with_audit_types(client_without_org):
    """
    Given no Organization ID and all event types selected, when running test-module, then it asks for the org ID.
    """
    with pytest.raises(Exception, match="Organization ID is required"):
        run_test_module(client_without_org, ALL_EVENT_TYPES)


def test_test_module_without_org_id_events_only(client_without_org):
    """
    Given no Organization ID and only Events selected, when running test-module, then it passes.
    """
    with requests_mock.Mocker() as m:
        m.get(f"{BASE_URL}events", text=util_load_text("test_data/no_events.json"))
        assert run_test_module(client_without_org, [COMPLIANCE_EVENTS]) == "ok"


def test_test_module_without_org_id_only_audit_types(client_without_org):
    """
    Given no Organization ID and only audit event types selected, when running test-module, then it asks for the org ID.
    """
    with pytest.raises(Exception, match="Organization ID is required"):
        run_test_module(client_without_org, [ADMIN_AUDIT_EVENTS, SECURITY_AUDIT_EVENTS])


def test_get_audit_events_command_without_org_id(client_without_org):
    """
    Given no Organization ID, when running the admin audit events command, then it asks for the org ID.
    """
    with pytest.raises(Exception, match="Organization ID is required"):
        get_events_command(client_without_org, ADMIN_AUDIT_EVENTS, {})


def test_test_module_includes_webex_message(client):
    """
    Given a 403 with a Webex error body, when running test-module, then Webex's message and tracking ID are shown.
    """
    with requests_mock.Mocker() as m:
        m.get(
            f"{BASE_URL}adminAudit/events", status_code=403, json={"message": "Not authorized for this org", "trackingId": "T1"}
        )
        with pytest.raises(Exception, match=r"\(Webex: Not authorized for this org, tracking ID T1\)"):
            run_test_module(client, [ADMIN_AUDIT_EVENTS])


def test_test_module_logs_diagnostics(client, mocker):
    """
    Given a 403, when running test-module, then the request URL and tracking ID are logged, but no token, headers or body.
    """
    debug = mocker.patch.object(demisto, "debug")
    with requests_mock.Mocker() as m:
        m.get(
            f"{BASE_URL}adminAudit/events",
            status_code=403,
            json={"message": "Forbidden"},
            headers={"trackingid": "T1"},
        )
        with pytest.raises(Exception):
            run_test_module(client, [ADMIN_AUDIT_EVENTS])
    logged = " ".join(str(call.args[0]) for call in debug.call_args_list)
    assert "[CiscoWebex] Admin Audit Events: GET" in logged
    assert "adminAudit/events" in logged
    assert "trackingid=T1" in logged
    assert "Forbidden" not in logged


def test_pagination_stops_on_empty_page(client):
    """
    Given a "next" link that keeps returning empty pages, when paginating, then it stops and clears the next URL.
    """
    next_url = f"{BASE_URL}adminAudit/events?page=2"
    with requests_mock.Mocker() as m:
        m.get(
            f"{BASE_URL}adminAudit/events",
            json={"items": [{"created": "2023-12-20T13:40:00.000Z"}]},
            headers={"Link": f'<{next_url}>; rel="next"'},
        )
        m.get(next_url, json={"items": []}, headers={"Link": f'<{next_url}>; rel="next"'})
        events, returned_next_url = get_events_with_pagination(client, ADMIN_AUDIT_EVENTS, "2023-12-20T00:00:00.000Z", 500)
    assert len(events) == 1
    assert returned_next_url == ""


def test_fetch_events_raises_when_all_types_fail(client):
    """
    Given every selected event type returns 401, when fetching, then it raises instead of reporting zero events.
    """
    with requests_mock.Mocker() as m:
        for path in TYPE_TO_PATH.values():
            m.get(f"{BASE_URL}{path}", status_code=401, json={})
        with pytest.raises(Exception, match="Expired refresh token"):
            fetch_events(client, {}, 10, ALL_EVENT_TYPES)


@freeze_time("2023-12-20 13:40:00 UTC")
def test_fetch_events_restarts_when_next_url_rejected(client):
    """
    Given Webex rejects the saved next URL with 400, when fetching, then it restarts from the checkpoint once.
    """
    saved_next_url = f"{BASE_URL}events?cursor=expired"
    last_run = {"compliance_officer_events": {"since_datetime": "2023-12-13T13:40:00.000Z", "next_url": saved_next_url}}
    with requests_mock.Mocker() as m:
        m.get(saved_next_url, status_code=400, json={})
        m.get(f"{BASE_URL}events", text=util_load_text("test_data/events.json"))
        events, next_run = fetch_events(client, last_run, 10, [COMPLIANCE_EVENTS])

    assert events
    assert next_run["compliance_officer_events"]["next_url"] == ""


def test_pagination_does_not_exceed_limit(client):
    """
    Given a limit of 300 and admin audit pages of 200, when paginating, then it returns one page and keeps the next URL.
    """
    next_url = f"{BASE_URL}adminAudit/events?page=2"
    page = {"items": [{"created": "2023-12-20T13:40:00.000Z"}] * 200}
    with requests_mock.Mocker() as m:
        m.get(f"{BASE_URL}adminAudit/events", json=page, headers={"Link": f'<{next_url}>; rel="next"'})
        m.get(next_url, json=page)
        client_events, returned_next_url = get_events_with_pagination(client, ADMIN_AUDIT_EVENTS, "2023-12-20T00:00:00.000Z", 300)
    assert len(client_events) == 200
    assert returned_next_url == next_url
