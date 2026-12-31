import pytest
import requests
from freezegun import freeze_time

import AsanaEventCollectorStandardConnector
from AsanaEventCollectorStandardConnector import (
    Client,
    add_fields_to_events,
    explain_error,
    fetch_events,
    EventSendError,
    fetch_workspace_events,
    get_calls_per_workspace,
    get_events_command,
    get_max_events_per_fetch,
    order_workspaces,
    parse_workspace_gids,
    normalize_server_url,
    remove_ingested_events,
    resolve_workspaces,
    test_module as run_test_module,
    update_checkpoint,
)
from CommonServerPython import DemistoException

BASE_URL = "https://app.asana.com/api/1.0"
FROZEN_NOW = "2026-12-15T10:00:00Z"
FIRST_FETCH_START_ASANA = "2026-12-15T09:00:00.000Z"  # FROZEN_NOW minus the 1-hour first-fetch lookback


def audit_url(workspace_gid: str) -> str:
    return f"{BASE_URL}/workspaces/{workspace_gid}/audit_log_events"


def make_event(gid: str, created_at: str, event_type: str = "user_login_succeeded") -> dict:
    return {
        "gid": gid,
        "created_at": created_at,
        "event_type": event_type,
        "event_category": "logins",
        "actor": {"actor_type": "user", "gid": "1111", "name": "Jane Doe", "email": "jane@example.com"},
        "resource": {"resource_type": "user", "gid": "1111", "name": "Jane Doe"},
        "context": {"context_type": "web", "client_ip_address": "1.1.1.1"},
    }


def page(events: list[dict], offset: str | None = None) -> dict:
    next_page = {"offset": offset, "path": "/x", "uri": "https://app.asana.com/x"} if offset else None
    return {"data": events, "next_page": next_page}


@pytest.fixture
def client() -> Client:
    return Client(server_url="https://app.asana.com")


@pytest.fixture
def mock_send(mocker):
    return mocker.patch.object(AsanaEventCollectorStandardConnector, "send_events_to_xsiam")


@pytest.fixture
def mock_set_last_run(mocker):
    return mocker.patch.object(AsanaEventCollectorStandardConnector.demisto, "setLastRun")


# ---------- HELPERS ----------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, []),
        ("", []),
        ("123", ["123"]),
        (" 1 , 2 ", ["1", "2"]),
        ("[123]", ["123"]),  # argToList parses JSON, which gives an integer
        ("1,2,", ["1", "2"]),  # an empty value is dropped
        ("1,1", ["1"]),  # a duplicate is dropped
        (["1", 2], ["1", "2"]),
    ],
)
def test_parse_workspace_gids(value, expected):
    assert parse_workspace_gids(value) == expected


@pytest.mark.parametrize("value", ["../users?x=", "abc", "12/34", "1,x"])
def test_parse_workspace_gids_rejects_non_numeric(value):
    with pytest.raises(DemistoException, match="Invalid workspace GID"):
        parse_workspace_gids(value)


@pytest.mark.parametrize(
    ("server_url", "expected"),
    [
        (None, "https://app.asana.com"),
        ("", "https://app.asana.com"),
        ("https://app.asana.com/", "https://app.asana.com"),
        ("https://app.asana.com/api/1.0", "https://app.asana.com"),
        ("https://app.asana.com/api/1.0/", "https://app.asana.com"),
        (" https://asana.internal.example.com ", "https://asana.internal.example.com"),
    ],
)
def test_normalize_server_url(server_url, expected):
    assert normalize_server_url(server_url) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [(None, 1000), ("", 1000), ("500", 500), ("50", 100), ("5000", 1000), (1000, 1000)],
)
def test_get_max_events_per_fetch(value, expected):
    assert get_max_events_per_fetch(value) == expected


@pytest.mark.parametrize(
    ("max_events", "workspace_count", "expected"),
    [(1000, 1, 10), (1000, 2, 5), (1000, 3, 3), (1000, 10, 1), (1000, 25, 1), (100, 1, 1)],
)
def test_get_calls_per_workspace(max_events, workspace_count, expected):
    assert get_calls_per_workspace(max_events, workspace_count) == expected


def test_remove_ingested_events_drops_only_events_at_checkpoint():
    state = {"last_created_at": "2026-12-15T10:00:00.000Z", "last_gids": ["1", "2"]}
    events = [
        make_event("1", "2026-12-15T10:00:00.000Z"),
        make_event("3", "2026-12-15T10:00:00.000Z"),
        make_event("2", "2026-12-15T10:00:01.000Z"),
    ]
    assert [event["gid"] for event in remove_ingested_events(events, state)] == ["3", "2"]


def test_update_checkpoint_merges_gids_at_same_time():
    state = {"last_created_at": "2026-12-15T10:00:00.000Z", "last_gids": ["1"]}
    update_checkpoint(state, [make_event("2", "2026-12-15T10:00:00.000Z")])
    assert state == {"last_created_at": "2026-12-15T10:00:00.000Z", "last_gids": ["1", "2"]}

    update_checkpoint(state, [make_event("3", "2026-12-15T10:00:01.000Z"), make_event("4", "2026-12-15T10:00:01.000Z")])
    assert state == {"last_created_at": "2026-12-15T10:00:01.000Z", "last_gids": ["3", "4"]}


def test_update_checkpoint_ignores_empty_page():
    state = {"last_created_at": "2026-12-15T10:00:00.000Z", "last_gids": ["1"]}
    update_checkpoint(state, [])
    assert state == {"last_created_at": "2026-12-15T10:00:00.000Z", "last_gids": ["1"]}


def test_add_fields_to_events():
    events = [make_event("1", "2026-12-15T10:00:00.000Z")]
    add_fields_to_events(events)
    assert events[0]["_time"] == "2026-12-15T10:00:00.000Z"
    assert events[0]["_source_log_type"] == "audit_log"


# ---------- WORKSPACES ----------


def test_resolve_workspaces_uses_configured_ids(client, requests_mock):
    assert resolve_workspaces(client, ["111", "222"]) == ["111", "222"]
    assert not requests_mock.called


def test_resolve_workspaces_lists_organizations_and_skips_personal_workspaces(client, requests_mock):
    requests_mock.get(
        f"{BASE_URL}/workspaces",
        [
            {"json": page([{"gid": "1", "is_organization": True}, {"gid": "2", "is_organization": False}], "next")},
            {"json": page([{"gid": "3", "is_organization": True}])},
        ],
    )
    assert resolve_workspaces(client, []) == ["1", "3"]
    assert requests_mock.request_history[0].qs == {"limit": ["100"], "opt_fields": ["name,is_organization"]}
    assert requests_mock.request_history[1].qs["offset"] == ["next"]


def test_resolve_workspaces_without_organizations_raises(client, requests_mock):
    requests_mock.get(f"{BASE_URL}/workspaces", json=page([{"gid": "2", "is_organization": False}]))
    with pytest.raises(DemistoException, match="no access to an Asana organization"):
        resolve_workspaces(client, [])


def test_resolve_workspaces_stops_after_max_pages(client, requests_mock, monkeypatch):
    """A next_page that never ends does not loop forever."""
    monkeypatch.setattr(AsanaEventCollectorStandardConnector, "MAX_WORKSPACE_PAGES", 3)
    requests_mock.get(f"{BASE_URL}/workspaces", json=page([{"gid": "1", "is_organization": True}], "more"))

    assert resolve_workspaces(client, []) == ["1", "1", "1"]
    assert requests_mock.call_count == 3


@pytest.mark.parametrize(
    ("status_code", "message"),
    [
        (403, "requires a Service Account with Full Permissions"),
        (402, "requires a Service Account with Full Permissions"),
        (401, "Authorization failed"),
        (500, "Error in API call"),
    ],
)
def test_resolve_workspaces_list_denied(client, requests_mock, status_code, message):
    """A Service Account limited to the Audit Logs scope cannot list workspaces."""
    requests_mock.get(f"{BASE_URL}/workspaces", status_code=status_code, json={"errors": [{"message": "error"}]})
    with pytest.raises(DemistoException, match=message):
        resolve_workspaces(client, [])


# ---------- FETCH ----------


@freeze_time(FROZEN_NOW)
def test_fetch_workspace_events_first_fetch_starts_one_hour_back(client, requests_mock):
    requests_mock.get(
        audit_url("1"),
        [
            {"json": page([make_event("a", "2026-12-15T10:00:01.000Z")], "offset-1")},
            {"json": page([], "offset-2")},
        ],
    )
    state: dict = {}
    pages: list = []

    ingested = fetch_workspace_events(client, "1", state, 10, pages.append, lambda: None)

    first_request = requests_mock.request_history[0]
    assert first_request.qs == {"limit": ["100"], "start_at": [FIRST_FETCH_START_ASANA.lower()]}
    assert requests_mock.request_history[1].qs["offset"] == ["offset-1"]
    assert ingested == 1
    assert [len(events) for events in pages] == [1, 0]
    # The streaming offset of the empty page is kept for the next fetch.
    assert state == {
        "start_at": FIRST_FETCH_START_ASANA,
        "offset": "offset-2",
        "last_created_at": "2026-12-15T10:00:01.000Z",
        "last_gids": ["a"],
    }


@freeze_time(FROZEN_NOW)
def test_fetch_workspace_events_no_events_keeps_start_time(client, requests_mock):
    """Without matching events Asana returns no next_page. The original start time is kept, so no gap opens."""
    requests_mock.get(audit_url("1"), json=page([]))
    state: dict = {}

    fetch_workspace_events(client, "1", state, 10, lambda _: None, lambda: None)

    assert state == {"start_at": FIRST_FETCH_START_ASANA}


def test_fetch_workspace_events_resumes_from_saved_offset_within_budget(client, requests_mock):
    requests_mock.get(
        audit_url("1"),
        [
            {"json": page([make_event("b", "2026-12-15T10:01:00.000Z")], "offset-2")},
            {"json": page([make_event("c", "2026-12-15T10:02:00.000Z")], "offset-3")},
            {"json": page([make_event("d", "2026-12-15T10:03:00.000Z")], "offset-4")},
        ],
    )
    state = {
        "start_at": "2026-12-15T10:00:00.000Z",
        "offset": "offset-1",
        "last_created_at": "2026-12-15T10:00:01.000Z",
        "last_gids": ["a"],
    }

    ingested = fetch_workspace_events(client, "1", state, 2, lambda _: None, lambda: None)

    assert ingested == 2
    assert requests_mock.call_count == 2
    assert requests_mock.request_history[0].qs["offset"] == ["offset-1"]
    assert state["offset"] == "offset-3"
    assert state["last_created_at"] == "2026-12-15T10:02:00.000Z"
    assert state["last_gids"] == ["c"]


def test_fetch_workspace_events_expired_offset_restarts_from_checkpoint(client, requests_mock):
    requests_mock.get(
        audit_url("1"),
        [
            {"status_code": 400, "json": {"errors": [{"message": "offset: Your pagination token has expired."}]}},
            {
                "json": page(
                    [make_event("a", "2026-12-15T10:00:01.000Z"), make_event("b", "2026-12-15T10:00:02.000Z")],
                    "offset-new",
                )
            },
            {"json": page([], "offset-new-2")},
        ],
    )
    state = {
        "start_at": "2026-12-15T10:00:00.000Z",
        "offset": "offset-old",
        "last_created_at": "2026-12-15T10:00:01.000Z",
        "last_gids": ["a"],
    }
    pages: list = []

    fetch_workspace_events(client, "1", state, 10, pages.append, lambda: None)

    restarted = requests_mock.request_history[1]
    assert "offset" not in restarted.qs
    assert restarted.qs["start_at"] == ["2026-12-15t10:00:01.000z"]
    # Event "a" was already ingested at the checkpoint time.
    assert [event["gid"] for event in pages[0]] == ["b"]
    assert state["offset"] == "offset-new-2"
    assert state["last_gids"] == ["b"]


def test_fetch_workspace_events_bad_request_without_offset_raises(client, requests_mock):
    requests_mock.get(audit_url("1"), status_code=400, json={"errors": [{"message": "start_at: invalid"}]})
    with pytest.raises(DemistoException):
        fetch_workspace_events(client, "1", {"start_at": "2026-12-15T10:00:00.000Z"}, 10, lambda _: None, lambda: None)


def test_fetch_events_sends_every_page_and_saves_state(client, requests_mock, mock_send, mock_set_last_run):
    requests_mock.get(
        audit_url("1"),
        [
            {"json": page([make_event("a", "2026-12-15T10:00:01.000Z")], "offset-1")},
            {"json": page([make_event("b", "2026-12-15T10:00:02.000Z")], "offset-2")},
            {"json": page([], "offset-3")},
        ],
    )
    last_run = {"workspaces": {"1": {"start_at": "2026-12-15T10:00:00.000Z"}}}

    total = fetch_events(client, ["1"], 1000, last_run)

    assert total == 2
    assert mock_send.call_count == 2
    sent = mock_send.call_args_list[0].kwargs
    assert sent["vendor"] == "asana"
    assert sent["product"] == "asana"
    assert sent["events"][0]["_time"] == "2026-12-15T10:00:01.000Z"
    assert sent["events"][0]["_source_log_type"] == "audit_log"
    saved = mock_set_last_run.call_args.args[0]
    assert saved["workspaces"]["1"]["offset"] == "offset-3"
    assert saved["workspaces"]["1"]["last_gids"] == ["b"]
    # The last run passed in is not changed.
    assert last_run == {"workspaces": {"1": {"start_at": "2026-12-15T10:00:00.000Z"}}}


def test_fetch_events_splits_budget_between_workspaces(client, requests_mock, mock_send, mock_set_last_run):
    for workspace_gid in ("1", "2"):
        requests_mock.get(
            audit_url(workspace_gid),
            json=page([make_event(f"{workspace_gid}-x", "2026-12-15T10:00:01.000Z")], "more"),
        )
    last_run = {"workspaces": {"1": {"start_at": "2026-12-15T10:00:00.000Z"}, "2": {"start_at": "2026-12-15T10:00:00.000Z"}}}

    fetch_events(client, ["1", "2"], 200, last_run)

    calls = [request.path for request in requests_mock.request_history]
    assert calls == ["/api/1.0/workspaces/1/audit_log_events", "/api/1.0/workspaces/2/audit_log_events"]


def test_fetch_events_rate_limit_ends_cycle(client, requests_mock, mock_send, mock_set_last_run):
    requests_mock.get(audit_url("1"), status_code=429, headers={"Retry-After": "30"}, json={})
    requests_mock.get(audit_url("2"), json=page([]))
    last_run = {"workspaces": {"1": {"start_at": "2026-12-15T10:00:00.000Z"}}}

    total = fetch_events(client, ["1", "2"], 1000, last_run)

    assert total == 0
    assert not requests_mock.request_history[-1].path.endswith("/2/audit_log_events")
    assert mock_set_last_run.call_args.args[0] == {
        "workspaces": {"1": {"start_at": "2026-12-15T10:00:00.000Z"}},
        "next_workspace": "1",
    }


def test_fetch_events_send_failure_keeps_state(client, requests_mock, mock_send, mock_set_last_run):
    """A page that fails to send must not move the saved state, so the next fetch gets it again."""
    requests_mock.get(
        audit_url("1"),
        [
            {"json": page([make_event("a", "2026-12-15T10:00:01.000Z")], "offset-1")},
            {"json": page([make_event("b", "2026-12-15T10:00:02.000Z")], "offset-2")},
        ],
    )
    mock_send.side_effect = [None, DemistoException("XSIAM is unavailable")]
    last_run = {"workspaces": {"1": {"start_at": "2026-12-15T10:00:00.000Z"}}}

    with pytest.raises(EventSendError, match="XSIAM is unavailable"):
        fetch_events(client, ["1"], 1000, last_run)

    # The last save is the one after page "a". Page "b" is fetched again from offset-1.
    saved = mock_set_last_run.call_args.args[0]
    assert saved["workspaces"]["1"]["offset"] == "offset-1"
    assert saved["workspaces"]["1"]["last_gids"] == ["a"]
    assert mock_set_last_run.call_count == 1


def test_fetch_workspace_events_send_failure_leaves_state(client, requests_mock):
    requests_mock.get(audit_url("1"), json=page([make_event("a", "2026-12-15T10:00:01.000Z")], "offset-1"))
    state = {"start_at": "2026-12-15T10:00:00.000Z"}
    save_calls: list = []

    def failing_send(_events: list) -> None:
        raise EventSendError("failed")

    with pytest.raises(EventSendError):
        fetch_workspace_events(client, "1", state, 10, failing_send, lambda: save_calls.append(1))

    assert state == {"start_at": "2026-12-15T10:00:00.000Z"}
    assert save_calls == []


def test_fetch_events_rate_limit_starts_next_cycle_at_limited_workspace(client, requests_mock, mock_send, mock_set_last_run):
    requests_mock.get(audit_url("1"), json=page([]))
    requests_mock.get(audit_url("2"), status_code=429, headers={"Retry-After": "30"}, json={})
    requests_mock.get(audit_url("3"), json=page([]))

    fetch_events(client, ["1", "2", "3"], 1000, {})

    saved = mock_set_last_run.call_args.args[0]
    assert saved["next_workspace"] == "2"

    requests_mock.reset_mock()
    requests_mock.get(audit_url("2"), json=page([]))
    fetch_events(client, ["1", "2", "3"], 1000, saved)

    calls = [request.path.split("/")[4] for request in requests_mock.request_history]
    assert calls == ["2", "3", "1"]
    # A cycle without a rate limit clears the rotation.
    assert "next_workspace" not in mock_set_last_run.call_args.args[0]


@pytest.mark.parametrize(
    ("first_gid", "expected"),
    [
        (None, ["1", "2", "3"]),
        ("2", ["2", "3", "1"]),
        ("9", ["1", "2", "3"]),
    ],
)
def test_order_workspaces(first_gid, expected):
    assert order_workspaces(["1", "2", "3"], first_gid) == expected


def test_fetch_events_one_workspace_fails(client, requests_mock, mock_send, mock_set_last_run, mocker):
    """One workspace fails and another succeeds: the events are kept, and the failure is a fetch error."""
    mock_error = mocker.patch.object(AsanaEventCollectorStandardConnector.demisto, "error")
    health = mocker.patch.object(AsanaEventCollectorStandardConnector.demisto, "updateModuleHealth")
    requests_mock.get(audit_url("1"), status_code=403, json={"errors": [{"message": "Forbidden"}]})
    requests_mock.get(audit_url("2"), json=page([make_event("a", "2026-12-15T10:00:01.000Z")], "more"))
    last_run = {"workspaces": {"2": {"start_at": "2026-12-15T10:00:00.000Z"}}}

    total = fetch_events(client, ["1", "2"], 100, last_run)

    assert total == 1
    assert "Access to the audit log of workspace 1 was denied" in mock_error.call_args.args[0]
    assert mock_set_last_run.call_args.args[0]["workspaces"]["2"]["last_gids"] == ["a"]
    assert health.call_args_list[0].args == ({"eventsPulled": 1},)
    error_report = health.call_args_list[1]
    assert error_report.kwargs == {"is_error": True}
    assert error_report.args[0].startswith("[Fetch] Failed to fetch 1 of 2 workspaces: workspace 1: Access to the audit log")


def test_fetch_events_every_workspace_fails(client, requests_mock, mock_send, mock_set_last_run, mocker):
    mocker.patch.object(AsanaEventCollectorStandardConnector.demisto, "error")
    requests_mock.get(audit_url("1"), status_code=402, json={"errors": [{"message": "Payment Required"}]})
    with pytest.raises(DemistoException, match="Enterprise"):
        fetch_events(client, ["1"], 1000, {})


def test_fetch_events_read_timeout_does_not_stop_other_workspaces(client, requests_mock, mock_send, mock_set_last_run, mocker):
    """BaseClient does not wrap a read timeout. A timeout on one workspace must not skip the others."""
    mocker.patch.object(AsanaEventCollectorStandardConnector.demisto, "error")
    requests_mock.get(audit_url("1"), exc=requests.exceptions.ReadTimeout("read timed out"))
    requests_mock.get(audit_url("2"), [{"json": page([make_event("b", "2026-12-15T10:00:01.000Z")], "o1")}, {"json": page([])}])
    last_run = {"workspaces": {"1": {"start_at": "2026-12-15T10:00:00.000Z"}, "2": {"start_at": "2026-12-15T10:00:00.000Z"}}}

    assert fetch_events(client, ["1", "2"], 1000, last_run) == 1
    assert any(request.url.startswith(audit_url("2")) for request in requests_mock.request_history)


def test_fetch_events_read_timeout_on_every_workspace_raises(client, requests_mock, mock_send, mock_set_last_run, mocker):
    mocker.patch.object(AsanaEventCollectorStandardConnector.demisto, "error")
    requests_mock.get(audit_url("1"), exc=requests.exceptions.ReadTimeout("read timed out"))
    with pytest.raises(DemistoException, match="Request to Asana failed"):
        fetch_events(client, ["1"], 1000, {})


def test_fetch_events_reports_total_events_pulled_once(client, requests_mock, mock_send, mock_set_last_run, mocker):
    """Every page is sent without a health update, and the total is reported once at the end."""
    health = mocker.patch.object(AsanaEventCollectorStandardConnector.demisto, "updateModuleHealth")
    requests_mock.get(
        audit_url("1"),
        [
            {"json": page([make_event("a", "2026-12-15T10:00:01.000Z")], "o1")},
            {"json": page([make_event("b", "2026-12-15T10:00:02.000Z")], "o2")},
            {"json": page([], "o3")},
        ],
    )

    fetch_events(client, ["1"], 1000, {"workspaces": {"1": {"start_at": "2026-12-15T10:00:00.000Z"}}})

    assert all(call.kwargs["should_update_health_module"] is False for call in mock_send.call_args_list)
    health.assert_called_once_with({"eventsPulled": 2})


def test_fetch_events_reports_zero_events_pulled(client, requests_mock, mock_send, mock_set_last_run, mocker):
    health = mocker.patch.object(AsanaEventCollectorStandardConnector.demisto, "updateModuleHealth")
    requests_mock.get(audit_url("1"), json=page([]))

    fetch_events(client, ["1"], 1000, {"workspaces": {"1": {"start_at": "2026-12-15T10:00:00.000Z"}}})

    health.assert_called_once_with({"eventsPulled": 0})


# ---------- COMMANDS ----------


def test_get_events_command_rejects_path_in_workspace_ids(client, requests_mock):
    """A workspace_ids value cannot redirect the request to another Asana endpoint."""
    with pytest.raises(DemistoException, match="Invalid workspace GID"):
        get_events_command(client, ["1"], {"workspace_ids": "../users?x="})
    assert requests_mock.call_count == 0


def test_test_module(client, requests_mock):
    requests_mock.get(audit_url("1"), json=page([make_event("a", "2026-12-15T10:00:01.000Z")], "x"))
    assert run_test_module(client, ["1"]) == "ok"
    assert requests_mock.last_request.qs == {"limit": ["1"]}


@pytest.mark.parametrize(
    ("status_code", "message"),
    [
        (401, "Authorization failed"),
        (402, "Enterprise"),
        (403, "Enterprise"),
        (404, "Workspace 1 was not found"),
    ],
)
def test_test_module_errors(client, requests_mock, status_code, message):
    requests_mock.get(audit_url("1"), status_code=status_code, json={"errors": [{"message": "error"}]})
    with pytest.raises(DemistoException, match=message):
        run_test_module(client, ["1"])


def test_explain_error_without_response():
    assert explain_error(DemistoException("boom"), "1") == "boom"


@freeze_time(FROZEN_NOW)
def test_get_events_command_paginates_up_to_limit(client, requests_mock, mock_send):
    requests_mock.get(
        audit_url("1"),
        [
            {"json": page([make_event(str(i), "2026-12-15T09:30:00.000Z") for i in range(100)], "offset-1")},
            {"json": page([make_event(str(i), "2026-12-15T09:31:00.000Z") for i in range(100, 150)], "offset-2")},
        ],
    )

    result = get_events_command(client, ["1"], {"limit": "150", "end_time": "2026-12-15T09:45:00Z"})

    assert len(result.raw_response) == 150
    assert requests_mock.request_history[0].qs == {
        "limit": ["100"],
        "start_at": ["2026-12-15t09:00:00.000z"],
        "end_at": ["2026-12-15t09:45:00.000z"],
    }
    assert requests_mock.request_history[1].qs["limit"] == ["50"]
    assert requests_mock.request_history[1].qs["offset"] == ["offset-1"]
    assert "Asana Audit Log Events" in result.readable_output
    mock_send.assert_not_called()


def test_get_events_command_pushes_events(client, requests_mock, mock_send):
    requests_mock.get(audit_url("2"), json=page([make_event("a", "2026-12-15T09:30:00.000Z")], "offset-1"))

    get_events_command(client, ["1"], {"workspace_ids": "2", "limit": "1", "should_push_events": "true"})

    assert requests_mock.last_request.path == "/api/1.0/workspaces/2/audit_log_events"
    sent = mock_send.call_args.kwargs["events"]
    assert sent[0]["_time"] == "2026-12-15T09:30:00.000Z"


def test_client_selects_log_collection_capability(client):
    assert client._resolve_ucp_capability() == ("log-collection", None)


@pytest.mark.parametrize(
    ("call", "url_suffix"),
    [
        (lambda client: client.list_workspaces(), "/workspaces"),
        (lambda client: client.get_audit_log_events("1", limit=1), "/workspaces/1/audit_log_events"),
    ],
)
def test_client_requests_retry_transient_errors(client, mocker, call, url_suffix):
    """Both GET calls retry server errors with a backoff, and do not retry a rate limit (429)."""
    http_request = mocker.patch.object(client, "_http_request", return_value={})

    call(client)

    assert http_request.call_args.args == ("GET", url_suffix)
    assert http_request.call_args.kwargs["retries"] == 2
    assert http_request.call_args.kwargs["status_list_to_retry"] == [500, 502, 503, 504]
    assert http_request.call_args.kwargs["backoff_factor"] == 2


def test_fetch_events_rate_limit_on_list_workspaces_ends_cycle(client, requests_mock, mock_send, mock_set_last_run, mocker):
    """A 429 on GET /workspaces ends the cycle without an error, like a 429 on the audit log."""
    health = mocker.patch.object(AsanaEventCollectorStandardConnector.demisto, "updateModuleHealth")
    requests_mock.get(f"{BASE_URL}/workspaces", status_code=429, headers={"Retry-After": "30"}, json={})

    assert fetch_events(client, [], 1000, {"workspaces": {"1": {"start_at": "2026-12-15T10:00:00.000Z"}}}) == 0

    health.assert_called_once_with({"eventsPulled": 0})
    mock_set_last_run.assert_not_called()  # The saved state is kept as it is.
    mock_send.assert_not_called()


def test_fetch_events_list_workspaces_other_error_raises(client, requests_mock, mock_send, mock_set_last_run):
    requests_mock.get(f"{BASE_URL}/workspaces", status_code=500, json={"errors": [{"message": "Server Error"}]})
    with pytest.raises(DemistoException):
        fetch_events(client, [], 1000, {})


def test_test_module_several_workspaces_one_fails(client, requests_mock):
    requests_mock.get(audit_url("1"), json=page([make_event("a", "2026-12-15T10:00:01.000Z")], "x"))
    requests_mock.get(audit_url("2"), status_code=403, json={"errors": [{"message": "Forbidden"}]})

    with pytest.raises(DemistoException, match="workspace 2"):
        run_test_module(client, ["1", "2"])


def test_get_events_command_invalid_start_time(client, requests_mock):
    with pytest.raises(ValueError, match='Invalid date: "start_time"'):
        get_events_command(client, ["1"], {"start_time": "not a date"})
    assert requests_mock.call_count == 0


@freeze_time(FROZEN_NOW)
def test_get_events_command_shares_limit_across_workspaces(client, requests_mock, mock_send):
    """The limit is the total across workspaces: the next workspace gets only what is left."""
    requests_mock.get(audit_url("1"), json=page([make_event(f"1-{i}", "2026-12-15T09:30:00.000Z") for i in range(3)]))
    requests_mock.get(audit_url("2"), json=page([make_event(f"2-{i}", "2026-12-15T09:31:00.000Z") for i in range(2)]))
    requests_mock.get(audit_url("3"), json=page([]))

    result = get_events_command(client, ["1", "2", "3"], {"limit": "5"})

    assert [event["gid"] for event in result.raw_response] == ["1-0", "1-1", "1-2", "2-0", "2-1"]
    assert requests_mock.request_history[1].qs["limit"] == ["2"]
    # The limit is reached after workspace 2, so workspace 3 is not read.
    assert [request.path.split("/")[4] for request in requests_mock.request_history] == ["1", "2"]


# ---------- MAIN ----------


@pytest.fixture
def mock_run_command(mocker):
    """Patch the command functions and return_results, so run_command is tested for its routing only."""
    module = AsanaEventCollectorStandardConnector
    mocker.patch.object(module, "should_use_ucp_auth", return_value=True)
    mocker.patch.object(module.demisto, "getLastRun", return_value={"workspaces": {}})
    return {
        "test_module": mocker.patch.object(module, "test_module", return_value="ok"),
        "fetch_events": mocker.patch.object(module, "fetch_events", return_value=0),
        "get_events_command": mocker.patch.object(module, "get_events_command", return_value="result"),
        "return_results": mocker.patch.object(module, "return_results"),
    }


def test_run_command_requires_the_connector(mocker):
    mocker.patch.object(AsanaEventCollectorStandardConnector, "should_use_ucp_auth", return_value=False)
    with pytest.raises(DemistoException, match="runs only through the Asana connector"):
        AsanaEventCollectorStandardConnector.run_command("test-module", {}, {})


def test_run_command_test_module(mock_run_command):
    AsanaEventCollectorStandardConnector.run_command("test-module", {"workspace_ids": "1,2"}, {})

    client, workspace_gids = mock_run_command["test_module"].call_args.args
    assert client._base_url == "https://app.asana.com/api/1.0"
    assert workspace_gids == ["1", "2"]
    mock_run_command["return_results"].assert_called_once_with("ok")


def test_run_command_fetch_events(mock_run_command):
    params = {"url": "https://asana.example.com/", "workspace_ids": "1", "max_fetch": "5000"}

    AsanaEventCollectorStandardConnector.run_command("fetch-events", params, {})

    client, workspace_gids, max_events_per_fetch, last_run = mock_run_command["fetch_events"].call_args.args
    assert client._base_url == "https://asana.example.com/api/1.0"
    assert (workspace_gids, max_events_per_fetch, last_run) == (["1"], 1000, {"workspaces": {}})
    mock_run_command["return_results"].assert_not_called()


def test_run_command_get_events(mock_run_command):
    args = {"limit": "5"}

    AsanaEventCollectorStandardConnector.run_command("asana-get-events", {}, args)

    assert mock_run_command["get_events_command"].call_args.args[1:] == ([], args)
    mock_run_command["return_results"].assert_called_once_with("result")


def test_run_command_unknown_command(mock_run_command):
    with pytest.raises(NotImplementedError, match="asana-unknown"):
        AsanaEventCollectorStandardConnector.run_command("asana-unknown", {}, {})
