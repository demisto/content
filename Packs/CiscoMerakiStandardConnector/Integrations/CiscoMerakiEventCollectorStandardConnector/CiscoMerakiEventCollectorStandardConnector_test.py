from datetime import UTC, datetime, timedelta

import CiscoMerakiApiModule
import CommonServerPython
import demistomock as demisto
import pytest
from CiscoMerakiEventCollectorStandardConnector import (
    API_REQUESTS,
    APPLIANCE_SECURITY_EVENTS,
    CONFIGURATION_CHANGES,
    NETWORK_EVENTS,
    PRODUCT,
    VENDOR,
    MAX_PAGES_PER_CYCLE,
    WINDOWED_EVENT_TYPES,
    CiscoMerakiEventCollectorClient,
    DemistoException,
    EntryType,
    collector_test_module,
    enrich_events,
    event_hash,
    fetch_events_by_type,
    fetch_events_command,
    fetch_network_events,
    fetch_windowed_events,
    format_meraki_time,
    get_events_command,
    main,
    parse_event_types,
)

HOST = "https://api.meraki.com"
BASE_URL = f"{HOST}/api/v1"
ORG_ID = "123"
NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
INTEGRATION = "CiscoMerakiEventCollectorStandardConnector"


@pytest.fixture
def client() -> CiscoMerakiEventCollectorClient:
    return CiscoMerakiEventCollectorClient(organization_id=ORG_ID, base_url=HOST, api_key="key", verify=False, proxy=False)


@pytest.fixture(autouse=True)
def demisto_error(mocker):
    """Capture demisto.error, which writes to stdout (forbidden in unit tests)."""
    return mocker.patch.object(demisto, "error")


@pytest.fixture
def ucp_auth(mocker):
    """Simulate connector-brokered (UCP) API key credentials, without BaseClient injecting a real credential."""
    mocker.patch.object(CiscoMerakiApiModule, "should_use_ucp_auth", return_value=True)
    mocker.patch(f"{INTEGRATION}.should_use_ucp_auth", return_value=True)
    mocker.patch.object(CiscoMerakiApiModule, "ucp_credentials_are_oauth", return_value=False)
    mocker.patch.object(CommonServerPython, "should_use_ucp_auth", return_value=False)


def config_change(ts: str, label: str = "x") -> dict:
    return {"ts": ts, "label": label}


def test_parse_event_types_defaults_to_all():
    assert parse_event_types(None) == [CONFIGURATION_CHANGES, API_REQUESTS, APPLIANCE_SECURITY_EVENTS, NETWORK_EVENTS]


def test_event_type_display_names_come_from_the_registry():
    """
    Given: the display name of every windowed event type in the registry.
    When:  parsing the event types param.
    Then:  each display name maps to its registry entry, so the registry is the single source of the names.
    """
    displays = [event_type.display for event_type in WINDOWED_EVENT_TYPES.values()]
    assert parse_event_types(",".join(displays)) == list(WINDOWED_EVENT_TYPES)


def test_parse_event_types_maps_display_names():
    assert parse_event_types("API requests,Network events") == [API_REQUESTS, NETWORK_EVENTS]


def test_parse_event_types_rejects_unknown():
    with pytest.raises(DemistoException, match="Unknown event types"):
        parse_event_types("Bogus")


def test_enrich_events_sets_time_and_source_log_type():
    events = enrich_events([{"occurredAt": "2026-01-01T00:00:00Z"}], NETWORK_EVENTS)
    assert events[0]["_time"] == "2026-01-01T00:00:00Z"
    assert events[0]["_source_log_type"] == NETWORK_EVENTS


def test_get_page_returns_body_and_links(client, requests_mock):
    """
    Given: a first page with a rel=next link.
    When:  getting the page.
    Then:  the JSON body and the relationship links are returned.
    """
    next_url = f"{BASE_URL}/organizations/{ORG_ID}/networks?startingAfter=abc"
    requests_mock.get(
        f"{BASE_URL}/organizations/{ORG_ID}/networks", json=[{"id": "1"}], headers={"Link": f'<{next_url}>; rel="next"'}
    )
    page, links = client.get_page(f"organizations/{ORG_ID}/networks")
    assert page == [{"id": "1"}]
    assert links["next"]["url"] == next_url


def test_fetch_windowed_first_run_uses_one_hour_lookback(client, requests_mock):
    """
    Given: no saved state.
    When:  fetching configuration changes.
    Then:  the window is [now - 1h, now] and the next state records the window end.
    """
    mock = requests_mock.get(
        f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges", json=[config_change("2026-01-01T11:30:00Z")]
    )
    events, state = fetch_windowed_events(client, WINDOWED_EVENT_TYPES[CONFIGURATION_CHANGES], {}, 100, NOW)
    assert len(events) == 1
    assert mock.last_request.qs["t0"] == ["2026-01-01t11:00:00z"]
    assert mock.last_request.qs["t1"] == ["2026-01-01t12:00:00z"]
    assert state["last_window_end"] == "2026-01-01T12:00:00Z"
    assert "next_url" not in state


def test_fetch_windowed_clamps_to_max_lookback(client, requests_mock):
    mock = requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/apiRequests", json=[])
    fetch_windowed_events(client, WINDOWED_EVENT_TYPES[API_REQUESTS], {"last_window_end": "2025-01-01T00:00:00Z"}, 100, NOW)
    assert mock.last_request.qs["t0"] == [format_meraki_time(NOW - timedelta(days=31)).lower()]


def test_fetch_windowed_saves_next_url_when_budget_reached(client, requests_mock):
    """
    Given: a page with a rel=next link and a budget equal to the page size.
    When:  fetching.
    Then:  the next URL and the current window are saved for the next cycle.
    """
    next_link = f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges?startingAfter=abc"
    requests_mock.get(
        f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges",
        json=[
            config_change("2026-01-01T11:10:00Z", "a"),
            config_change("2026-01-01T11:11:00Z", "b"),
            config_change("2026-01-01T11:12:00Z", "c"),
        ],
        headers={"Link": f'<{next_link}>; rel="next"'},
    )
    events, state = fetch_windowed_events(client, WINDOWED_EVENT_TYPES[CONFIGURATION_CHANGES], {}, 3, NOW)
    assert len(events) == 3
    assert state["next_url"] == next_link
    assert state["window_end"] == "2026-01-01T12:00:00Z"


def test_fetch_windowed_trims_to_the_limit_and_resumes_the_same_page(client, requests_mock):
    """
    Given: a first page of 3 events and a limit of 2 that is reached in the middle of the page.
    When:  fetching twice.
    Then:  the first cycle returns exactly 2 events and saves the same page with page_skip 2;
           the second cycle requests that page again and returns only the third event.
    """
    url = f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges"
    page = [config_change(f"2026-01-01T11:1{i}:00Z", label) for i, label in enumerate("abc")]
    requests_mock.get(url, json=page)
    events, state = fetch_windowed_events(client, WINDOWED_EVENT_TYPES[CONFIGURATION_CHANGES], {}, 2, NOW)
    assert [event["label"] for event in events] == ["a", "b"]
    assert state["page_skip"] == 2
    assert state["next_url"].startswith(url)

    events, state = fetch_windowed_events(client, WINDOWED_EVENT_TYPES[CONFIGURATION_CHANGES], state, 2, NOW)
    assert [event["label"] for event in events] == ["c"]
    assert "next_url" not in state
    assert state["last_window_end"] == "2026-01-01T12:00:00Z"


def test_fetch_network_events_trims_to_the_limit(client, requests_mock):
    """
    Given: one network whose page returns 3 events and a limit of 2.
    When:  fetching network events.
    Then:  exactly 2 events are returned and the cursor stops at the newest kept event.
    """
    mock_networks(requests_mock, [{"id": "N1", "productTypes": ["switch"]}])
    requests_mock.get(
        f"{BASE_URL}/networks/N1/events",
        json={"events": [{"occurredAt": f"2026-01-01T11:4{i}:00Z", "i": i} for i in range(3)]},
    )
    events, state = fetch_network_events(client, [], {}, 2, NOW)
    assert [event["i"] for event in events] == [0, 1]
    assert state["cursors"]["N1:switch"]["starting_after"] == "2026-01-01T11:41:00Z"


@pytest.mark.parametrize(
    "event_type, limit, expected_per_page",
    [
        (CONFIGURATION_CHANGES, 10000, "10000"),  # the endpoint accepts up to 100,000 per page: one request covers the limit
        (CONFIGURATION_CHANGES, 500, "500"),  # a small limit is never exceeded
        (CONFIGURATION_CHANGES, 250000, "100000"),  # capped at the endpoint maximum, the rest comes from pagination
        (API_REQUESTS, 10000, "1000"),  # the endpoint maximum is 1,000 per page: pagination is needed
        (APPLIANCE_SECURITY_EVENTS, 10000, "1000"),
    ],
)
def test_fetch_windowed_requests_the_largest_page_that_fits_the_limit(
    client, requests_mock, event_type, limit, expected_per_page
):
    """
    Given: a per-type event limit and an endpoint with its own maximum page size.
    When:  fetching the first page.
    Then:  perPage is the smaller of the limit and the endpoint maximum, so a high limit is served by as few requests as possible.
    """
    mock = requests_mock.get(
        f"{BASE_URL}/{WINDOWED_EVENT_TYPES[event_type].url_template.format(organization_id=ORG_ID)}", json=[]
    )
    fetch_windowed_events(client, WINDOWED_EVENT_TYPES[event_type], {}, limit, NOW)
    assert mock.call_count == 1
    assert mock.last_request.qs["perpage"] == [expected_per_page]


def test_fetch_windowed_configuration_changes_single_request_for_default_limit(client, requests_mock):
    """
    Given: the default limit of 10,000 and fewer events than that in the window.
    When:  fetching configuration changes.
    Then:  exactly one request is made and the window is completed.
    """
    mock = requests_mock.get(
        f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges",
        json=[config_change("2026-01-01T11:10:00Z", str(i)) for i in range(2500)],
    )
    events, state = fetch_windowed_events(client, WINDOWED_EVENT_TYPES[CONFIGURATION_CHANGES], {}, 10000, NOW)
    assert mock.call_count == 1
    assert len(events) == 2500
    assert "next_url" not in state


def test_fetch_windowed_resumes_next_url(client, requests_mock):
    next_link = f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges?startingAfter=abc"
    requests_mock.get(next_link, json=[config_change("2026-01-01T11:50:00Z")])
    state = {"next_url": next_link, "window_start": "2026-01-01T11:00:00Z", "window_end": "2026-01-01T11:55:00Z"}
    events, new_state = fetch_windowed_events(client, WINDOWED_EVENT_TYPES[CONFIGURATION_CHANGES], state, 100, NOW)
    assert len(events) == 1
    assert new_state["last_window_end"] == "2026-01-01T11:55:00Z"


@pytest.mark.parametrize(
    "saved_link, link_status",
    [
        pytest.param(
            "https://evil.example.com/api/v1/organizations/123/configurationChanges?startingAfter=abc", None, id="foreign"
        ),
        pytest.param(f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges?startingAfter=gone", 404, id="rejected-4xx"),
    ],
)
def test_fetch_windowed_recovers_from_a_rejected_next_url(client, requests_mock, saved_link, link_status):
    """
    Given: a saved next_url that points at another base URL, or that the API rejects with a 4xx.
    When:  fetching.
    Then:  the saved window is reopened from its first page instead of failing every cycle, and the window completes.
    """
    url = f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges"
    first_page = requests_mock.get(url, json=[config_change("2026-01-01T11:30:00Z")])
    if link_status:
        # Registered last, so it takes precedence over the first-page mock for this exact URL.
        requests_mock.get(saved_link, status_code=link_status, json={"errors": ["gone"]}, complete_qs=True)
    state = {"next_url": saved_link, "window_start": "2026-01-01T11:00:00Z", "window_end": "2026-01-01T11:55:00Z"}

    events, new_state = fetch_windowed_events(client, WINDOWED_EVENT_TYPES[CONFIGURATION_CHANGES], state, 100, NOW)

    assert len(events) == 1
    assert first_page.last_request.qs["t0"] == ["2026-01-01t11:00:00z"]
    assert first_page.last_request.qs["t1"] == ["2026-01-01t11:55:00z"]
    assert new_state["last_window_end"] == "2026-01-01T11:55:00Z"
    assert "next_url" not in new_state


def test_fetch_windowed_follows_pagination_within_the_budget(client, requests_mock):
    """
    Given: a first page with a rel=next link and a budget larger than both pages.
    When:  fetching.
    Then:  the next page is fetched through the shared call_link helper and the window is completed.
    """
    next_link = f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges?startingAfter=abc"
    requests_mock.get(
        f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges",
        json=[config_change("2026-01-01T11:10:00Z", "a")],
        headers={"Link": f'<{next_link}>; rel="next"'},
    )
    requests_mock.get(next_link, json=[config_change("2026-01-01T11:20:00Z", "b")], complete_qs=True)
    events, state = fetch_windowed_events(client, WINDOWED_EVENT_TYPES[CONFIGURATION_CHANGES], {}, 100, NOW)
    assert [event["label"] for event in events] == ["a", "b"]
    assert "next_url" not in state


def test_fetch_windowed_dedups_boundary_events(client, requests_mock):
    """
    Given: an event at the previous window end, whose hash is saved in the state.
    When:  the next window returns it again.
    Then:  it is dropped.
    """
    duplicate = config_change("2026-01-01T11:00:00Z", "dup")
    requests_mock.get(
        f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges", json=[duplicate, config_change("2026-01-01T11:30:00Z", "new")]
    )
    state = {"last_window_end": "2026-01-01T11:00:00Z", "boundary_hashes": [event_hash(duplicate)]}
    events, _ = fetch_windowed_events(client, WINDOWED_EVENT_TYPES[CONFIGURATION_CHANGES], state, 100, NOW)
    assert [event["label"] for event in events] == ["new"]


def test_appliance_security_events_sorted_ascending(client, requests_mock):
    mock = requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/appliance/security/events", json=[])
    fetch_windowed_events(client, WINDOWED_EVENT_TYPES[APPLIANCE_SECURITY_EVENTS], {}, 100, NOW)
    assert mock.last_request.qs["sortorder"] == ["ascending"]


def mock_networks(requests_mock, networks):
    return requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/networks", json=networks)


def test_fetch_network_events_per_product_type_cursor(client, requests_mock):
    """
    Given: one network with appliance and wireless product types.
    When:  fetching network events.
    Then:  each (network, product type) gets its own cursor.
    """
    mock_networks(requests_mock, [{"id": "N1", "productTypes": ["appliance", "wireless"]}])
    requests_mock.get(
        f"{BASE_URL}/networks/N1/events",
        json={"events": [{"occurredAt": "2026-01-01T11:40:00Z", "type": "x"}]},
    )
    events, state = fetch_network_events(client, [], {}, 100, NOW)
    assert len(events) == 2
    assert set(state["cursors"]) == {"N1:appliance", "N1:wireless"}
    assert state["cursors"]["N1:appliance"]["starting_after"] == "2026-01-01T11:40:00Z"
    assert state["network_cache"]["networks"][0]["id"] == "N1"


def test_fetch_network_events_uses_cache_and_filters(client, requests_mock):
    networks_mock = mock_networks(requests_mock, [])
    requests_mock.get(f"{BASE_URL}/networks/N2/events", json={"events": []})
    state = {
        "network_cache": {
            "updated_at": format_meraki_time(NOW - timedelta(hours=1)),
            "networks": [{"id": "N1", "productTypes": ["switch"]}, {"id": "N2", "productTypes": ["switch", "sensor"]}],
        }
    }
    _, new_state = fetch_network_events(client, ["N2"], state, 100, NOW)
    assert not networks_mock.called
    assert set(new_state["cursors"]) == {"N2:switch"}


def test_fetch_network_events_seeds_unreached_targets(client, requests_mock):
    """
    Given: two networks and a budget that only the first one uses up.
    When:  fetching network events twice, an hour apart.
    Then:  the network not reached in the first cycle keeps the start fixed on first sight.
    """
    mock_networks(requests_mock, [{"id": "N1", "productTypes": ["switch"]}, {"id": "N2", "productTypes": ["switch"]}])
    requests_mock.get(
        f"{BASE_URL}/networks/N1/events", json={"events": [{"occurredAt": f"2026-01-01T11:4{i}:00Z", "n": 1} for i in range(3)]}
    )
    n2_mock = requests_mock.get(f"{BASE_URL}/networks/N2/events", json={"events": []})
    _, state = fetch_network_events(client, [], {}, 3, NOW)
    assert state["cursors"]["N2:switch"] == {"starting_after": format_meraki_time(NOW - timedelta(hours=1))}
    fetch_network_events(client, [], state, 3, NOW + timedelta(hours=1))
    assert n2_mock.last_request.qs["startingafter"] == [format_meraki_time(NOW - timedelta(hours=1)).lower()]


def test_fetch_events_by_type_drops_state_of_deselected_types(client, requests_mock):
    requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/apiRequests", json=[])
    last_run = {CONFIGURATION_CHANGES: {"last_window_end": "2025-01-01T00:00:00Z"}}
    _, next_run, _ = fetch_events_by_type(client, [API_REQUESTS], [], last_run, 10, NOW)
    assert set(next_run) == {API_REQUESTS}


def test_fetch_network_events_shared_budget_rotates(client, requests_mock):
    mock_networks(requests_mock, [{"id": "N1", "productTypes": ["switch"]}, {"id": "N2", "productTypes": ["switch"]}])
    requests_mock.get(
        f"{BASE_URL}/networks/N1/events", json={"events": [{"occurredAt": f"2026-01-01T11:4{i}:00Z", "n": 1} for i in range(3)]}
    )
    requests_mock.get(
        f"{BASE_URL}/networks/N2/events", json={"events": [{"occurredAt": f"2026-01-01T11:4{i}:00Z", "n": 2} for i in range(3)]}
    )
    events, state = fetch_network_events(client, [], {}, 3, NOW)
    assert {event["n"] for event in events} == {1}
    events, _ = fetch_network_events(client, [], state, 3, NOW)
    assert {event["n"] for event in events} == {2}


def test_fetch_network_events_failing_network_keeps_cursor_and_continues(client, requests_mock, demisto_error):
    """
    Given: two networks, where the events endpoint of N1 fails.
    When:  fetching network events.
    Then:  N2's events are returned, N1 keeps its previous cursor and the failure is reported in errors.
    """
    mock_networks(requests_mock, [{"id": "N1", "productTypes": ["switch"]}, {"id": "N2", "productTypes": ["switch"]}])
    requests_mock.get(f"{BASE_URL}/networks/N1/events", status_code=400, json={"errors": ["bad"]})
    requests_mock.get(f"{BASE_URL}/networks/N2/events", json={"events": [{"occurredAt": "2026-01-01T11:40:00Z", "n": 2}]})
    old_cursor = {"starting_after": "2026-01-01T11:00:00Z", "boundary_hashes": []}
    errors: list[str] = []

    events, state = fetch_network_events(client, [], {"cursors": {"N1:switch": old_cursor}}, 100, NOW, errors)

    assert [event["n"] for event in events] == [2]
    assert state["cursors"]["N1:switch"] == old_cursor
    assert state["cursors"]["N2:switch"]["starting_after"] == "2026-01-01T11:40:00Z"
    assert len(errors) == 1
    assert errors[0].startswith("network N1 (switch)")
    assert "network N1 (switch)" in demisto_error.call_args.args[0]


def test_fetch_events_by_type_independent_state(client, requests_mock):
    requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges", json=[config_change("2026-01-01T11:30:00Z")])
    requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/apiRequests", json=[{"ts": "2026-01-01T11:31:00Z"}])
    events_by_type, next_run, errors = fetch_events_by_type(client, [CONFIGURATION_CHANGES, API_REQUESTS], [], {}, 10, NOW)
    assert events_by_type[CONFIGURATION_CHANGES][0]["_source_log_type"] == CONFIGURATION_CHANGES
    assert events_by_type[API_REQUESTS][0]["_time"] == "2026-01-01T11:31:00Z"
    assert set(next_run) == {CONFIGURATION_CHANGES, API_REQUESTS}
    assert errors == []


def test_fetch_events_by_type_failing_type_keeps_state_and_continues(client, requests_mock, demisto_error):
    """
    Given: configuration changes fail (403) and API requests succeed.
    When:  fetching both types.
    Then:  API requests are returned and advance, configuration changes keep their previous state, and one error is reported.
    """
    requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges", status_code=403, json={"errors": ["no"]})
    requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/apiRequests", json=[{"ts": "2026-01-01T11:31:00Z"}])
    previous_state = {"last_window_end": "2026-01-01T11:00:00Z", "boundary_hashes": []}

    events_by_type, next_run, errors = fetch_events_by_type(
        client, [CONFIGURATION_CHANGES, API_REQUESTS], [], {CONFIGURATION_CHANGES: previous_state}, 10, NOW
    )

    assert events_by_type[CONFIGURATION_CHANGES] == []
    assert len(events_by_type[API_REQUESTS]) == 1
    assert next_run[CONFIGURATION_CHANGES] == previous_state
    assert next_run[API_REQUESTS]["last_window_end"] == "2026-01-01T12:00:00Z"
    assert len(errors) == 1
    assert errors[0].startswith(f"{CONFIGURATION_CHANGES}:")
    assert "keeping the previous state" in demisto_error.call_args.args[0]


def test_fetch_events_command_sends_and_saves_before_raising(client, requests_mock, mocker):
    """
    Given: one type that fails and one that succeeds.
    When:  running fetch-events.
    Then:  the successful events are sent and the last run is saved before the combined error is raised.
    """
    requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges", status_code=500, json={"errors": ["boom"]})
    requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/apiRequests", json=[{"ts": "2026-01-01T11:31:00Z"}])
    mocker.patch.object(demisto, "getLastRun", return_value={})
    set_last_run = mocker.patch.object(demisto, "setLastRun")
    send = mocker.patch(f"{INTEGRATION}.send_events_to_xsiam")

    with pytest.raises(DemistoException, match="retried next cycle"):
        fetch_events_command(client, [CONFIGURATION_CHANGES, API_REQUESTS], [], 10)

    assert len(send.call_args.args[0]) == 1
    saved = set_last_run.call_args.args[0]
    assert API_REQUESTS in saved
    assert CONFIGURATION_CHANGES not in saved


def test_get_events_command_reports_errors(client, requests_mock):
    requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/apiRequests", status_code=500, json={"errors": ["boom"]})
    results = get_events_command(client, {"event_types": "API requests"}, [])
    assert results[-1].entry_type == EntryType.ERROR
    assert API_REQUESTS in results[-1].readable_output


def test_get_events_command_pushes_all_types_in_one_call(client, requests_mock, mocker):
    send = mocker.patch(f"{INTEGRATION}.send_events_to_xsiam")
    requests_mock.get(
        f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges", json=[config_change("2026-01-01T11:30:00Z", "1")]
    )
    requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/apiRequests", json=[{"ts": "2026-01-01T11:31:00Z"}])
    get_events_command(client, {"event_types": "Configuration changes,API requests", "should_push_events": "true"}, [])
    send.assert_called_once()
    assert len(send.call_args.args[0]) == 2


def test_main_without_connector_credentials(mocker):
    """
    Given: the collector configured outside the connector (no UCP credential).
    When:  running any command.
    Then:  the error tells the user to configure it from the connector.
    """
    mocker.patch(f"{INTEGRATION}.should_use_ucp_auth", return_value=False)
    return_error = mock_main(mocker, "test-module", {"organization_id": ORG_ID})

    main()

    assert "Configure it from the connector page" in return_error.call_args.args[0]


def test_get_events_command_does_not_push_by_default(client, requests_mock, mocker):
    send = mocker.patch(f"{INTEGRATION}.send_events_to_xsiam")
    requests_mock.get(
        f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges",
        json=[config_change(f"2026-01-01T11:3{i}:00Z", str(i)) for i in range(5)],
    )
    results = get_events_command(client, {"event_types": "Configuration changes", "limit": "2"}, [])
    assert len(results[0].raw_response) == 2
    send.assert_not_called()


def test_collector_test_module_ok(client, requests_mock):
    """
    Given: a valid credential.
    When:  running test-module.
    Then:  it lists organizations (no Organization ID needed) and returns ok.
    """
    api_mock = requests_mock.get(f"{BASE_URL}/organizations", json=[{"id": ORG_ID}])
    assert collector_test_module(client) == "ok"
    assert api_mock.last_request.qs == {"perpage": ["3"]}


def test_collector_test_module_unauthorized(client, requests_mock):
    requests_mock.get(f"{BASE_URL}/organizations", status_code=401, json={"errors": ["Invalid API key"]})
    assert collector_test_module(client) == "Authorization Error: invalid credentials."


def test_collector_test_module_not_found(client, requests_mock):
    requests_mock.get(f"{BASE_URL}/organizations", status_code=404, json={"errors": ["Not found"]})
    assert collector_test_module(client) == "The endpoint region is invalid."


def mock_main(mocker, command: str, params: dict, args: dict | None = None):
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "args", return_value=args or {})
    mocker.patch.object(demisto, "command", return_value=command)
    return mocker.patch(f"{INTEGRATION}.return_error")


def test_main_fetch_events_with_connector_credentials(ucp_auth, mocker, requests_mock):
    """
    Given: connector-brokered (UCP) credentials, an endpoint region and one event type.
    When:  running fetch-events.
    Then:  no legacy Authorization header is built, events are sent with vendor/product and the last run is saved.
    """
    mock_main(mocker, "fetch-events", {"organization_id": ORG_ID, "endpoint_region": "Europe", "event_types": ["API requests"]})
    mocker.patch.object(demisto, "getLastRun", return_value={})
    set_last_run = mocker.patch.object(demisto, "setLastRun")
    send = mocker.patch(f"{INTEGRATION}.send_events_to_xsiam")
    api_mock = requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/apiRequests", json=[{"ts": "2026-01-01T11:31:00Z"}])

    main()

    assert "Authorization" not in api_mock.last_request.headers
    assert send.call_args.kwargs == {"vendor": VENDOR, "product": PRODUCT}
    assert len(send.call_args.args[0]) == 1
    assert API_REQUESTS in set_last_run.call_args.args[0]


@pytest.mark.parametrize("params", [{"organization_id": ORG_ID}, {}])
def test_main_test_module(ucp_auth, mocker, requests_mock, params):
    """
    Given: connector-brokered credentials, with or without an Organization ID
           (the connector tests the connection before the Organization ID is entered).
    When:  running test-module.
    Then:  it succeeds.
    """
    mock_main(mocker, "test-module", params)
    return_results = mocker.patch(f"{INTEGRATION}.return_results")
    requests_mock.get(f"{BASE_URL}/organizations", json=[{"id": ORG_ID}])

    main()

    return_results.assert_called_once_with("ok")


def test_main_get_events(ucp_auth, mocker, requests_mock):
    mock_main(mocker, "cisco-meraki-get-events", {"organization_id": ORG_ID}, {"event_types": "API requests"})
    return_results = mocker.patch(f"{INTEGRATION}.return_results")
    requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/apiRequests", json=[{"ts": "2026-01-01T11:31:00Z"}])

    main()

    assert return_results.call_args.args[0][0].raw_response[0]["_source_log_type"] == API_REQUESTS


@pytest.mark.parametrize(
    "command, params, expected_error",
    [
        ("fetch-events", {}, "The Organization ID parameter is required."),
        ("cisco-meraki-get-events", {}, "The Organization ID parameter is required."),
        ("cisco-meraki-auth-test", {"organization_id": ORG_ID}, "is not implemented"),
        ("test-module", {"organization_id": ORG_ID, "endpoint_region": "Mars"}, "Unknown Cisco Meraki endpoint region"),
    ],
)
def test_main_reports_errors(ucp_auth, mocker, command, params, expected_error):
    """
    Given: a missing Organization ID, a removed OAuth command or an unknown endpoint region.
    When:  running the integration.
    Then:  the error is reported through return_error.
    """
    return_error = mock_main(mocker, command, params)

    main()

    assert expected_error in return_error.call_args.args[0]


def test_fetch_windowed_stops_at_the_page_limit_and_resumes(client, requests_mock, mocker):
    """
    Given: an endpoint that always returns a next page.
    When:  fetching with a large event budget.
    Then:  the fetch stops after MAX_PAGES_PER_CYCLE pages and saves the next page link to resume.
    """
    mocker.patch(f"{INTEGRATION}.MAX_PAGES_PER_CYCLE", 2)
    url = f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges"
    next_url = f"{url}?startingAfter=abc"
    requests_mock.get(
        url,
        [
            {"json": [config_change("2026-01-01T11:10:00Z", "1")], "headers": {"Link": f"<{next_url}>; rel=next"}},
            {"json": [config_change("2026-01-01T11:20:00Z", "2")], "headers": {"Link": f"<{next_url}>; rel=next"}},
        ],
    )
    events, state = fetch_windowed_events(client, WINDOWED_EVENT_TYPES[CONFIGURATION_CHANGES], {}, 1000, NOW)
    assert len(events) == 2
    assert requests_mock.call_count == 2
    assert state["next_url"] == next_url


def test_max_pages_per_cycle_is_bounded():
    assert 0 < MAX_PAGES_PER_CYCLE <= 1000


NETWORK_EVENTS_URL = f"{BASE_URL}/networks/N1/events"


def network_event(ts: str, label: str) -> dict:
    return {"occurredAt": ts, "label": label}


def test_fetch_single_network_events_same_second_over_cycles_sends_each_event_once(client, requests_mock):
    """
    Given: a cursor whose second keeps getting new events, and an API that returns that second again every cycle.
    When:  fetching the network over four cycles.
    Then:  every event is returned exactly once: the hashes of the earlier events at that second are carried over.
    """
    second = "2026-01-01T11:40:00Z"
    a, b, c = (network_event(second, label) for label in "abc")
    mock_networks(requests_mock, [{"id": "N1", "productTypes": ["switch"]}])
    requests_mock.get(
        NETWORK_EVENTS_URL,
        [{"json": {"events": page}} for page in ([a], [a, b], [a, b, c], [a, b, c])],
    )
    state: dict = {}
    returned = []
    for _ in range(4):
        events, state = fetch_network_events(client, [], state, 100, NOW)
        returned.extend(event["label"] for event in events)

    assert returned == ["a", "b", "c"]
    assert state["cursors"]["N1:switch"]["starting_after"] == second


def test_fetch_single_network_events_limit_splits_a_second_without_duplicates(client, requests_mock):
    """
    Given: three events in the same second and a budget of two events.
    When:  fetching the network over three cycles.
    Then:  the first cycle returns two, the second the third one, and the last cycle returns nothing again.
    """
    second = "2026-01-01T11:40:00Z"
    page = [network_event(second, label) for label in "abc"]
    mock_networks(requests_mock, [{"id": "N1", "productTypes": ["switch"]}])
    requests_mock.get(NETWORK_EVENTS_URL, json={"events": page})
    state: dict = {}
    per_cycle = []
    for _ in range(3):
        events, state = fetch_network_events(client, [], state, 2, NOW)
        per_cycle.append([event["label"] for event in events])

    assert per_cycle == [["a", "b"], ["c"], []]


def test_fetch_windowed_newest_first_split_drops_the_window_end_event_in_the_next_window(client, requests_mock):
    """
    Given: newest-first results with an event exactly at the window end, split over two cycles by the budget.
    When:  the window completes and the next window (which starts at that window end) returns the event again.
    Then:  the next window drops it, because the window-end hashes were gathered over both cycles.
    """
    url = f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges"
    at_end = config_change("2026-01-01T12:00:00Z", "at-end")
    older = config_change("2026-01-01T11:30:00Z", "older")
    newer = config_change("2026-01-01T12:30:00Z", "newer")
    requests_mock.get(url, [{"json": [at_end, older]}, {"json": [at_end, older]}, {"json": [newer, at_end]}])
    event_type = WINDOWED_EVENT_TYPES[CONFIGURATION_CHANGES]

    first, state = fetch_windowed_events(client, event_type, {"last_window_end": "2026-01-01T11:00:00Z"}, 1, NOW)
    second, state = fetch_windowed_events(client, event_type, state, 1, NOW)
    third, state = fetch_windowed_events(client, event_type, state, 100, NOW + timedelta(hours=1))

    assert [event["label"] for event in first] == ["at-end"]
    assert [event["label"] for event in second] == ["older"]
    assert [event["label"] for event in third] == ["newer"]


def test_organization_change_refreshes_a_valid_network_cache(client, requests_mock):
    """
    Given: network events state of another organization, with a network cache that has not expired.
    When:  fetching.
    Then:  the state starts fresh: the network list is refreshed and only the new organization's networks are fetched.
    """
    networks = mock_networks(requests_mock, [{"id": "N1", "productTypes": ["switch"]}])
    requests_mock.get(NETWORK_EVENTS_URL, json={"events": []})
    last_run = {
        NETWORK_EVENTS: {
            "organization_id": "old-org",
            "base_url": client._base_url,
            "network_cache": {"updated_at": format_meraki_time(NOW), "networks": [{"id": "OLD", "productTypes": ["switch"]}]},
            "cursors": {"OLD:switch": {"starting_after": "2026-01-01T11:00:00Z"}},
        }
    }

    _, next_run, errors = fetch_events_by_type(client, [NETWORK_EVENTS], [], last_run, 10, NOW)

    assert not errors
    assert networks.called
    assert set(next_run[NETWORK_EVENTS]["cursors"]) == {"N1:switch"}
    assert next_run[NETWORK_EVENTS]["organization_id"] == ORG_ID


def test_region_change_drops_the_saved_page_link(client, requests_mock):
    """
    Given: a windowed state saved for another region (base URL), with a page link on that host.
    When:  fetching.
    Then:  the state starts fresh on the current base URL instead of failing on the saved link every cycle.
    """
    mock = requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/configurationChanges", json=[])
    last_run = {
        CONFIGURATION_CHANGES: {
            "organization_id": ORG_ID,
            "base_url": "https://api.meraki.ca/api/v1",
            "next_url": "https://api.meraki.ca/api/v1/organizations/123/configurationChanges?startingAfter=abc",
            "window_start": "2026-01-01T10:00:00Z",
            "window_end": "2026-01-01T10:30:00Z",
        }
    }

    _, next_run, errors = fetch_events_by_type(client, [CONFIGURATION_CHANGES], [], last_run, 10, NOW)

    assert not errors
    assert mock.last_request.qs["t0"] == [format_meraki_time(NOW - timedelta(hours=1)).lower()]
    assert next_run[CONFIGURATION_CHANGES]["base_url"] == client._base_url
    assert "next_url" not in next_run[CONFIGURATION_CHANGES]


def test_fetch_network_events_time_budget_saves_finished_cursors_and_continues(client, requests_mock, mocker):
    """
    Given: three networks, and a time budget that runs out while the first one is fetched.
    When:  fetching network events, then fetching again.
    Then:  the first network's cursor is saved, the others are not started, and the next cycle starts at the second one.
    """
    clock = [0.0]
    mocker.patch(f"{INTEGRATION}.time.monotonic", side_effect=lambda: clock[0])
    mock_networks(requests_mock, [{"id": f"N{i}", "productTypes": ["switch"]} for i in (1, 2, 3)])

    def n1_events(request, context):
        clock[0] = 100.0  # the budget runs out while N1 is fetched
        return {"events": [network_event("2026-01-01T11:40:00Z", "n1")]}

    requests_mock.get(f"{BASE_URL}/networks/N1/events", json=n1_events)
    n2 = requests_mock.get(f"{BASE_URL}/networks/N2/events", json={"events": []})
    n3 = requests_mock.get(f"{BASE_URL}/networks/N3/events", json={"events": []})

    events, state = fetch_network_events(client, [], {}, 100, NOW, deadline=50.0)

    assert [event["label"] for event in events] == ["n1"]
    assert state["cursors"]["N1:switch"]["starting_after"] == "2026-01-01T11:40:00Z"
    assert not n2.called
    assert not n3.called
    assert state["rotation"] == 1

    fetch_network_events(client, [], state, 100, NOW)
    events_requests = [request.path for request in requests_mock.request_history if request.path.endswith("/events")]
    assert events_requests[1] == "/api/v1/networks/n2/events"


def test_fetch_network_events_network_found_on_refresh_starts_at_the_previous_refresh(client, requests_mock):
    """
    Given: an expired network cache from 25 hours ago, and a refresh that finds a new network N2.
    When:  fetching network events.
    Then:  N2 starts at the previous refresh time, not at now - 1 hour, so its events since then are not skipped.
    """
    previous_refresh = format_meraki_time(NOW - timedelta(hours=25))
    mock_networks(requests_mock, [{"id": "N1", "productTypes": ["switch"]}, {"id": "N2", "productTypes": ["switch"]}])
    requests_mock.get(NETWORK_EVENTS_URL, json={"events": []})
    n2 = requests_mock.get(f"{BASE_URL}/networks/N2/events", json={"events": []})
    state = {
        "network_cache": {"updated_at": previous_refresh, "networks": [{"id": "N1", "productTypes": ["switch"]}]},
        "cursors": {"N1:switch": {"starting_after": "2026-01-01T11:50:00Z"}},
    }

    _, new_state = fetch_network_events(client, [], state, 100, NOW)

    assert n2.last_request.qs["startingafter"] == [previous_refresh.lower()]
    assert new_state["cursors"]["N1:switch"]["starting_after"] == "2026-01-01T11:50:00Z"


def test_get_events_command_applies_the_time_range_to_network_events(client, requests_mock):
    """
    Given: start_time and end_time arguments.
    When:  running cisco-meraki-get-events for network events.
    Then:  the network events request starts after start_time and ends before end_time.
    """
    mock_networks(requests_mock, [{"id": "N1", "productTypes": ["switch"]}])
    mock = requests_mock.get(NETWORK_EVENTS_URL, json={"events": []})
    get_events_command(
        client,
        {"event_types": "Network events", "start_time": "2026-01-01T08:00:00Z", "end_time": "2026-01-01T09:00:00Z"},
        [],
    )
    assert mock.last_request.qs["startingafter"] == ["2026-01-01t08:00:00z"]
    assert mock.last_request.qs["endingbefore"] == ["2026-01-01t09:00:00z"]


def test_list_networks_follows_next_links(client, requests_mock):
    """
    Given: a networks endpoint that returns two pages, linked with rel=next.
    When:  listing the networks.
    Then:  the networks from both pages are returned.
    """
    next_url = f"{BASE_URL}/organizations/{ORG_ID}/networks?startingAfter=N1"
    requests_mock.get(next_url, json=[{"id": "N2"}], complete_qs=True)
    requests_mock.get(
        f"{BASE_URL}/organizations/{ORG_ID}/networks?perPage=100000",
        json=[{"id": "N1"}],
        headers={"Link": f'<{next_url}>; rel="next"'},
        complete_qs=True,
    )
    assert [network["id"] for network in client.list_networks()] == ["N1", "N2"]


def test_get_events_command_uses_end_time(client, requests_mock):
    """
    Given: start_time and end_time arguments.
    When:  running cisco-meraki-get-events.
    Then:  the window is [start_time, end_time].
    """
    mock = requests_mock.get(f"{BASE_URL}/organizations/{ORG_ID}/apiRequests", json=[])
    get_events_command(
        client,
        {"event_types": "API requests", "start_time": "2026-01-01T10:00:00Z", "end_time": "2026-01-01T11:00:00Z"},
        [],
    )
    assert mock.last_request.qs["t0"] == ["2026-01-01t10:00:00z"]
    assert mock.last_request.qs["t1"] == ["2026-01-01t11:00:00z"]
