import json
from datetime import datetime, UTC
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from CommonServerPython import DemistoException, IncidentSeverity

import DERSecSentry
from DERSecSentry import (
    Client,
    alert_list_command,
    build_client,
    collect_findings,
    cve_finding_list_command,
    device_get_command,
    device_list_command,
    fetch_events,
    fetch_incidents,
    fetch_state,
    finding_list_command,
    finding_to_incident,
    get_events_command,
    pick_sentry_id,
    resolve_sentry_ids,
    resolve_token_url,
    retry_after_seconds,
    site_list_command,
)

BASE = "https://api.example.com/v1"
FEED = f"{BASE}/sentries/example-cloud/ocsf/findings/feed"
TOKEN = "dsk_cloud_abcdefghijklmnop_secretsecretsecret"
NOW = datetime(2026, 11, 22, 12, 0, 0, tzinfo=UTC)
TEST_DATA = Path(__file__).parent / "test_data"


def query(request) -> dict:
    """Return the query parameters of a recorded request, with their case kept."""
    return parse_qs(urlparse(request.url).query)


def load(name: str) -> dict:
    return json.loads((TEST_DATA / name).read_text(encoding="utf-8"))


@pytest.fixture
def client() -> Client:
    return Client(base_url=BASE, verify=True, proxy=False, access_token=TOKEN)


def token_params(**extra) -> dict:
    return {"url": BASE, "auth_method": "Access token", "access_token": {"password": TOKEN}, **extra}


def client_credentials_params(**extra) -> dict:
    return {
        "url": BASE,
        "auth_method": "OAuth 2.0 client credentials",
        "client_credentials": {"identifier": "client-1", "password": "client-secret"},
        "token_url": "/oauth2/token",
        **extra,
    }


# Credentials and client


def test_build_client_requires_https_base_url():
    with pytest.raises(DemistoException, match="HTTPS"):
        build_client(token_params(url="http://api.example.com/v1"))


def test_build_client_requires_access_token():
    with pytest.raises(DemistoException, match="access token"):
        build_client({"url": BASE, "auth_method": "Access token", "access_token": {}})


def test_build_client_requires_client_secret_for_client_credentials():
    params = client_credentials_params(client_credentials={"identifier": "client-1", "password": ""})
    with pytest.raises(DemistoException, match="client ID and client secret"):
        build_client(params)


@pytest.mark.parametrize(
    "token_url, expected",
    [
        ("/oauth2/token", "https://api.example.com/oauth2/token"),
        ("https://auth.example.com/token", "https://auth.example.com/token"),
    ],
)
def test_resolve_token_url_accepts_path_or_https_url(token_url, expected):
    assert resolve_token_url(BASE, token_url) == expected


PLAIN_HTTP_ENDPOINT = "http://auth.example.com/token"


@pytest.mark.parametrize("endpoint", ["", PLAIN_HTTP_ENDPOINT])
def test_resolve_token_url_refuses_missing_or_plain_http(endpoint):
    with pytest.raises(DemistoException):
        resolve_token_url(BASE, endpoint)


def test_access_token_is_sent_as_bearer(requests_mock, client):
    requests_mock.get(f"{BASE}/whoami", json=load("whoami.json"))
    client.whoami()
    assert requests_mock.last_request.headers["Authorization"] == f"Bearer {TOKEN}"


def test_client_credentials_token_is_requested_once_with_basic_auth(requests_mock):
    token_route = requests_mock.post(
        "https://api.example.com/oauth2/token", json={"access_token": "issued-token", "token_type": "Bearer", "expires_in": 300}
    )
    requests_mock.get(f"{BASE}/whoami", json=load("whoami.json"))
    client = build_client(client_credentials_params(oauth_scope="alerts:read"))
    client.whoami()
    client.whoami()
    assert token_route.call_count == 1
    token_request = token_route.last_request
    assert token_request.headers["Authorization"].startswith("Basic ")
    assert "grant_type=client_credentials" in token_request.text
    assert "scope=alerts%3Aread" in token_request.text
    assert requests_mock.last_request.headers["Authorization"] == "Bearer issued-token"


def test_client_credentials_refusal_does_not_reveal_the_secret(requests_mock):
    requests_mock.post("https://api.example.com/oauth2/token", status_code=401, json={"error": "invalid_client"})
    client = build_client(client_credentials_params())
    with pytest.raises(DemistoException) as error:
        client.whoami()
    assert "refused the client credentials" in str(error.value)
    assert "client-secret" not in str(error.value)


def test_client_credentials_requires_a_bearer_token(requests_mock):
    requests_mock.post("https://api.example.com/oauth2/token", json={"access_token": "x", "token_type": "mac"})
    client = build_client(client_credentials_params())
    with pytest.raises(DemistoException, match="bearer"):
        client.whoami()


def test_whoami_returns_none_when_the_api_has_no_whoami(requests_mock, client):
    requests_mock.get(f"{BASE}/whoami", status_code=404, json={"detail": "Not Found"})
    assert client.whoami() is None


def test_forbidden_response_does_not_reveal_the_token(requests_mock, client):
    requests_mock.get(f"{BASE}/sentries/example-cloud/sites", status_code=403, json={"message": "Missing scope assets:read"})
    with pytest.raises(DemistoException) as error:
        client.list_sites("example-cloud")
    assert "Missing scope assets:read" in str(error.value)
    assert TOKEN not in str(error.value)


@pytest.mark.parametrize("header, expected", [("30", 30), ("", 60), ("not-a-number", 60), ("99999", 3600), ("0", 1)])
def test_retry_after_seconds_is_bounded_with_a_default(requests_mock, header, expected):
    import requests

    requests_mock.get("https://api.example.com/x", status_code=429, headers={"Retry-After": header} if header else {})
    assert retry_after_seconds(requests.get("https://api.example.com/x")) == expected


# Sentry deployment selection


def test_resolve_sentry_ids_prefers_the_configured_list(requests_mock, client):
    assert resolve_sentry_ids(client, ["a", "b"]) == ["a", "b"]
    assert not requests_mock.called


def test_resolve_sentry_ids_uses_whoami_when_none_configured(requests_mock, client):
    requests_mock.get(f"{BASE}/whoami", json=load("whoami.json"))
    assert resolve_sentry_ids(client, []) == ["example-cloud"]


def test_resolve_sentry_ids_needs_a_list_without_whoami(requests_mock, client):
    requests_mock.get(f"{BASE}/whoami", status_code=404)
    with pytest.raises(DemistoException, match="Sentry deployment IDs"):
        resolve_sentry_ids(client, [])


def test_pick_sentry_id_needs_the_argument_for_several_deployments(client):
    with pytest.raises(DemistoException, match="several Sentry deployments"):
        pick_sentry_id(client, {}, ["a", "b"])
    assert pick_sentry_id(client, {"sentry_id": "b"}, ["a", "b"]) == "b"
    assert pick_sentry_id(client, {}, ["a"]) == "a"


# Fetch


def test_first_fetch_reads_pages_until_the_feed_is_drained_and_drops_repeats(requests_mock, client):
    route = requests_mock.get(FEED, [{"json": load("feed_page_1.json")}, {"json": load("feed_page_2.json")}])
    findings, next_run = collect_findings(client, ["example-cloud"], {}, "24 hours", 1000, 100, now=NOW)
    uids = [finding["finding_info"]["uid"] for _, finding in findings]
    assert uids == ["alert-4711", "alert-4712", "alert-4713"]
    first, second = route.request_history
    assert "since" in query(first)
    assert "cursor" not in query(first)
    assert query(second)["cursor"] == ["YTE6NDcxMg"]
    state = next_run["sentries"]["example-cloud"]
    assert state["cursor"] == "YTE6NDcxNQ"
    assert "since" not in state
    assert state["last_time"] == 1795200250000
    assert state["seen"] == ["alert-4711", "alert-4712", "alert-4713"]


def test_next_fetch_continues_from_the_stored_cursor(requests_mock, client):
    route = requests_mock.get(FEED, json=load("feed_empty.json"))
    last_run = {"sentries": {"example-cloud": {"cursor": "YTE6NDcxNQ", "seen": ["alert-4713"], "last_time": 1}}}
    findings, next_run = collect_findings(client, ["example-cloud"], last_run, "24 hours", 1000, 100, now=NOW)
    assert findings == []
    assert query(route.last_request)["cursor"] == ["YTE6NDcxNQ"]
    assert next_run["sentries"]["example-cloud"]["seen"] == ["alert-4713"]


def test_fetch_stops_at_the_maximum_after_a_whole_page(requests_mock, client):
    route = requests_mock.get(FEED, [{"json": load("feed_page_1.json")}, {"json": load("feed_page_2.json")}])
    findings, next_run = collect_findings(client, ["example-cloud"], {}, "24 hours", 1, 2, now=NOW)
    assert len(findings) == 2
    assert route.call_count == 1
    assert next_run["sentries"]["example-cloud"]["cursor"] == "YTE6NDcxMg"


def test_rate_limit_stops_the_fetch_and_waits_for_retry_after(requests_mock, client):
    requests_mock.get(FEED, [{"json": load("feed_page_1.json")}, {"status_code": 429, "headers": {"Retry-After": "120"}}])
    findings, next_run = collect_findings(client, ["example-cloud"], {}, "24 hours", 1000, 100, now=NOW)
    assert len(findings) == 2
    assert next_run["retry_at"] == int(NOW.timestamp()) + 120
    assert next_run["sentries"]["example-cloud"]["cursor"] == "YTE6NDcxMg"

    calls_before = requests_mock.call_count
    findings, waiting_run = collect_findings(client, ["example-cloud"], next_run, "24 hours", 1000, 100, now=NOW)
    assert findings == []
    assert requests_mock.call_count == calls_before
    assert waiting_run["retry_at"] == next_run["retry_at"]


def test_rejected_cursor_restarts_from_the_last_finding_time(requests_mock, client):
    route = requests_mock.get(
        FEED, [{"status_code": 422, "json": {"detail": "invalid cursor"}}, {"json": load("feed_page_2.json")}]
    )
    last_run = {"sentries": {"example-cloud": {"cursor": "broken", "seen": ["alert-4712"], "last_time": 1795200190000}}}
    findings, next_run = collect_findings(client, ["example-cloud"], last_run, "24 hours", 1000, 100, now=NOW)
    assert [finding["finding_info"]["uid"] for _, finding in findings] == ["alert-4713"]
    retry = route.request_history[1]
    assert "cursor" not in query(retry)
    assert query(retry)["since"] == ["2026-11-20T18:43:10.000Z"]
    assert next_run["sentries"]["example-cloud"]["cursor"] == "YTE6NDcxNQ"


def test_one_failing_deployment_does_not_stop_the_others(requests_mock, client):
    requests_mock.get(f"{BASE}/sentries/broken/ocsf/findings/feed", status_code=403, json={"message": "Not covered"})
    requests_mock.get(FEED, json=load("feed_page_2.json"))
    findings, _ = collect_findings(client, ["broken", "example-cloud"], {}, "24 hours", 1000, 100, now=NOW)
    assert {sentry for sentry, _ in findings} == {"example-cloud"}


def test_fetch_fails_when_every_deployment_fails(requests_mock, client):
    requests_mock.get(FEED, status_code=403, json={"message": "Not covered"})
    with pytest.raises(DemistoException, match="Reading the findings feed failed"):
        collect_findings(client, ["example-cloud"], {}, "24 hours", 1000, 100, now=NOW)


def test_seen_ids_are_bounded(requests_mock, client, mocker):
    mocker.patch.object(DERSecSentry, "SEEN_UID_LIMIT", 2)
    requests_mock.get(FEED, [{"json": load("feed_page_1.json")}, {"json": load("feed_page_2.json")}])
    _, next_run = collect_findings(client, ["example-cloud"], {}, "24 hours", 1000, 100, now=NOW)
    assert next_run["sentries"]["example-cloud"]["seen"] == ["alert-4712", "alert-4713"]


def test_fetch_events_keeps_the_finding_and_adds_event_time(requests_mock, client):
    requests_mock.get(FEED, json=load("feed_page_2.json"))
    events, _ = fetch_events(client, {"max_events_fetch": "10"}, ["example-cloud"], {})
    finding = load("feed_page_2.json")["findings"][0]
    assert events[0] == {**finding, "_time": "2026-11-20T18:43:10.000Z"}


def test_fetch_incidents_applies_the_minimum_severity(requests_mock, client):
    requests_mock.get(FEED, [{"json": load("feed_page_1.json")}, {"json": load("feed_page_2.json")}])
    incidents, _ = fetch_incidents(client, {"min_severity": "High"}, ["example-cloud"], {})
    assert [incident["name"] for incident in incidents] == [
        "DERSec Sentry - SunSpec WMaxLimPct write above limit",
        "DERSec Sentry - DNP3 direct operate from an unexpected master",
    ]


def test_incident_uses_the_title_when_the_description_is_empty():
    finding = load("feed_page_2.json")["findings"][1]
    incident = finding_to_incident("example-cloud", finding)
    assert incident["details"] == "NoOutputWhileRunning"
    assert incident["severity"] == IncidentSeverity.LOW
    assert incident["occurred"] == "2026-11-20T18:44:10.000Z"
    assert json.loads(incident["rawJSON"]) == finding
    assert incident["labels"] == [{"type": "DERSec Sentry deployment", "value": "example-cloud"}]
    assert "CustomFields" not in incident


def test_incident_carries_the_signature_number_of_a_signature_match():
    finding = load("feed_page_1.json")["findings"][1]
    incident = finding_to_incident("example-cloud", finding)
    assert incident["CustomFields"] == {"dersecsentrysignatureid": "3700105"}
    assert incident["severity"] == IncidentSeverity.HIGH


# Commands


def test_alert_list_sends_bounded_filters(requests_mock, client):
    route = requests_mock.get(f"{BASE}/sentries/example-cloud/alerts", json=load("alerts.json"))
    result = alert_list_command(client, {"limit": "900", "severity": "high", "hours": "24"}, ["example-cloud"])
    assert query(route.last_request) == {
        "size": ["500"],
        "from": ["0"],
        "sort": ["desc"],
        "severity_label": ["high"],
        "hours": ["24"],
    }
    assert result.outputs_prefix == "DERSecSentry.Alert"
    assert result.outputs[0]["sentry_id"] == "example-cloud"
    assert result.outputs[0]["id"] == 4711


def test_finding_list_returns_findings(requests_mock, client):
    route = requests_mock.get(f"{BASE}/sentries/example-cloud/ocsf/findings", json=load("findings.json"))
    result = finding_list_command(client, {"class_uid": "2004", "limit": "5"}, ["example-cloud"])
    assert query(route.last_request) == {"class_uid": ["2004"], "size": ["5"]}
    assert result.outputs[0]["finding_info"]["uid"] == "alert-4711"
    assert "alert-4711" in result.readable_output


def test_site_list_returns_sites(requests_mock, client):
    requests_mock.get(f"{BASE}/sentries/example-cloud/sites", json=load("sites.json"))
    result = site_list_command(client, {}, ["example-cloud"])
    assert result.outputs == [{**load("sites.json")["sites"][0], "sentry_id": "example-cloud"}]


def test_device_list_repeats_list_filters(requests_mock, client):
    route = requests_mock.get(f"{BASE}/sentries/example-cloud/devices", json=load("devices.json"))
    result = device_list_command(client, {"vendor": "A,B", "site_id": "site-solar"}, ["example-cloud"])
    assert query(route.last_request)["vendor"] == ["A", "B"]
    assert query(route.last_request)["site_id"] == ["site-solar"]
    assert query(route.last_request)["page_size"] == ["50"]
    assert result.outputs[0]["id"] == "inv-12"


def test_device_get_quotes_path_values(requests_mock, client):
    route = requests_mock.get(f"{BASE}/sentries/example-cloud/sites/site%2Fsolar/devices/inv-12", json=load("device.json"))
    result = device_get_command(client, {"site_id": "site/solar", "device_id": "inv-12"}, ["example-cloud"])
    assert route.called
    assert result.outputs["site_id"] == "site/solar"
    assert result.outputs["firmware_version"] == "1.2.3"


def test_device_get_needs_site_and_device(client):
    with pytest.raises(DemistoException, match="site_id and device_id"):
        device_get_command(client, {"device_id": "inv-12"}, ["example-cloud"])


def test_cve_finding_list_sends_filters(requests_mock, client):
    route = requests_mock.get(f"{BASE}/sentries/example-cloud/cve-findings", json=load("cve_findings.json"))
    result = cve_finding_list_command(client, {"min_cvss": "7", "device_id": "inv-12"}, ["example-cloud"])
    assert query(route.last_request) == {"device_id": ["inv-12"], "min_cvss": ["7"], "limit": ["50"]}
    assert result.outputs[0]["cve_id"] == "CVE-2025-0001"


def test_get_events_reads_one_page_from_the_requested_time(requests_mock, client):
    route = requests_mock.get(FEED, json=load("feed_page_1.json"))
    events, result = get_events_command(client, {"since": "2026-11-20T00:00:00Z", "limit": "2"}, ["example-cloud"])
    assert query(route.last_request) == {"limit": ["2"], "since": ["2026-11-20T00:00:00Z"]}
    assert len(events) == 2
    assert "alert-4712" in result.readable_output


# Test module


def test_test_module_passes_with_whoami(requests_mock, client):
    requests_mock.get(f"{BASE}/whoami", json=load("whoami.json"))
    assert DERSecSentry.test_module(client, {"isFetchEvents": True}, []) == "ok"


def test_test_module_names_deployments_the_credential_does_not_reach(requests_mock, client):
    requests_mock.get(f"{BASE}/whoami", json=load("whoami.json"))
    assert "other" in DERSecSentry.test_module(client, {}, ["example-cloud", "other"])


def test_test_module_needs_alerts_read_for_fetching(requests_mock, client):
    requests_mock.get(f"{BASE}/whoami", json={**load("whoami.json"), "scopes": ["assets:read"]})
    assert "alerts:read" in DERSecSentry.test_module(client, {"isFetch": True}, [])


def test_test_module_without_whoami_needs_deployment_ids(requests_mock, client):
    requests_mock.get(f"{BASE}/whoami", status_code=404)
    assert "Set the Sentry deployment IDs" in DERSecSentry.test_module(client, {}, [])


def test_test_module_without_whoami_reads_each_configured_feed(requests_mock, client):
    requests_mock.get(f"{BASE}/whoami", status_code=404)
    route = requests_mock.get(FEED, json=load("feed_empty.json"))
    assert DERSecSentry.test_module(client, {}, ["example-cloud"]) == "ok"
    assert query(route.last_request)["limit"] == ["1"]


def test_fetch_events_and_incidents_keep_separate_cursors(requests_mock, client):
    requests_mock.get(FEED, json=load("feed_page_2.json"))
    _, after_events = fetch_events(client, {}, ["example-cloud"], {})
    _, after_both = fetch_incidents(client, {}, ["example-cloud"], after_events)
    assert set(after_both) == {"events", "incidents"}
    assert after_both["events"] == after_events["events"]
    incidents, _ = fetch_incidents(client, {}, ["example-cloud"], after_events)
    assert incidents, "the issue fetch must not skip findings the event fetch already read"


@pytest.mark.parametrize(
    "version, owner, other",
    [
        ({"platform": "x2"}, "events", "incidents"),
        ({"platform": "unified_platform", "module": "x3"}, "events", "incidents"),
        ({"platform": "xsoar"}, "incidents", "events"),
    ],
)
def test_last_run_written_before_the_state_keys_belongs_to_the_fetch_that_wrote_it(mocker, version, owner, other):
    mocker.patch.object(DERSecSentry.demisto, "demistoVersion", return_value=version)
    legacy = {"sentries": {"example-cloud": {"cursor": "YTE6NDcxNQ"}}}
    assert fetch_state(legacy, owner) == legacy
    assert fetch_state(legacy, other) == {}
    assert fetch_state({"events": legacy}, "incidents") == {}
    assert fetch_state({}, "events") == {}


def test_new_fetch_type_keeps_the_legacy_cursor_of_the_other(mocker, requests_mock, client):
    mocker.patch.object(DERSecSentry.demisto, "demistoVersion", return_value={"platform": "x2"})
    requests_mock.get(FEED, json=load("feed_page_2.json"))
    legacy = {"sentries": {"example-cloud": {"cursor": "YTE6NDcxNQ"}}}
    incidents, next_run = fetch_incidents(client, {}, ["example-cloud"], legacy)
    assert incidents, "a newly enabled issue fetch must start from the first fetch time, not the event cursor"
    assert next_run["events"] == legacy
    assert query(requests_mock.request_history[0]).get("cursor") is None