"""Unit tests for the Kaspersky TIP integration."""

import KasperskyTIP as mod
import pytest
from CommonServerPython import Common, DemistoException


# --- zone_to_dbot_score ----------------------------------------------------


def test_zone_to_dbot_score_red():
    score, verdict = mod.zone_to_dbot_score("Red")
    assert score == Common.DBotScore.BAD
    assert verdict == "Malicious"


def test_zone_to_dbot_score_yellow():
    score, verdict = mod.zone_to_dbot_score("Yellow")
    assert score == Common.DBotScore.SUSPICIOUS


def test_zone_to_dbot_score_grey():
    score, verdict = mod.zone_to_dbot_score("Grey")
    assert score == Common.DBotScore.SUSPICIOUS


def test_zone_to_dbot_score_green():
    score, verdict = mod.zone_to_dbot_score("Green")
    assert score == Common.DBotScore.GOOD


def test_zone_to_dbot_score_threat_score_fallback_bad():
    score, verdict = mod.zone_to_dbot_score(None, threat_score=80)
    assert score == Common.DBotScore.BAD


def test_zone_to_dbot_score_threat_score_fallback_suspicious():
    score, verdict = mod.zone_to_dbot_score(None, threat_score=55)
    assert score == Common.DBotScore.SUSPICIOUS


def test_zone_to_dbot_score_unknown():
    score, verdict = mod.zone_to_dbot_score(None, threat_score=10)
    assert score == Common.DBotScore.NONE


# --- _title_case_camel -----------------------------------------------------


def test_title_case_camel_known_map():
    assert mod._title_case_camel("compromisedAccount") == "Compromised account"


def test_title_case_camel_generic():
    assert mod._title_case_camel("externalPerimeter") == "External perimeter"


def test_title_case_camel_empty():
    assert mod._title_case_camel("") == ""


# --- _to_incident ----------------------------------------------------------


def test_to_incident_mapping():
    notif = {
        "id": "123",
        "name": "Test threat",
        "risk": "High",
        "category": "compromisedAccount",
        "date": 1733000000,
    }
    inc = mod._to_incident(notif)
    assert inc["name"] == "[High] Test threat"
    assert inc["severity"] == 3
    assert inc["type"] == "Compromised account"
    labels = {label["type"]: label["value"] for label in inc["labels"]}
    assert labels["Category"] == "Compromised account"
    assert labels["Risk"] == "High"
    assert labels["ThreatID"] == "123"


def test_to_incident_defaults():
    inc = mod._to_incident({"id": "9"})
    assert inc["type"] == "Kaspersky DFI"
    assert inc["severity"] == 1


# --- severity map ----------------------------------------------------------


def test_severity_map_values():
    assert mod.SEVERITY_MAP["Critical"] == 4
    assert mod.SEVERITY_MAP["High"] == 3
    assert mod.SEVERITY_MAP["Medium"] == 2
    assert mod.SEVERITY_MAP["Low"] == 1
    assert mod.SEVERITY_MAP["Info"] == 0
    assert mod.SEVERITY_MAP["NA"] == 1


# --- fetch_incidents -------------------------------------------------------


class FakeClient(mod.Client):
    """Stand-in for mod.Client overriding get_threats() only.

    Subclasses the real Client so the type checker stays happy, but bypasses
    __init__ (no real base_url/token/BaseClient) and returns canned
    notifications, so we exercise the pure fetch logic without HTTP calls.
    """

    def __init__(self, notifications):
        # Deliberately do NOT call super().__init__(): avoid BaseClient setup.
        self._notifications = notifications
        self.received_windows = []

    def get_threats(self, date_start=None, date_end=None):
        self.received_windows.append((date_start, date_end))
        return self._notifications


def test_fetch_incidents_first_run_backfill(monkeypatch):
    now = 1600000000
    monkeypatch.setattr(mod.time, "time", lambda: now)
    first_fetch_days = 2

    notif = {"id": "n1", "name": "First", "risk": "High", "category": "malware", "date": now - 100}
    fake = FakeClient([notif])

    incidents, next_run = mod.fetch_incidents(fake, {}, first_fetch_days, 200)

    # First run: window opens first_fetch_days ago (no last_fetched).
    assert fake.received_windows[0][0] == now - (first_fetch_days * 86400)
    assert fake.received_windows[0][1] == now

    assert len(incidents) == 1
    assert incidents[0]["name"] == "[High] First"
    assert next_run["last_fetched"] == notif["date"]
    assert "n1" in next_run["seen_ids"]


def test_fetch_incidents_skips_already_seen(monkeypatch):
    now = 1600000000
    monkeypatch.setattr(mod.time, "time", lambda: now)
    notif = {"id": "n1", "name": "First", "risk": "High", "category": "malware", "date": now - 100}
    fake = FakeClient([notif])

    # seen_ids already contains n1 -> no new incident this run.
    incidents, next_run = mod.fetch_incidents(fake, {"last_fetched": now - 1000, "seen_ids": ["n1"]}, 2, 200)

    assert incidents == []
    assert next_run["seen_ids"] == ["n1"]


def test_fetch_incidents_respects_max_incidents(monkeypatch):
    now = 1600000000
    monkeypatch.setattr(mod.time, "time", lambda: now)
    notifs = [
        {"id": f"n{i}", "name": f"T{i}", "risk": "Medium", "category": "malware", "date": now - (1000 - i)} for i in range(10)
    ]
    fake = FakeClient(notifs)

    incidents, next_run = mod.fetch_incidents(fake, {}, 2, max_incidents=3)

    assert len(incidents) == 3
    assert len(next_run["seen_ids"]) == 3


def test_fetch_incidents_filters_out_of_window(monkeypatch):
    now = 1600000000
    monkeypatch.setattr(mod.time, "time", lambda: now)

    in_window = {"id": "inside", "name": "Inside", "risk": "Low", "category": "malware", "date": now - 100}
    too_old = {"id": "old", "name": "Old", "risk": "Low", "category": "malware", "date": now - 9999999}
    too_new = {"id": "future", "name": "Future", "risk": "Low", "category": "malware", "date": now + 9999999}

    fake = FakeClient([in_window, too_old, too_new])

    incidents, next_run = mod.fetch_incidents(fake, {}, 2, 200)

    ids = [i["labels"][2]["value"] for i in incidents]
    assert ids == ["inside"]


def test_fetch_incidents_advances_last_fetched(monkeypatch):
    now = 1600000000
    monkeypatch.setattr(mod.time, "time", lambda: now)
    n_early = {"id": "a", "name": "A", "risk": "Low", "category": "malware", "date": now - 500}
    n_late = {"id": "b", "name": "B", "risk": "Low", "category": "malware", "date": now - 50}
    fake = FakeClient([n_early, n_late])

    incidents, next_run = mod.fetch_incidents(fake, {}, 2, 200)

    assert len(incidents) == 2
    assert next_run["last_fetched"] == n_late["date"]
    assert set(next_run["seen_ids"]) == {"a", "b"}


def test_fetch_incidents_deduplicates_across_runs(monkeypatch):
    now = 1600000000
    monkeypatch.setattr(mod.time, "time", lambda: now)
    fake = FakeClient(
        [
            {"id": "a", "name": "A", "risk": "Low", "category": "malware", "date": now - 500},
            {"id": "b", "name": "B", "risk": "Low", "category": "malware", "date": now - 50},
        ]
    )

    _, run1 = mod.fetch_incidents(fake, {}, 2, 200)

    incidents2, run2 = mod.fetch_incidents(fake, run1, 2, 200)
    assert incidents2 == []
    assert set(run2["seen_ids"]) == {"a", "b"}


# --- commands (HTTP mocked) ------------------------------------------------

BASE_URL = "https://tip.example.com/api"


@pytest.fixture
def client():
    return mod.Client(base_url=BASE_URL, api_token="token")


def test_lookup_404_returns_empty(client, requests_mock):
    """
    Given: Kaspersky has no data for an object (HTTP 404).
    When: Calling Client.lookup.
    Then: An empty dict is returned instead of an error.
    """
    requests_mock.get(f"{BASE_URL}/hash/abc", status_code=404)
    assert client.lookup("/hash/abc", mod.HASH_SECTIONS) == {}


@pytest.mark.parametrize(
    "status_code, message",
    [(451, "Terms and Conditions not accepted"), (402, "license expired")],
)
def test_lookup_handled_errors(client, requests_mock, status_code, message):
    """
    Given: The Threat Lookup API returns HTTP 451 or 402.
    When: Calling Client.lookup.
    Then: A DemistoException with a clear message is raised.
    """
    requests_mock.get(f"{BASE_URL}/hash/abc", status_code=status_code)
    with pytest.raises(DemistoException, match=message):
        client.lookup("/hash/abc", mod.HASH_SECTIONS)


def test_file_reputation_command(client, requests_mock):
    """
    Given: Two file hashes, one in the Red zone and one unknown to Kaspersky.
    When: Running the file command.
    Then: One result is returned per hash, with the matching DBot score.
    """
    sha256 = "a" * 64
    requests_mock.get(
        f"{BASE_URL}/hash/{sha256}",
        json={
            "Zone": "Red",
            "FileGeneralInfo": {"Sha256": sha256, "Md5": "b" * 32, "Size": 10},
            "DetectionsInfo": [{"DetectionName": "Trojan.Win32.Test", "Zone": "Red"}],
        },
    )
    requests_mock.get(f"{BASE_URL}/hash/{'c' * 32}", status_code=404)

    results = mod.file_reputation_command(client, {"file": f"{sha256},{'c' * 32}"}, "A - Completely reliable")

    assert len(results) == 2
    file_context = results[0].outputs[mod.FILE_CONTEXT_KEY]
    assert file_context["Verdict"] == "Malicious"
    assert file_context["DetectionName"] == "Trojan.Win32.Test"
    assert results[0].indicator.dbot_score.score == Common.DBotScore.BAD
    assert results[1].indicator.dbot_score.score == Common.DBotScore.NONE


def test_ip_reputation_command(client, requests_mock):
    """
    Given: An IP in the Green zone.
    When: Running the ip command.
    Then: The IP context and a Good DBot score are returned.
    """
    requests_mock.get(
        f"{BASE_URL}/ip/1.2.3.4",
        json={"Zone": "Green", "IpGeneralInfo": {"ThreatScore": 0, "CountryCode": "US"}},
    )

    results = mod.ip_reputation_command(client, {"ip": "1.2.3.4"}, None)

    ip_context = results[0].outputs["KasperskyTIP.IP(val.IP == obj.IP)"]
    assert ip_context["CountryCode"] == "US"
    assert results[0].indicator.dbot_score.score == Common.DBotScore.GOOD


def test_domain_reputation_command(client, requests_mock):
    """
    Given: A domain in the Yellow zone.
    When: Running the domain command.
    Then: The domain context and a Suspicious DBot score are returned.
    """
    requests_mock.get(
        f"{BASE_URL}/domain/example.com",
        json={"Zone": "Yellow", "DomainGeneralInfo": {"Ipv4Count": 2}},
    )

    results = mod.domain_reputation_command(client, {"domain": "example.com"}, None)

    domain_context = results[0].outputs["KasperskyTIP.Domain(val.Domain == obj.Domain)"]
    assert domain_context["IPv4Count"] == 2
    assert results[0].indicator.dbot_score.score == Common.DBotScore.SUSPICIOUS


def test_url_reputation_command(client, requests_mock):
    """
    Given: A URL in the Red zone.
    When: Running the url command.
    Then: The URL context and a Malicious DBot score are returned.
    """
    requests_mock.get(
        f"{BASE_URL}/url/example.com/bad",
        json={"Zone": "Red", "UrlGeneralInfo": {"Host": "example.com"}},
    )

    results = mod.url_reputation_command(client, {"url": "example.com/bad"}, None)

    url_context = results[0].outputs["KasperskyTIP.URL(val.URL == obj.URL)"]
    assert url_context["Host"] == "example.com"
    assert results[0].indicator.dbot_score.score == Common.DBotScore.BAD


def test_verbose_lookup_command(client, requests_mock):
    """
    Given: An IP with data in Kaspersky.
    When: Running kaspersky-tip-ip with a count.
    Then: The full response is returned under KasperskyTIP.Lookup and the count is sent.
    """
    requests_mock.get(f"{BASE_URL}/ip/1.2.3.4", json={"Zone": "Grey"})

    result = mod.verbose_lookup_command(client, {"ip": "1.2.3.4", "count": "5"}, "ip")

    assert result.outputs == {"Zone": "Grey"}
    assert result.outputs_prefix == "KasperskyTIP.Lookup"
    assert requests_mock.last_request.qs["count"] == ["5"]


def test_verbose_lookup_command_no_data(client, requests_mock):
    """
    Given: A domain Kaspersky has no data for.
    When: Running kaspersky-tip-domain.
    Then: A readable "no data" message is returned with no outputs.
    """
    requests_mock.get(f"{BASE_URL}/domain/unknown.example", status_code=404)

    result = mod.verbose_lookup_command(client, {"domain": "unknown.example"}, "domain")

    assert result.outputs is None
    assert "No Kaspersky TIP data found" in result.readable_output


def test_get_threats_command(client, requests_mock):
    """
    Given: The DFI API returns two notifications, one outside the requested window.
    When: Running kaspersky-dfi-get-threats with date_from and date_to.
    Then: Only the notification inside the window is returned.
    """
    requests_mock.post(
        f"{BASE_URL}{mod.THREATS_ENDPOINT}",
        json=[
            {"id": "t1", "name": "Leak", "risk": "High", "category": "leakage", "date": 1764547200},
            {"id": "t2", "name": "Old", "risk": "Low", "category": "darknet", "date": 1000},
        ],
    )

    result = mod.get_threats_command(
        client, {"date_from": "2025-11-30T00:00:00Z", "date_to": "2025-12-02T00:00:00Z", "limit": "10"}
    )

    assert [row["ThreatID"] for row in result.outputs] == ["t1"]
    assert result.outputs[0]["Category"] == "Leakage"
    assert result.outputs[0]["Date"] == "2025-12-01T00:00:00Z"


def test_test_module_ok(client, requests_mock):
    """
    Given: Both the Threat Lookup and DFI endpoints respond successfully.
    When: Running test-module.
    Then: "ok" is returned.
    """
    requests_mock.get(f"{BASE_URL}/zonelookup/hash/{'0' * 32}", json={"Zone": "Grey"})
    requests_mock.post(f"{BASE_URL}{mod.THREATS_ENDPOINT}", json=[])

    assert mod.test_module(client) == "ok"


def test_test_module_unauthorized(client, requests_mock):
    """
    Given: The DFI endpoint returns HTTP 401.
    When: Running test-module.
    Then: A message explaining the authorization failure is returned.
    """
    requests_mock.get(f"{BASE_URL}/zonelookup/hash/{'0' * 32}", json={"Zone": "Grey"})
    requests_mock.post(f"{BASE_URL}{mod.THREATS_ENDPOINT}", status_code=401)

    assert "Authorization failed (HTTP 401)" in mod.test_module(client)
