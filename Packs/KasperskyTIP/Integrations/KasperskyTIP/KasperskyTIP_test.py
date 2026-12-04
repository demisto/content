"""Unit tests for the Kaspersky TIP integration (pure functions)."""

import KasperskyTIP as mod
import os
import sys

# Make the integration module importable without the demisto runtime.
sys.path.insert(0, os.path.dirname(__file__))


# --- zone_to_dbot_score ----------------------------------------------------

def test_zone_to_dbot_score_red():
    from CommonServerPython import Common
    score, verdict = mod.zone_to_dbot_score("Red")
    assert score == Common.DBotScore.BAD
    assert verdict == "Malicious"


def test_zone_to_dbot_score_yellow():
    from CommonServerPython import Common
    score, verdict = mod.zone_to_dbot_score("Yellow")
    assert score == Common.DBotScore.SUSPICIOUS


def test_zone_to_dbot_score_grey():
    from CommonServerPython import Common
    score, verdict = mod.zone_to_dbot_score("Grey")
    assert score == Common.DBotScore.SUSPICIOUS


def test_zone_to_dbot_score_green():
    from CommonServerPython import Common
    score, verdict = mod.zone_to_dbot_score("Green")
    assert score == Common.DBotScore.GOOD


def test_zone_to_dbot_score_threat_score_fallback_bad():
    from CommonServerPython import Common
    score, verdict = mod.zone_to_dbot_score(None, threat_score=80)
    assert score == Common.DBotScore.BAD


def test_zone_to_dbot_score_threat_score_fallback_suspicious():
    from CommonServerPython import Common
    score, verdict = mod.zone_to_dbot_score(None, threat_score=55)
    assert score == Common.DBotScore.SUSPICIOUS


def test_zone_to_dbot_score_unknown():
    from CommonServerPython import Common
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
    labels = {l["type"]: l["value"] for l in inc["labels"]}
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

    notif = {"id": "n1", "name": "First", "risk": "High",
             "category": "malware", "date": now - 100}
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
    notif = {"id": "n1", "name": "First", "risk": "High",
             "category": "malware", "date": now - 100}
    fake = FakeClient([notif])

    # seen_ids already contains n1 -> no new incident this run.
    incidents, next_run = mod.fetch_incidents(
        fake, {"last_fetched": now - 1000, "seen_ids": ["n1"]}, 2, 200
    )

    assert incidents == []
    assert next_run["seen_ids"] == ["n1"]


def test_fetch_incidents_respects_max_incidents(monkeypatch):
    now = 1600000000
    monkeypatch.setattr(mod.time, "time", lambda: now)
    notifs = [
        {"id": f"n{i}", "name": f"T{i}", "risk": "Medium",
         "category": "malware", "date": now - (1000 - i)}
        for i in range(10)
    ]
    fake = FakeClient(notifs)

    incidents, next_run = mod.fetch_incidents(fake, {}, 2, max_incidents=3)

    assert len(incidents) == 3
    assert len(next_run["seen_ids"]) == 3


def test_fetch_incidents_filters_out_of_window(monkeypatch):
    now = 1600000000
    monkeypatch.setattr(mod.time, "time", lambda: now)

    in_window = {"id": "inside", "name": "Inside", "risk": "Low",
                 "category": "malware", "date": now - 100}
    too_old = {"id": "old", "name": "Old", "risk": "Low",
               "category": "malware", "date": now - 9999999}
    too_new = {"id": "future", "name": "Future", "risk": "Low",
               "category": "malware", "date": now + 9999999}

    fake = FakeClient([in_window, too_old, too_new])

    incidents, next_run = mod.fetch_incidents(fake, {}, 2, 200)

    ids = [i["labels"][2]["value"] for i in incidents]
    assert ids == ["inside"]


def test_fetch_incidents_advances_last_fetched(monkeypatch):
    now = 1600000000
    monkeypatch.setattr(mod.time, "time", lambda: now)
    n_early = {"id": "a", "name": "A", "risk": "Low",
               "category": "malware", "date": now - 500}
    n_late = {"id": "b", "name": "B", "risk": "Low",
              "category": "malware", "date": now - 50}
    fake = FakeClient([n_early, n_late])

    incidents, next_run = mod.fetch_incidents(fake, {}, 2, 200)

    assert len(incidents) == 2
    assert next_run["last_fetched"] == n_late["date"]
    assert set(next_run["seen_ids"]) == {"a", "b"}


def test_fetch_incidents_deduplicates_across_runs(monkeypatch):
    now = 1600000000
    monkeypatch.setattr(mod.time, "time", lambda: now)
    fake = FakeClient([
        {"id": "a", "name": "A", "risk": "Low",
         "category": "malware", "date": now - 500},
        {"id": "b", "name": "B", "risk": "Low",
         "category": "malware", "date": now - 50},
    ])

    _, run1 = mod.fetch_incidents(fake, {}, 2, 200)

    incidents2, run2 = mod.fetch_incidents(fake, run1, 2, 200)
    assert incidents2 == []
    assert set(run2["seen_ids"]) == {"a", "b"}
