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


# --- determine_hash --------------------------------------------------------

def test_determine_hash_lengths():
    assert mod.determine_hash("a" * 32) == "md5"
    assert mod.determine_hash("b" * 40) == "sha1"
    assert mod.determine_hash("c" * 64) == "sha256"
    assert mod.determine_hash("d" * 128) == "sha512"
    assert mod.determine_hash("xyz") == "unknown"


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
