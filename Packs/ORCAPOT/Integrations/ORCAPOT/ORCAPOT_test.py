"""Unit tests for the ORCAPOT XSOAR integration (run by demisto-sdk lint)."""
import pytest

from ORCAPOT import (
    Client,
    _parse_ip_lines,
    build_indicators,
    ip_command,
    VERDICT_TO_DBOT,
)
from CommonServerPython import Common, DBotScoreReliability


def _client(token=None):
    return Client(base_url="https://orcapot.com", token=token, verify=False, proxy=False)


def test_parse_ip_lines_keeps_valid_and_drops_junk():
    text = "1.2.3.4\n  5.6.7.8 \n\nnot-an-ip\n9.9.9.9\n"
    assert _parse_ip_lines(text) == ["1.2.3.4", "5.6.7.8", "9.9.9.9"]


def test_parse_ip_lines_empty():
    assert _parse_ip_lines("") == []
    assert _parse_ip_lines(None) == []


def test_build_indicators_tags_and_tlp():
    items = [{"value": "1.2.3.4", "source_tag": "ai-bot"}]
    inds = build_indicators(items, feed_tags=["custom"], tlp_color="GREEN")
    assert len(inds) == 1
    ind = inds[0]
    assert ind["value"] == "1.2.3.4"
    assert ind["type"] == "IP"
    assert "ORCAPOT" in ind["fields"]["tags"]
    assert "ai-bot" in ind["fields"]["tags"]
    assert "custom" in ind["fields"]["tags"]
    assert ind["fields"]["trafficlightprotocol"] == "GREEN"


def test_aibot_feed_parsing(requests_mock):
    requests_mock.get(
        "https://orcapot.com/api/v1/public/aibot",
        text="34.39.130.220\n34.118.142.180\n",
    )
    assert _client().aibot_feed() == ["34.39.130.220", "34.118.142.180"]


def test_org_feed_requires_token():
    with pytest.raises(Exception):
        _client(token=None).org_feed("all", "24", False)


def test_ip_command_malicious(requests_mock):
    requests_mock.get(
        "https://orcapot.com/api/v1/public/ip/34.96.45.138",
        json={
            "ip": "34.96.45.138", "in_aibot_feed": True, "ai_bot": True,
            "classification": ["datacenter"], "datacenter": True,
            "asn": 396982, "as_org": "GOOGLE-CLOUD-PLATFORM", "country": "US",
            "verdict": "malicious", "score": 8,
        },
    )
    res = ip_command(_client(), {"ip": "34.96.45.138"}, DBotScoreReliability.B)
    assert len(res) == 1
    assert res[0].outputs["verdict"] == "malicious"
    ind = res[0].indicator
    assert isinstance(ind, Common.IP)
    assert ind.dbot_score.score == Common.DBotScore.BAD


def test_verdict_mapping_complete():
    assert set(VERDICT_TO_DBOT) == {"malicious", "suspicious", "clean", "unknown"}
    assert VERDICT_TO_DBOT["clean"] == Common.DBotScore.GOOD
    assert VERDICT_TO_DBOT["unknown"] == Common.DBotScore.NONE
