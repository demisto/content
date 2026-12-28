"""Unit tests for the InternetData integration.

Every request is mocked with requests-mock, so no test reaches the network. The files in test_data are real
answers of the InternetData API, trimmed of the sections the integration doesn't read.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from CommonServerPython import Common, DemistoException

import InternetData
from InternetData import Client, asn_lookup_command, domain_lookup_command, ip_command

BASE_URL = "https://api.internetdata.io/"
API_KEY = "unit-test-key"


def util_load_json(name: str) -> Any:
    return json.loads((Path(__file__).parent / "test_data" / name).read_text(encoding="utf-8"))


@pytest.fixture
def client() -> Client:
    return Client(base_url=BASE_URL, api_key=API_KEY, verify=True, proxy=False, reliability="C - Fairly reliable")


def test_test_module_spends_no_lookup(client, requests_mock):
    """
    Given a valid key, when the connectivity test runs, then it asks the entitlement with the key and the
    integration's User-Agent, and returns ok.
    """
    mocked = requests_mock.get(f"{BASE_URL}api/v1/entitlement", json={"plan": {"name": "Free"}})

    assert InternetData.test_module(client) == "ok"
    assert mocked.last_request.headers["X-Api-Key"] == API_KEY
    assert mocked.last_request.headers["User-Agent"].startswith("internetdata-xsoar/")


def test_rejected_key(client, requests_mock):
    """Given a key the API rejects, when any command runs, then it fails saying the key was rejected."""
    requests_mock.get(f"{BASE_URL}api/v1/entitlement", status_code=401, json=util_load_json("error_401.json"))

    with pytest.raises(DemistoException, match="rejected the API key"):
        InternetData.test_module(client)


def test_ip_tor_exit_is_suspicious(client, requests_mock):
    """
    Given a Tor node that also answers as a residential and a public proxy, when ip runs, then the address scores
    Suspicious with every detection as a tag, and the indicator carries the location, network, company and abuse
    contact.
    """
    raw = util_load_json("ip_tor.json")
    requests_mock.get(f"{BASE_URL}185.220.101.1", json=raw)

    [result] = ip_command(client, {"ip": "185.220.101.1"})

    indicator = result.indicator
    assert indicator.dbot_score.score == Common.DBotScore.SUSPICIOUS
    assert indicator.asn == "AS60729"
    assert indicator.geo_country == "DE"
    assert indicator.geo_description == "Berlin, State of Berlin, Germany"
    assert indicator.organization_name == "Artikel10 e.V."
    assert indicator.registrar_abuse_email == "abuse@artikel10.org"
    assert indicator.tags == ["tor", "residential proxy", "public proxy", "hosting"]
    assert result.outputs_prefix == "InternetData.IP"
    assert result.outputs == raw
    assert "Tor, Residential proxy, Public proxy, Hosting" in result.readable_output
    assert "leaves out" not in result.readable_output


def test_ip_basics_never_read_as_clean(client, requests_mock):
    """
    Given an answer without the VPN, proxy and hosting flags, when ip runs, then nothing scores it, its detections
    read as partial and the War Room says what was left out.
    """
    requests_mock.get(f"{BASE_URL}8.8.8.8", json=util_load_json("ip_basics.json"))

    [result] = ip_command(client, {"ip": "8.8.8.8"})

    assert result.indicator.dbot_score.score == Common.DBotScore.NONE
    assert result.indicator.asn == "AS15169"
    assert result.indicator.tags == []
    assert "None (partial)" in result.readable_output
    assert "leaves out the VPN, proxy and hosting checks" in result.readable_output


def test_ip_relay_counts_as_a_relay_alone(client, requests_mock):
    """
    Given a Cloudflare WARP exit that also answers the proxy flags, when ip runs, then the proxy flags show as
    tags but don't score the address.
    """
    requests_mock.get(f"{BASE_URL}104.28.228.77", json=util_load_json("ip_relay.json"))

    [result] = ip_command(client, {"ip": "104.28.228.77"})

    assert result.indicator.dbot_score.score == Common.DBotScore.NONE
    assert "privacy relay" in result.indicator.tags
    assert "residential proxy" in result.indicator.tags


def test_ip_several_and_private(client, requests_mock):
    """
    Given a list holding a private address and a public one, when ip runs, then only the public one is looked up.
    """
    mocked = requests_mock.get(f"{BASE_URL}8.8.8.8", json=util_load_json("ip_basics.json"))

    private, public = ip_command(client, {"ip": "10.0.0.1, 8.8.8.8"})

    assert "private or reserved" in private.readable_output
    assert private.indicator is None
    assert public.indicator.ip == "8.8.8.8"
    assert mocked.call_count == 1


def test_ip_not_an_address(client):
    """Given a value that is no IP address, when ip runs, then it fails before any request."""
    with pytest.raises(ValueError, match="not a valid IP address"):
        ip_command(client, {"ip": "example.com"})


@pytest.mark.parametrize(
    "status, body, message",
    [
        (429, {"error": "quota exceeded"}, "used its quota"),
        (200, {"ip": "8.8.8.8", "cap_reached": True}, "used its quota"),
        (400, {"error": "not a valid IP address, AS number or domain"}, "400: not a valid IP address"),
    ],
)
def test_ip_refusals(client, requests_mock, status, body, message):
    """Given a refusal or a capped answer, when ip runs, then it fails with the reason rather than a partial result."""
    requests_mock.get(f"{BASE_URL}8.8.8.8", status_code=status, json=body)

    with pytest.raises(DemistoException, match=message):
        ip_command(client, {"ip": "8.8.8.8"})


@pytest.mark.parametrize("wait, message", [("7", "Try again in 7 seconds"), ("Mon, 28 Dec 2026 10:00:00 GMT", "in a minute")])
def test_ip_rate_limit_is_no_quota(client, requests_mock, wait, message):
    """Given a 429 that names a wait, when ip runs, then it says when to try again and never that the quota is used up."""
    headers = {"Retry-After": wait}
    requests_mock.get(f"{BASE_URL}8.8.8.8", status_code=429, json={"error": "too many requests"}, headers=headers)

    with pytest.raises(DemistoException, match=message) as raised:
        ip_command(client, {"ip": "8.8.8.8"})
    assert "quota" not in str(raised.value)


@pytest.mark.parametrize("value", ["AS15169", "as15169", "15169", "AS 15169"])
def test_asn_lookup(client, requests_mock, value):
    """Given an AS number in any of its usual forms, when the ASN lookup runs, then it asks for that number."""
    raw = util_load_json("asn.json")
    mocked = requests_mock.get(f"{BASE_URL}asn/15169", json=raw)

    result = asn_lookup_command(client, {"asn": value})

    assert mocked.call_count == 1
    assert result.outputs_prefix == "InternetData.ASN"
    assert result.outputs == raw
    assert "Google LLC" in result.readable_output


def test_asn_lookup_keeps_lists_out_of_context(client, requests_mock):
    """
    Given a large network's answer, when the ASN lookup runs, then the context keeps the counts and leaves the
    prefix and peer lists to the raw response.
    """
    raw = dict(util_load_json("asn.json"), num_peers=2, peers=[{"asn": 1}, {"asn": 2}], prefixes=[{"prefix": "8.8.8.0/24"}])
    requests_mock.get(f"{BASE_URL}asn/15169", json=raw)

    result = asn_lookup_command(client, {"asn": "15169"})

    assert result.outputs["num_peers"] == 2
    assert "peers" not in result.outputs
    assert "prefixes" not in result.outputs
    assert result.raw_response["peers"] == [{"asn": 1}, {"asn": 2}]


def test_asn_lookup_not_a_number(client):
    """Given a value that is no AS number, when the ASN lookup runs, then it fails before any request."""
    with pytest.raises(ValueError, match="not an AS number"):
        asn_lookup_command(client, {"asn": "google"})


def test_domain_lookup(client, requests_mock):
    """Given a domain with a trailing dot and capitals, when the domain lookup runs, then it asks for its plain form."""
    raw = util_load_json("domain.json")
    requests_mock.get(f"{BASE_URL}domain/github.com", json=raw)

    result = domain_lookup_command(client, {"domain": "GitHub.com."})

    assert result.outputs_prefix == "InternetData.Domain"
    assert result.outputs == raw
    assert "A, MX, NS" in result.readable_output


def test_domain_lookup_not_a_domain(client):
    """Given a value that is no domain, when the domain lookup runs, then it fails before any request."""
    with pytest.raises(ValueError, match="not a domain name"):
        domain_lookup_command(client, {"domain": "https://github.com/x"})


def test_ip_place_shows_the_venue(client, requests_mock):
    """
    Given an address whose network serves a venue, when ip runs, then the War Room names the venue and its kind,
    an address that serves none shows no place, and a plan that leaves the name out says so.
    """
    campus = util_load_json("ip_relay.json") | {
        "is_place": True,
        "place": {"category": "university", "name": "Princeton University", "city": "Princeton", "country": "US"},
    }
    requests_mock.get(f"{BASE_URL}128.112.0.1", json=campus)
    requests_mock.get(f"{BASE_URL}104.28.228.77", json=util_load_json("ip_relay.json") | {"is_place": False, "place": {}})
    unnamed = {key: value for key, value in util_load_json("ip_relay.json").items() if key != "place"} | {"is_place": True}
    requests_mock.get(f"{BASE_URL}104.28.228.78", json=unnamed)

    [venue, none, hidden] = ip_command(client, {"ip": "128.112.0.1,104.28.228.77,104.28.228.78"})

    assert "| Princeton University (university) |" in venue.readable_output
    assert venue.outputs["place"]["name"] == "Princeton University"
    assert "Place" not in none.readable_output
    assert "| Yes (the key's plan doesn't name it) |" in hidden.readable_output
