"""Unit tests for the TIM-indicator path of the Dataminr CTTI Event Collector.

Covers TIM indicator creation, enrichment and the merged fetch cycle.
"""

import json
import os

import pytest
from CommonServerPython import *  # noqa: F403

from DataminrCTTIEventCollector import (
    SUPPORTED_ENTITY_TYPES,
    HASH_TYPE_TO_FIELD,
    _cvss_score,
    DataminrCTTIClient,
    build_indicators,
    collect_entities,
    demisto,
    enrich_entities,
    fetch_indicators,
    map_entity,
)

BASE_URL = "https://ctti.example.com/api"

# Indicator types provided by the CommonTypes pack. Anything outside this set would
# require a custom indicator type, which this pack does not define.
COMMON_TYPES = {
    "IP",
    "IPv6",
    "CIDR",
    "IPv6CIDR",
    "Domain",
    "DomainGlob",
    "URL",
    "CVE",
    "File",
    "Email",
    "Host",
    "ASN",
    "Malware",
    "Threat Actor",
    "Account",
    "Registry Key",
    "ssdeep",
    "Mutex",
    "Identity",
    "Location",
    "Software",
    "X509 Certificate",
}


def util_load_json(name):
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "test_data", name)
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


@pytest.fixture
def client():
    return DataminrCTTIClient(base_url=BASE_URL, api_key="test-key", verify=False)


@pytest.fixture
def params():
    return {
        "max_fetch": 100,
        "entity_types": list(SUPPORTED_ENTITY_TYPES),
        "saved_searches": "",
        "first_fetch": "7 days",
    }


class FakeClient:
    """Records bulk-entity, search and stream calls. Scripted pages are popped one per call."""

    def __init__(self, bulk_responses=None, search_pages=None, saved_searches=None, stream_pages=None):
        self.bulk_responses = bulk_responses or {}
        self.bulk_calls = []
        self.search_pages = list(search_pages or [])
        self.stream_pages = list(stream_pages or [])
        self.saved_searches = saved_searches or []
        self.search_calls = []
        self.stream_calls = []

    def bulk_entities(self, entity_type, ids):
        self.bulk_calls.append((entity_type, list(ids)))
        return self.bulk_responses.get(entity_type, [])

    def get_saved_searches(self):
        return self.saved_searches

    def search_alerts(self, filters=None, search_filter=None, limit=100, before_cursor=None, tokens=None):
        self.search_calls.append({"filters": filters, "search_filter": search_filter, "before_cursor": before_cursor})
        return self.search_pages.pop(0) if self.search_pages else {"results": [], "hasMore": False}

    def stream_alerts(self, after_cursor=None, limit=100, search_ids=None, entity_types=None, kinds=None):
        self.stream_calls.append(after_cursor)
        if self.stream_pages:
            return self.stream_pages.pop(0)
        return {"results": [], "afterCursor": after_cursor or "ANCHOR", "hasMore": False}


""" fetch_indicators: the shared backfill-then-stream loop

The paging itself is tested in the Event Collector tests, which run the same
fetch_alerts. These only check that the feed is wired to it.
"""


def _alert(alert_id, ip):
    return {"alertId": alert_id, "cyberEntities": {"ipAddress": [{"id": ip}]}}


def test_fetch_indicators_backfills_then_reads_the_stream(params):
    """First cycle: anchor the stream, backfill one search page. Next cycle: the stream."""
    fake = FakeClient(
        search_pages=[{"results": [_alert("a1", "1.1.1.1")], "hasMore": False}],
        stream_pages=[{"results": [], "afterCursor": "C0", "hasMore": False}],
    )
    indicators, _, next_run = fetch_indicators(fake, params, last_run={})
    assert [i["value"] for i in indicators] == ["1.1.1.1"]
    assert next_run["backfill_done"] is True
    assert next_run["cursor"] == "C0"

    fake.stream_pages = [
        {"results": [{"kind": "alert", "payload": _alert("a2", "2.2.2.2")}], "afterCursor": "C1", "hasMore": False}
    ]
    fake.search_calls.clear()
    indicators, _, next_run = fetch_indicators(fake, params, last_run=next_run)
    assert [i["value"] for i in indicators] == ["2.2.2.2"]
    assert fake.search_calls == [], "no backfill once it is done"
    assert next_run["cursor"] == "C1"


def test_fetch_indicators_raises_on_401(params, mocker):
    """The same 401 behaviour as the Event Collector: the command fails."""
    from DataminrCTTIEventCollector import AuthError

    fake = FakeClient()
    mocker.patch.object(fake, "stream_alerts", side_effect=AuthError("401"))
    with pytest.raises(AuthError):
        fetch_indicators(fake, params, last_run={})


""" Entity type mapping """


@pytest.mark.parametrize(
    "entity_type,value,payload,expected",
    [
        ("ipAddress", "104.23.170.93", {}, "IP"),
        ("ipAddress", "2606:4700:4700::1111", {}, "IPv6"),
        ("ipAddress", "192.0.2.0/24", {}, "CIDR"),
        ("url", "eva.csaebo.sk", {}, "Domain"),
        ("url", "https://evil.example.com/payload", {}, "URL"),
        ("vulnerability", "CVE-2021-23263", {}, "CVE"),
        ("malware", "blackcat", {}, "Malware"),
        ("threatActor", "qilinransomwaregroup", {}, "Threat Actor"),
        ("asOrg", "AS13335", {}, "ASN"),
        ("hashValue", "d41d8cd98f00b204e9800998ecf8427e", {"hashType": "MD5"}, "File"),
    ],
)
def test_all_seven_entity_types_map_to_commontypes(entity_type, value, payload, expected):
    """All seven CTTI entity types produce indicators of the agreed CommonTypes
    types with no custom indicator type defined in the pack."""
    result = map_entity(entity_type, value, payload)
    assert result == expected
    assert result in COMMON_TYPES, f"{result} is not a CommonTypes indicator type"


def test_every_supported_entity_type_is_mapped():
    """No CTTI entity type may be silently unmapped."""
    samples = {
        "ipAddress": ("1.2.3.4", {}),
        "url": ("example.com", {}),
        "vulnerability": ("CVE-2020-1", {}),
        "malware": ("family", {}),
        "threatActor": ("actor", {}),
        "asOrg": ("AS1", {}),
        "hashValue": ("d41d8cd98f00b204e9800998ecf8427e", {"hashType": "MD5"}),
    }
    assert set(samples) == set(SUPPORTED_ENTITY_TYPES)
    for entity_type, (value, payload) in samples.items():
        assert map_entity(entity_type, value, payload) is not None


def test_no_custom_indicator_types_emitted():
    """The pack must define no custom indicator type; every emitted type comes from
    CommonTypes."""
    alerts = [util_load_json("search_alerts.json")["results"][0]]
    collected = collect_entities(alerts, list(SUPPORTED_ENTITY_TYPES))
    indicators = build_indicators(collected, {}, [], None, None)

    assert indicators
    for indicator in indicators:
        assert indicator["type"] in COMMON_TYPES
        assert not indicator["type"].startswith("Dataminr")


""" The (type, id) trap """


def test_same_id_different_type_yields_two_indicators():
    """Two entities of different types sharing an id produce two distinct
    indicators. Verified explicitly -- this is the (type, id) trap.

    Keying on id alone would silently merge a malware family and a threat actor.
    """
    alert = util_load_json("entities_type_id_collision.json")
    collected = collect_entities([alert], list(SUPPORTED_ENTITY_TYPES))

    assert set(collected) == {
        ("malware", "shared-identifier-001"),
        ("threatActor", "shared-identifier-001"),
    }

    indicators = build_indicators(collected, {}, [], None, None)
    assert len(indicators) == 2
    assert {i["type"] for i in indicators} == {"Malware", "Threat Actor"}
    # Malware and threat actor indicators carry the display name; the
    # shared CTTI id stays on rawJSON.
    assert {i["value"] for i in indicators} == {"Shared Actor", "Shared Malware"}
    assert {i["rawJSON"]["dataminr_ctti_entity_id"] for i in indicators} == {"shared-identifier-001"}


def test_same_entity_across_alerts_is_deduplicated():
    """The same (type, id) seen in two alerts must yield one indicator."""
    alert = util_load_json("search_alerts.json")["results"][0]
    collected = collect_entities([alert, dict(alert)], list(SUPPORTED_ENTITY_TYPES))
    keys = list(collected)
    assert len(keys) == len(set(keys))


""" hashValue filtering """


def test_filepath_hash_entries_are_excluded():
    """The CTTI hashValue bucket is mostly hashType 'filepath' -- filenames, not
    hashes. Emitting those would flood TIM with garbage."""
    rows = util_load_json("bulk_entities_hashValue.json")
    collected = {("hashValue", r["payload"]["hashValue"]): r["payload"] for r in rows}
    indicators = build_indicators(collected, collected, [], None, None)

    values = {i["value"] for i in indicators}
    assert len(indicators) == 3
    assert "/etc/passwd" not in values
    assert "invoice.pdf" not in values


@pytest.mark.parametrize("hash_type", sorted(HASH_TYPE_TO_FIELD))
def test_real_hash_types_are_kept(hash_type):
    assert map_entity("hashValue", "abc123", {"hashType": hash_type}) == "File"


@pytest.mark.parametrize("hash_type", ["filepath", "", "FILENAME", None])
def test_non_hash_types_are_dropped(hash_type):
    assert map_entity("hashValue", "abc123", {"hashType": hash_type}) is None


def test_hash_routed_to_algorithm_specific_field():
    """A File indicator must populate the field matching its algorithm."""
    rows = util_load_json("bulk_entities_hashValue.json")
    collected = {("hashValue", r["payload"]["hashValue"]): r["payload"] for r in rows}
    indicators = build_indicators(collected, collected, [], None, None)
    by_value = {i["value"]: i for i in indicators}

    assert "md5" in by_value["d41d8cd98f00b204e9800998ecf8427e"]["fields"]
    assert "sha1" in by_value["da39a3ee5e6b4b0d3255bfef95601890afd80709"]["fields"]
    assert "sha256" in by_value["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]["fields"]


""" Opaque stub identifiers

An asOrg stub id is an opaque hash such as
"e83c8853b9e8c87403d85c01760b09d8bc8ed147". The real ASN is only revealed by
/entity/bulk, which returns {"id": "<hash>", "asn": "AS10617", "asOrg": "SION S.A"}.
Emitting the hash as an ASN indicator would produce a value that cannot match the
CommonTypes ASN regex.
"""

OPAQUE_ASORG_ID = "e83c8853b9e8c87403d85c01760b09d8bc8ed147"


def test_asorg_indicator_uses_enriched_asn_not_the_opaque_id():
    collected = {("asOrg", OPAQUE_ASORG_ID): {"id": OPAQUE_ASORG_ID}}
    enriched = {("asOrg", OPAQUE_ASORG_ID): {"id": OPAQUE_ASORG_ID, "asn": "AS10617", "asOrg": "SION S.A"}}
    indicators = build_indicators(collected, enriched, [], None, None)

    assert len(indicators) == 1
    assert indicators[0]["value"] == "AS10617"
    assert indicators[0]["type"] == "ASN"
    assert indicators[0]["fields"]["description"] == "SION S.A"
    # the original identifier is retained for traceability
    assert indicators[0]["rawJSON"]["dataminr_ctti_entity_id"] == OPAQUE_ASORG_ID


def test_asorg_skipped_when_enrichment_unavailable(mocker):
    """Better to emit nothing than an ASN indicator whose value is a hash."""
    mocker.patch.object(demisto, "debug")
    collected = {("asOrg", OPAQUE_ASORG_ID): {"id": OPAQUE_ASORG_ID}}
    assert build_indicators(collected, {}, [], None, None) == []


def test_asorg_value_matches_commontypes_asn_regex():
    """reputation-asn.json matches (?i)\\b(AS[N]?[-_]?\\d{1,10})\\b."""
    import re

    collected = {("asOrg", OPAQUE_ASORG_ID): {"id": OPAQUE_ASORG_ID}}
    enriched = {("asOrg", OPAQUE_ASORG_ID): {"asn": "AS10617"}}
    value = build_indicators(collected, enriched, [], None, None)[0]["value"]

    assert re.search(r"(?i)\b(AS[N]?[-_]?\d{1,10})\b", value)
    assert not re.search(r"(?i)\b(AS[N]?[-_]?\d{1,10})\b", OPAQUE_ASORG_ID)


def test_asorg_and_hashvalue_are_enrichable():
    """/entity/bulk accepts both, despite the spec's enum omitting them."""
    from DataminrCTTIEventCollector import ENRICHABLE_TYPES

    assert "asOrg" in ENRICHABLE_TYPES
    assert "hashValue" in ENRICHABLE_TYPES


""" Defanged values """


def test_defanged_values_never_become_indicators():
    """rawIp and rawUrl are display-safe defanged forms, not indicator values."""
    rows = util_load_json("bulk_entities_ipAddress.json")
    payload = rows[0]["payload"]
    assert "[.]" in payload["rawIp"]  # precondition

    collected = {("ipAddress", payload["ip"]): payload}
    indicators = build_indicators(collected, collected, [], None, None)

    assert indicators[0]["value"] == "104.21.13.242"
    assert "[.]" not in indicators[0]["value"]


""" Enrichment """


def test_bulk_response_lowercased_ids_are_reassociated():
    """The API lowercases the ids it echoes back: CVE-2006-20001 in,
    cve-2006-20001 out. Enrichment must still attach to the original entity."""
    rows = util_load_json("bulk_entities_vulnerability.json")
    assert rows[0]["entity"] == "cve-2006-20001"  # precondition

    fake = FakeClient(bulk_responses={"vulnerability": rows})
    collected = {("vulnerability", "CVE-2006-20001"): {"id": "CVE-2006-20001"}}
    enriched, failed_types = enrich_entities(fake, collected)

    assert ("vulnerability", "CVE-2006-20001") in enriched
    assert enriched[("vulnerability", "CVE-2006-20001")]["cvss"] == 7.5
    assert failed_types == []


def test_unmatched_bulk_ids_fall_back_to_stub(mocker):
    """/entity/bulk silently omits ids it cannot resolve. Those must fall back to the
    stub rather than vanish."""
    debug = mocker.patch.object(demisto, "debug")
    fake = FakeClient(bulk_responses={"vulnerability": []})
    collected = {("vulnerability", "CVE-2020-9999"): {"id": "CVE-2020-9999", "cvssScore": 5.0}}

    enriched, failed_types = enrich_entities(fake, collected)
    assert enriched == {}
    assert failed_types == [], "an unmatched id is not an enrichment failure"

    indicators = build_indicators(collected, enriched, [], None, None)
    assert len(indicators) == 1
    assert indicators[0]["value"] == "CVE-2020-9999"
    assert debug.called


def test_enrichment_failure_does_not_abort_the_feed(mocker):
    """A failing enrichment call must degrade to stub data, not lose the indicator --
    but the failure must now be reported back, distinct from "nothing new to enrich".
    """
    mocker.patch.object(demisto, "error")

    class Failing(FakeClient):
        def bulk_entities(self, entity_type, ids):
            raise RuntimeError("upstream unavailable")

    collected = {("vulnerability", "CVE-2020-1"): {"id": "CVE-2020-1"}}
    enriched, failed_types = enrich_entities(Failing(), collected)
    assert enriched == {}
    assert failed_types == ["vulnerability"], "a broken bulk call must be reported, not swallowed"
    assert len(build_indicators(collected, enriched, [], None, None)) == 1


def test_bulk_chunked_at_one_hundred(client, requests_mock, mocker):
    """The bulk endpoint accepts at most 100 entities per call."""
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    matcher = requests_mock.post(f"{BASE_URL}/public/v1/entity/bulk", json=[])
    client.bulk_entities("vulnerability", [f"CVE-2020-{i}" for i in range(250)])

    assert matcher.call_count == 3
    sizes = [len(r.json()["entities"]) for r in matcher.request_history]
    assert sizes == [100, 100, 50]


def test_large_entity_array_is_handled(client, requests_mock):
    """A single CTTI alert was observed carrying 358 vulnerability stubs."""
    requests_mock.post(f"{BASE_URL}/public/v1/entity/bulk", json=[])
    alert = {"cyberEntities": {"vulnerability": [{"id": f"CVE-2020-{i}"} for i in range(358)]}}
    collected = collect_entities([alert], ["vulnerability"])

    assert len(collected) == 358
    indicators = build_indicators(collected, {}, [], None, None)
    assert len(indicators) == 358


""" Indicator fields """


def test_ip_enrichment_populates_standard_fields():
    payload = util_load_json("bulk_entities_ipAddress.json")[0]["payload"]
    collected = {("ipAddress", payload["ip"]): payload}
    fields = build_indicators(collected, collected, [], "AMBER", None)[0]["fields"]

    assert fields["asn"] == "AS13335"
    assert fields["asowner"] == "Cloudflare, Inc."
    assert fields["geocountry"] == "US"
    assert fields["trafficlightprotocol"] == "AMBER"


def test_domain_enrichment_populates_registration_fields():
    payload = util_load_json("bulk_entities_url.json")[0]["payload"]
    collected = {("url", payload["url"]): payload}
    indicator = build_indicators(collected, collected, [], None, None)[0]

    assert indicator["type"] == "Domain"
    assert indicator["fields"]["registrarname"] == "NameCheap, Inc."
    assert indicator["fields"]["nameservers"]


def test_feed_tags_applied():
    collected = {("vulnerability", "CVE-2020-1"): {"id": "CVE-2020-1"}}
    indicator = build_indicators(collected, {}, ["dataminr", "ctti"], None, None)[0]
    assert indicator["fields"]["tags"] == ["dataminr", "ctti"]


def test_entity_type_recorded_on_raw_json():
    """The originating CTTI entity type must survive onto the indicator for triage."""
    collected = {("malware", "blackcat"): {"id": "blackcat"}}
    indicator = build_indicators(collected, {}, [], None, None)[0]
    assert indicator["rawJSON"]["dataminr_ctti_entity_type"] == "malware"


def test_entity_type_selection_is_respected():
    """Entity types are operator-configurable."""
    alert = util_load_json("search_alerts.json")["results"][0]
    collected = collect_entities([alert], ["vulnerability"])
    assert {t for t, _ in collected} == {"vulnerability"}


""" Transport """


def test_401_raises_with_actionable_message(client, requests_mock):
    requests_mock.get(
        f"{BASE_URL}/public/v1/alerts/filters",
        json={"title": "Unauthorized", "status": 401},
        status_code=401,
    )
    with pytest.raises(DemistoException) as err:  # noqa: F405
        client.get_filters()
    assert "expiry" in str(err.value).lower() or "unauthorized" in str(err.value).lower()


def test_429_is_retried_and_then_succeeds(client, requests_mock, mocker):
    """The live API allows about one request per second, so 429 must back off and retry."""
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    requests_mock.get(
        f"{BASE_URL}/public/v1/alerts/filters",
        [
            {"json": {"title": "Too Many Requests"}, "status_code": 429, "headers": {"Retry-After": "1"}},
            {"json": {"operatorFields": []}, "status_code": 200},
        ],
    )
    assert client.get_filters() == {"operatorFields": []}


def test_get_entity_and_bulk_commands(client, requests_mock, mocker):
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    from DataminrCTTIEventCollector import bulk_get_entities_command, get_entity_command

    requests_mock.post(
        f"{BASE_URL}/public/v1/entity/bulk",
        json=[{"entity": "1.2.3.4", "payload": {"asnNumber": "AS1"}}],
    )
    one = get_entity_command(client, {"entity_type": "ipAddress", "entity_id": "1.2.3.4"})
    assert one.outputs == [{"type": "ipAddress", "entity": "1.2.3.4", "payload": {"asnNumber": "AS1"}}]
    assert requests_mock.last_request.json() == {"type": "ipAddress", "entities": ["1.2.3.4"]}

    many = bulk_get_entities_command(client, {"entity_type": "ipAddress", "entity_ids": "1.2.3.4,5.6.7.8"})
    assert len(many.outputs) == 1
    with pytest.raises(ValueError):
        bulk_get_entities_command(client, {"entity_type": "ipAddress", "entity_ids": ",".join(map(str, range(101)))})


""" Reputation commands: batch-aware, one /entity/bulk call per invocation """


def test_ip_command_is_one_bulk_call_for_the_whole_batch():
    from DataminrCTTIEventCollector import ip_command

    fake = FakeClient(
        bulk_responses={"ipAddress": [{"entity": "1.2.3.4", "payload": {"asnNumber": "AS1", "asnOrganization": "Acme"}}]}
    )
    results = ip_command(fake, ["1.2.3.4", "5.6.7.8"], {"feedReputation": "Bad"}, DBotScoreReliability.B)  # noqa: F405

    assert len(fake.bulk_calls) == 1, "one call for the whole batch, not one per value"
    assert fake.bulk_calls[0][0] == "ipAddress"
    assert set(fake.bulk_calls[0][1]) == {"1.2.3.4", "5.6.7.8"}
    assert len(results) == 2

    found, not_found = results[0], results[1]
    assert found.outputs["found"] is True
    assert found.indicator.dbot_score.score == Common.DBotScore.BAD  # noqa: F405
    assert not_found.outputs["found"] is False
    assert not_found.indicator.dbot_score.score == Common.DBotScore.NONE  # noqa: F405


def test_url_command_maps_domain_and_dbotscore():
    from DataminrCTTIEventCollector import url_command

    fake = FakeClient(bulk_responses={"url": [{"entity": "evil.example.com", "payload": {}}]})
    results = url_command(fake, ["evil.example.com"], {"feedReputation": "Suspicious"}, DBotScoreReliability.B)  # noqa: F405

    assert len(fake.bulk_calls) == 1
    assert results[0].indicator.dbot_score.score == Common.DBotScore.SUSPICIOUS  # noqa: F405


def test_file_command_infers_hash_field_from_length():
    from DataminrCTTIEventCollector import file_command

    md5_value = "d41d8cd98f00b204e9800998ecf8427e"
    fake = FakeClient(bulk_responses={"hashValue": []})
    results = file_command(fake, [md5_value], {}, DBotScoreReliability.B)  # noqa: F405

    assert results[0].indicator.md5 == md5_value


def test_cve_command_supplies_the_required_modified_argument():
    """Regression: Common.CVE's id/cvss/published/modified/description are all
    positional with no defaults -- omitting `modified` raises a TypeError."""
    from DataminrCTTIEventCollector import cve_command

    fake = FakeClient(
        bulk_responses={"vulnerability": [{"entity": "cve-2020-1", "payload": {"cvss": 9.8, "description": "test"}}]}
    )
    results = cve_command(fake, ["CVE-2020-1"], {"feedReputation": "Bad"}, DBotScoreReliability.B)  # noqa: F405

    assert len(fake.bulk_calls) == 1
    assert results[0].indicator.id == "CVE-2020-1"
    assert results[0].indicator.dbot_score.score == Common.DBotScore.BAD  # noqa: F405


def test_cve_command_uppercases_the_id():
    """CVE names are normalized to uppercase -- a lowercase argument must still
    produce an uppercase indicator identity."""
    from DataminrCTTIEventCollector import cve_command

    fake = FakeClient(bulk_responses={"vulnerability": [{"entity": "cve-2020-1", "payload": {"cvss": 9.8}}]})
    results = cve_command(fake, ["cve-2020-1"], {}, DBotScoreReliability.B)  # noqa: F405

    assert results[0].indicator.id == "CVE-2020-1"
    assert results[0].outputs["value"] == "CVE-2020-1"
    assert results[0].outputs["found"] is True, "lookup must still match despite the case difference"


""" Malware / Threat Actor lookups: like !ip, but via Common.CustomIndicator, since
there is no Common.Malware / Common.ThreatActor. """


def test_malware_command_is_one_bulk_call_and_returns_a_scored_indicator():
    from DataminrCTTIEventCollector import malware_command

    fake = FakeClient(
        bulk_responses={"malware": [{"entity": "blackcat", "payload": {"description": "Ransomware", "aliases": ["ALPHV"]}}]}
    )
    results = malware_command(fake, ["blackcat", "not-a-real-one"], {"feedReputation": "Suspicious"}, "B - Usually reliable")

    assert len(fake.bulk_calls) == 1, "one call for the whole batch, not one per value"
    assert fake.bulk_calls[0][0] == "malware"
    assert set(fake.bulk_calls[0][1]) == {"blackcat", "not-a-real-one"}
    assert len(results) == 2

    found, not_found = results[0], results[1]
    assert found.outputs["found"] is True
    assert found.outputs["description"] == "Ransomware"
    assert found.outputs["aliases"] == ["ALPHV"]
    assert found.indicator.indicator_type == "Malware"
    assert found.indicator.dbot_score.score == 2  # Suspicious
    assert not_found.outputs["found"] is False
    assert not_found.indicator.dbot_score.score == 0


def test_threat_actor_command_is_one_bulk_call_and_returns_a_scored_indicator():
    from DataminrCTTIEventCollector import threat_actor_command

    fake = FakeClient(
        bulk_responses={"threatActor": [{"entity": "qilinransomwaregroup", "payload": {"description": "RaaS operator"}}]}
    )
    results = threat_actor_command(fake, ["qilinransomwaregroup"], {"feedReputation": "Suspicious"}, "B - Usually reliable")

    assert len(fake.bulk_calls) == 1
    assert fake.bulk_calls[0][0] == "threatActor"
    assert results[0].outputs["found"] is True
    assert results[0].outputs["description"] == "RaaS operator"
    assert results[0].indicator.indicator_type == "Threat Actor"
    assert results[0].indicator.dbot_score.score == 2


def test_malware_command_creates_the_tim_record_for_found_entities(mocker):
    """A command-side score only lands on an existing indicator, so with Create TIM
    Indicators on, found entities are created in TIM like the fetch would. Unknown values
    are not created."""
    from DataminrCTTIEventCollector import malware_command

    create = mocker.patch.object(demisto, "createIndicators")
    fake = FakeClient(bulk_responses={"malware": [{"entity": "blackcat", "payload": {"description": "Ransomware"}}]})
    malware_command(
        fake,
        ["blackcat", "not-a-real-one"],
        {"feedReputation": "Suspicious", "feedTags": "Dataminr CTTI", "tlp_color": "AMBER", "create_tim_indicators": True},
        "B - Usually reliable",
    )
    created = create.call_args[0][0]
    assert [(i["value"], i["type"], i["score"]) for i in created] == [("blackcat", "Malware", 2)]
    assert created[0]["fields"]["tags"] == ["Dataminr CTTI"]
    assert created[0]["fields"]["trafficlightprotocol"] == "AMBER"


def test_threat_actor_command_creates_the_tim_record_when_enabled(mocker):
    from DataminrCTTIEventCollector import threat_actor_command

    create = mocker.patch.object(demisto, "createIndicators")
    fake = FakeClient(bulk_responses={"threatActor": [{"entity": "apt28", "payload": {"name": "APT28"}}]})
    threat_actor_command(fake, ["apt28"], {"feedReputation": "Suspicious", "create_tim_indicators": True}, "B - Usually reliable")
    assert [(i["value"], i["type"]) for i in create.call_args[0][0]] == [("APT28", "Threat Actor")]


@pytest.mark.parametrize("params", [{}, {"create_tim_indicators": False}])
def test_enrich_commands_do_not_write_to_tim_unless_enabled(mocker, params):
    """With Create TIM Indicators off (or unset, as in fetch) the commands only return the
    scored result; nothing is created in TIM."""
    from DataminrCTTIEventCollector import malware_command, threat_actor_command

    create = mocker.patch.object(demisto, "createIndicators")
    fake = FakeClient(
        bulk_responses={
            "malware": [{"entity": "blackcat", "payload": {"description": "Ransomware"}}],
            "threatActor": [{"entity": "apt28", "payload": {"name": "APT28"}}],
        }
    )
    assert malware_command(fake, ["blackcat"], params, "B - Usually reliable")[0].outputs["found"] is True
    assert threat_actor_command(fake, ["apt28"], params, "B - Usually reliable")[0].outputs["found"] is True
    create.assert_not_called()


""" Merged fetch cycle: events first, TIM best-effort, cursor always advances """


def _stub_cycle(mocker, indicators=None, tim_error=None):
    import DataminrCTTIEventCollector as mod

    alerts = [("alert", _alert("a1", "1.2.3.4"))]
    mocker.patch.object(mod, "fetch_alerts", return_value=(alerts, {"cursor": "next"}))
    order = []
    mocker.patch.object(mod, "send_events_to_xsiam", side_effect=lambda *a, **k: order.append("events"))
    if tim_error:
        mocker.patch.object(mod, "tim_indicators_from_alerts", side_effect=tim_error)
    mocker.patch.object(mod.demisto, "createIndicators", side_effect=lambda b: order.append("tim"))
    health = mocker.patch.object(mod.demisto, "updateModuleHealth")
    return mod, order, health


def test_tim_step_is_off_by_default(mocker):
    mod, order, _ = _stub_cycle(mocker)
    _, next_run, _ = mod.run_fetch_events(FakeClient(), {"entity_types": ["ipAddress"]}, {})
    assert order == ["events"]
    assert next_run["cursor"] == "next"


def test_events_are_sent_before_tim_indicators(mocker):
    mod, order, _ = _stub_cycle(mocker)
    params = {"create_tim_indicators": True, "entity_types": ["ipAddress"]}
    mod.run_fetch_events(FakeClient(), params, {})
    assert order == ["events", "tim"]


def test_tim_failure_does_not_block_events_or_cursor(mocker):
    mod, order, _ = _stub_cycle(mocker, tim_error=RuntimeError("boom"))
    params = {"create_tim_indicators": True, "entity_types": ["ipAddress"]}
    _, next_run, tim_error = mod.run_fetch_events(FakeClient(), params, {})
    assert order == ["events"]
    assert next_run["cursor"] == "next"
    assert "boom" in tim_error


def test_tim_failure_saves_the_cursor_then_fails_the_fetch(mocker):
    """The instance shows the TIM error, and the events are not sent again next cycle."""
    mod, _, _ = _stub_cycle(mocker, tim_error=RuntimeError("boom"))
    mocker.patch.object(mod.demisto, "command", return_value="fetch-events")
    mocker.patch.object(
        mod.demisto,
        "params",
        return_value={
            "url": "https://x",
            "credentials": {"password": "k"},
            "create_tim_indicators": True,
            "entity_types": ["ipAddress"],
        },
    )
    mocker.patch.object(mod.demisto, "getLastRun", return_value={})
    saved = mocker.patch.object(mod.demisto, "setLastRun")
    failed = mocker.patch.object(mod, "return_error")
    mod.main()
    saved.assert_called_once()
    assert saved.call_args.args[0]["cursor"] == "next"
    assert "boom" in failed.call_args.args[0]


def test_send_failure_propagates_so_the_cursor_is_not_advanced(mocker):
    mod, _, _ = _stub_cycle(mocker)
    mocker.patch.object(mod, "send_events_to_xsiam", side_effect=RuntimeError("send failed"))
    with pytest.raises(RuntimeError):
        mod.run_fetch_events(FakeClient(), {"create_tim_indicators": True}, {})


def test_tim_indicators_carry_the_configured_reputation_score():
    """Not feed:true, so the platform will not apply feedReputation -- we must."""
    from DataminrCTTIEventCollector import tim_indicators_from_alerts

    alerts = [("alert", _alert("a1", "1.2.3.4"))]
    params = {"entity_types": ["ipAddress"], "feedReputation": "Bad"}
    indicators, failed = tim_indicators_from_alerts(FakeClient(), alerts, params)
    assert failed == []
    assert indicators
    assert all(i["score"] == Common.DBotScore.BAD for i in indicators)


""" Native indicator field mapping (CVE card fields, IP ports) """


def test_vulnerability_maps_native_cve_fields():
    """CVSS Score, CVSS Table, Vulnerable Products and Publications are native CVE
    indicator cards; they were empty because only `cvss` was mapped."""
    from DataminrCTTIEventCollector import build_indicator_fields

    payload = {
        "cvss": 9.8,
        "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N",
        "cpes": ["cpe:2.3:a:gitlab:gitlab:*:*:*:*:*:*:*:*"],
        "exploitPocLinks": ["https://poc.example/1"],
        "dataSourceReferences": [{"reference": "https://adv.example/a"}],
        "description": "d",
        "publishedDate": "2026-10-12T00:00:00Z",
    }
    fields = build_indicator_fields("vulnerability", payload, None)
    assert fields["cvss"] == 9.8
    assert fields["cvssscore"] == 9.8
    assert fields["cvssvector"] == "CVSS:3.1/AV:N/AC:L/PR:N"
    assert fields["cvssversion"] == 3.1
    assert {"metrics": "Base Score", "value": "9.8"} in fields["cvsstable"]
    assert {"metrics": "AV", "value": "N"} in fields["cvsstable"]
    assert fields["vulnerableproducts"] == [{"CPE": "cpe:2.3:a:gitlab:gitlab:*:*:*:*:*:*:*:*"}]
    links = {row["link"]: row["title"] for row in fields["publications"]}
    assert links == {"https://poc.example/1": "Exploit PoC", "https://adv.example/a": "Reference"}


def test_vulnerability_without_extras_adds_no_empty_fields():
    from DataminrCTTIEventCollector import build_indicator_fields

    fields = build_indicator_fields("vulnerability", {"description": "d"}, None)
    assert fields == {"description": "d"}


def test_cve_description_carries_cwe_and_epss():
    """CVE has no native CWE or EPSS field, so both go into the description, with the
    published date. epssScore is a percent and epssPercentile a fraction (live-checked)."""
    from DataminrCTTIEventCollector import build_indicator_fields

    payload = util_load_json("bulk_entities_vulnerability_cwe_epss.json")[0]["payload"]
    fields = build_indicator_fields("vulnerability", payload, None)
    assert fields["description"] == (
        "Example vulnerability.\nPublished: 2026-10-12\nCWE-273: Improper Check for Dropped Privileges\n"
        "EPSS: 2.5% chance of exploitation in the next 30 days (higher than 84.99% of all CVEs)"
    )


def test_cve_description_without_cwe_or_percentile():
    from DataminrCTTIEventCollector import build_indicator_fields

    payload = util_load_json("bulk_entities_vulnerability.json")[0]["payload"]
    assert build_indicator_fields("vulnerability", payload, None)["description"] == (
        "Published: 2023-01-17\nEPSS: 0.0024% chance of exploitation in the next 30 days"
    )


def test_cve_command_matches_the_tim_fields():
    """!cve gets the same CVSS, publication and CPE data as the TIM indicator, and
    to_context() works (it crashes on plain-dict publications or CPEs)."""
    from DataminrCTTIEventCollector import cve_command

    fake = FakeClient(bulk_responses={"vulnerability": util_load_json("bulk_entities_vulnerability_cwe_epss.json")})
    result = cve_command(fake, ["CVE-2026-0001"], {}, DBotScoreReliability.B)[0]  # noqa: F405
    cve = result.to_context()["EntryContext"][Common.CVE.CONTEXT_PATH][0]  # noqa: F405
    assert cve["CVSS"]["Vector"] == "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    assert cve["CVSS"]["Version"] == 3.1
    assert {"metrics": "AV", "value": "L"} in cve["CVSS"]["Table"]
    assert cve["Publications"] == [
        {"source": "DataminrCTTI", "title": "Reference", "link": "https://advisory.example/cve-2026-0001", "timestamp": None}
    ]
    assert cve["VulnerableProducts"] == [{"CPE": "cpe:2.3:a:example:product:*:*:*:*:*:*:*:*"}]
    assert "CWE-273" in cve["Description"]


def test_threat_actor_maps_publications_and_country():
    from DataminrCTTIEventCollector import build_indicator_fields

    payload = util_load_json("bulk_entities_threatActor_country.json")[0]["payload"]
    fields = build_indicator_fields("threatActor", payload, None)
    assert fields["geocountry"] == "Russia"
    assert [row["link"] for row in fields["publications"]] == [
        "https://report.example/apt28",
        "https://report.example/apt28-2",
    ]
    assert fields["aliases"] == ["Fancy Bear"]


@pytest.mark.parametrize(
    "attack_vector, expected",
    [("elf", ["Linux"]), ("win", ["Windows"]), ("osx", ["macOS"]), ("apk", ["Android"]), ("jar", None), (None, None)],
)
def test_malware_attack_vector_maps_to_operating_system(attack_vector, expected):
    from DataminrCTTIEventCollector import build_indicator_fields

    fields = build_indicator_fields("malware", {"name": "BlackCat", "attackVector": attack_vector}, None)
    assert fields.get("operatingsystemrefs") == expected


def test_malware_fixture_maps_to_linux():
    from DataminrCTTIEventCollector import build_indicator_fields

    payload = util_load_json("bulk_entities_malware.json")[0]["payload"]
    assert build_indicator_fields("malware", payload, None)["operatingsystemrefs"] == ["Linux"]


def test_ip_ports_are_mapped_as_strings():
    from DataminrCTTIEventCollector import build_indicator_fields

    fields = build_indicator_fields("ipAddress", {"asnNumber": "AS1", "ports": [80, 443]}, None)
    assert fields["port"] == ["80", "443"]


def test_cvss_score_overrides_configured_reputation_for_cves_only():
    """CVSS >= 4 is Bad, > 0 Suspicious; no numeric score keeps the configured value."""
    assert _cvss_score({"cvss": 9.8}, Common.DBotScore.SUSPICIOUS) == Common.DBotScore.BAD  # noqa: F405
    assert _cvss_score({"cvssScore": 2.0}, Common.DBotScore.BAD) == Common.DBotScore.SUSPICIOUS  # noqa: F405
    assert _cvss_score({}, Common.DBotScore.SUSPICIOUS) == Common.DBotScore.SUSPICIOUS  # noqa: F405
    assert _cvss_score({"cvss": 0}, Common.DBotScore.GOOD) == Common.DBotScore.GOOD  # noqa: F405


def test_get_indicators_command_previews_indicators_without_creating_them(params, mocker):
    from DataminrCTTIEventCollector import get_indicators_command

    create = mocker.patch.object(demisto, "createIndicators")
    fake = FakeClient(
        search_pages=[{"results": [_alert("a1", "1.1.1.1"), _alert("a2", "2.2.2.2")], "hasMore": False}],
        stream_pages=[{"results": [], "afterCursor": "C0", "hasMore": False}],
    )

    result, cursor = get_indicators_command(fake, {"limit": "1"}, params)

    # Not truncated: the cursor is past both alerts, so cutting one would lose it.
    assert [i["value"] for i in result.raw_response] == ["1.1.1.1", "2.2.2.2"]
    assert cursor.outputs_prefix == "DataminrCTTI.IndicatorsCursor"
    assert "1.1.1.1" in result.readable_output
    create.assert_not_called()


@pytest.mark.parametrize("limit", ["0", "-1"])
def test_get_indicators_command_rejects_a_non_positive_limit(params, limit):
    from DataminrCTTIEventCollector import get_indicators_command

    with pytest.raises(ValueError, match="limit"):
        get_indicators_command(FakeClient(), {"limit": limit}, params)


def test_lookup_context_keeps_only_the_documented_fields():
    """TIM-only fields (TLP, cvssscore, cvsstable) never reach context."""
    from DataminrCTTIEventCollector import _lookup_outputs

    fields = {"cvss": 9.8, "cvssscore": 9.8, "cvsstable": [{"metrics": "AV", "value": "N"}], "trafficlightprotocol": "AMBER"}
    assert _lookup_outputs("vulnerability", "CVE-2020-1", True, fields) == {"value": "CVE-2020-1", "found": True, "cvss": 9.8}
