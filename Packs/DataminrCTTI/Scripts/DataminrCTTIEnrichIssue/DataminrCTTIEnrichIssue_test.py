"""Unit tests for DataminrCTTIEnrichIssue: row building, Markdown rendering, and the
per-section behaviour of ``enrich``."""

import json
import pathlib
import urllib.parse

import pytest

import DataminrCTTIEnrichIssue as m


def util_load_json(name):
    return json.loads((pathlib.Path(__file__).parent / "test_data" / name).read_text())


def test_as_list_accepts_list_json_and_csv():
    assert m.as_list(["a", "b"]) == ["a", "b"]
    assert m.as_list('["a","b"]') == ["a", "b"]
    assert m.as_list("a, b") == ["a", "b"]
    assert m.as_list(None) == []
    assert m.as_list("") == []


def test_vulnerability_row_maps_columns():
    payload = {
        "id": "CVE-2026-1",
        "cvss": 9.8,
        "epssScore": 0.5,
        "publishedDate": "2026-10-12T00:00:00Z",
        "knownExploitedDate": "2026-10-13",
        "exploitable": True,
        "description": "d",
        "exploitPocLinks": ["https://poc.example/1", "https://poc.example/2"],
        "products": [{"productVendor": "gitlab", "productName": "gitlab ce", "productVersion": ">=19.2"}],
    }
    row = m.build_rows("vulnerability_row", [{"entity": "cve-2026-1", "payload": payload}])[0]
    assert row["id"] == "CVE-2026-1"
    assert row["epss"] == 0.5
    assert row["isexploitable"] is True
    assert row["products"] == "gitlab gitlab ce >=19.2"
    assert row["exploitpoclinks"] == "https://poc.example/1\nhttps://poc.example/2"


def test_threat_actor_ttps_deduplicated_by_technique():
    payload = {
        "name": "Qilin",
        "aliases": ["Agenda"],
        "ttps": [
            {"techniqueId": "T1133", "techniqueName": "External Remote Services", "tacticName": "Persistence"},
            {"techniqueId": "T1133", "techniqueName": "External Remote Services", "tacticName": "Initial Access"},
            {"techniqueId": "T1087.002", "techniqueName": "Domain Account", "tacticName": "Discovery"},
        ],
    }
    row = m.build_rows("threat_actor_row", [{"entity": "qilin", "payload": payload}])[0]
    assert row["ttps"].split("\n") == ["T1133 External Remote Services (Persistence)", "T1087.002 Domain Account (Discovery)"]
    assert row["aliases"] == "Agenda"


def test_malware_yara_rules_listed_by_file_name():
    rule = urllib.parse.quote_plus(json.dumps({"tlp_white": {"elf.blackcat_auto.yar": "rule x {}"}}))
    payload = {"name": "BlackCat", "attackVector": "elf", "yaraRules": [rule]}
    row = m.build_rows("malware_row", [{"entity": "blackcat", "payload": payload}])[0]
    assert row["yararules"] == "elf.blackcat_auto.yar (tlp_white)"
    assert row["attackvector"] == "elf"


def test_ip_row_and_empty_values_dropped():
    payload = {"ip": "1.2.3.4", "ports": [80, 443], "ipType": "IPv4", "asnNumber": "AS1", "geoIpMapping": {"country": "US"}}
    row = m.build_rows("ip_row", [{"entity": "1.2.3.4", "payload": payload}])[0]
    assert row == {"ip": "1.2.3.4", "port": "80, 443", "type": "IPv4", "asn": "AS1", "country": "US"}


def test_filepath_hashes_are_not_rows():
    rows = m.build_rows(
        "hash_row",
        [
            {"entity": "a", "payload": {"hashType": "filepath", "hashValue": "C:\\x.exe"}},
            {"entity": "b", "payload": {"hashType": "SHA256", "hashValue": "b" * 64}},
        ],
    )
    assert rows == [{"value": "b" * 64, "type": "SHA256"}]


URL = "https://ctti.example/alert/a1"


def test_match_reasons_grouped_per_saved_search():
    reasons = {
        "queryMatches": [],
        "savedSearchMatches": [
            {
                "name": "Iran-Affiliated Threat Actors",
                "queryMatches": [
                    {"fieldName": "Topic", "operator": "equals", "matches": [{"value": "1", "label": "Data Exposure"}]},
                    {
                        "fieldName": "Threat Actor",
                        "operator": "equals",
                        "matches": [{"name": {"value": "lyceum", "label": "lyceum"}}],
                    },
                ],
                "objectMatches": [{"objectTypeName": "First Parties", "matchedEntities": [{"primaryKey": "1.2.3.4"}]}],
            }
        ],
    }
    text = m.render_match_reasons(reasons)
    assert text.startswith("#### Iran-Affiliated Threat Actors\n")
    assert "- **Topic** (equals): Data Exposure" in text
    assert "- **Threat Actor** (equals): lyceum" in text
    assert "- **First Parties**: 1.2.3.4" in text
    assert m.render_match_reasons({}) == ""


def test_every_grid_cli_name_is_a_real_field():
    """Guards the old "dataminrctturl" typo: every grid the script writes must exist."""
    import pathlib

    fields_dir = pathlib.Path(__file__).resolve().parents[2] / "IncidentFields"
    names = {json.loads(f.read_text())["cliName"] for f in fields_dir.glob("*.json")}
    written = {cli for _, cli, _ in m.ENTITY_ARGS.values()} | {
        m.FIELD_LIVE_BRIEF,
        m.FIELD_INTEL_AGENTS,
        m.FIELD_PREDICTIVE,
        m.FIELD_INTEL_TIMESTAMP,
        m.FIELD_MATCH_REASONS,
        m.FIELD_YARA,
        m.FIELD_MITIGATIONS,
    }
    assert written <= names, written - names


def test_context_lookup_handles_key_suffix():
    entries = [{"EntryContext": {"DataminrCTTI.Entity(val.type && val.type == obj.type)": [{"entity": "x"}]}}]
    assert m._context(entries, "DataminrCTTI.Entity") == [{"entity": "x"}]
    assert m._context(entries, "DataminrCTTI.Other") is None


def test_fetch_entities_chunks_at_100(mocker):
    calls = []

    def fake_run(command, args):
        assert command == "dataminrctti-ioc-enrich"
        calls.append(args["entity_ids"].count(",") + 1)
        return [{"EntryContext": {"DataminrCTTI.Entity": [{"entity": "x"}]}}]

    mocker.patch.object(m, "_run", side_effect=fake_run)
    out = m.fetch_entities("vulnerability", [f"CVE-{i}" for i in range(150)])
    assert calls == [100, 50]
    assert len(out) == 2


def test_match_reasons_receive_every_saved_search(mocker):
    run = mocker.patch.object(m, "_run", return_value=[{"EntryContext": {"DataminrCTTI.MatchReasons": {"queryMatches": []}}}])
    m.fetch_match_reasons("a1", ["Ransomware Intelligence", "Other"])
    assert run.call_args.args[1] == {"alert_id": "a1", "saved_search": "Ransomware Intelligence,Other"}


def test_enrich_passes_saved_searches_from_a_json_list(mocker):
    reasons = {"queryMatches": [{"fieldName": "f", "operator": "o", "matches": ["x"]}]}
    fetch = mocker.patch.object(m, "fetch_match_reasons", return_value=reasons)
    fields, _ = m.enrich({"section": "match_reasons", "alert_id": "a1", "saved_search": '["Ransomware Intelligence","Other"]'})
    fetch.assert_called_once_with("a1", ["Ransomware Intelligence", "Other"])
    assert m.FIELD_MATCH_REASONS in fields


def test_no_saved_search_skips_match_reasons(mocker):
    """The rules write "none" when nothing matched; there is nothing to explain then."""
    fetch = mocker.patch.object(m, "fetch_match_reasons")
    m.enrich({"section": "match_reasons", "alert_id": "a1", "saved_search": "none"})
    fetch.assert_not_called()


""" YARA and indicator linking """


def test_render_yara_decodes_rules_into_code_blocks():
    rule = urllib.parse.quote_plus(json.dumps({"tlp_white": {"elf.blackcat_auto.yar": "rule x {\n condition: true\n}"}}))
    text = m.render_yara([{"entity": "blackcat", "payload": {"name": "BlackCat", "yaraRules": [rule]}}])
    assert text == "#### BlackCat\n**elf.blackcat_auto.yar** (tlp_white)\n```\nrule x {\n condition: true\n}\n```"
    assert m.render_yara([{"entity": "x", "payload": {"name": "X"}}]) == ""


def test_enrich_writes_yara_field(mocker):
    rule = urllib.parse.quote_plus(json.dumps({"tlp_white": {"a.yar": "rule a {}"}}))
    entities = [{"entity": "blackcat", "payload": {"name": "BlackCat", "yaraRules": [rule]}}]
    mocker.patch.object(m, "fetch_entities", return_value=entities)
    mocker.patch.object(m, "link_indicators")
    fields, notes = m.enrich({"section": "malware", "malware": "blackcat"})
    assert "rule a {}" in fields[m.FIELD_YARA]
    assert "YARA rules: ok" in notes


def test_indicator_values_follow_the_integration_rules():
    assert m.indicator_values("malware", ["blackcat"], [{"entity": "blackcat", "payload": {"name": "BlackCat"}}]) == ["BlackCat"]
    assert m.indicator_values("threatActor", ["apt28"], [{"entity": "apt28", "payload": {}}]) == ["apt28"]
    assert m.indicator_values("asOrg", ["e83c"], [{"entity": "e83c", "payload": {"asn": "AS10617"}}]) == ["AS10617"]
    assert m.indicator_values("asOrg", ["e83c"], [{"entity": "e83c", "payload": {}}]) == []
    hashes = [
        {"entity": "c:\\x.exe", "payload": {"hashType": "filepath"}},
        {"entity": "a" * 64, "payload": {"hashType": "SHA256"}},
    ]
    assert m.indicator_values("hashValue", ["C:\\x.exe", "a" * 64], hashes) == ["a" * 64]
    # The bulk call lowercases ids; the issue's own spelling is kept.
    assert m.indicator_values("vulnerability", ["CVE-2026-1"], [{"entity": "cve-2026-1", "payload": {}}]) == ["CVE-2026-1"]
    assert m.indicator_values("ipAddress", ["1.2.3.4"], [{"entity": "1.2.3.4", "payload": {}}]) == ["1.2.3.4"]


def test_enrich_links_all_indicators_of_a_section_in_one_call(mocker):
    by_type = {
        "ipAddress": [{"entity": "1.2.3.4", "payload": {}}],
        "url": [{"entity": "evil.example", "payload": {}}],
    }
    mocker.patch.object(m, "fetch_entities", side_effect=lambda entity_type, ids: by_type[entity_type])
    mocker.patch.object(m.demisto, "incident", return_value={"id": "42"})
    execute = mocker.patch.object(m.demisto, "executeCommand", return_value=[{"Type": 1, "Contents": "ok"}])
    _, notes = m.enrich({"section": "iocs", "ip_addresses": "1.2.3.4", "urls": "evil.example"})
    execute.assert_called_once_with(
        "associateIndicatorsToAlert", {"issueId": "42", "indicatorsValues": ["1.2.3.4", "evil.example"]}
    )
    assert "indicators: linked 2" in notes


def test_link_indicators_retries_then_notes(mocker):
    sleep = mocker.patch.object(m.time, "sleep")
    mocker.patch.object(m, "fetch_entities", return_value=[{"entity": "1.2.3.4", "payload": {}}])
    mocker.patch.object(m.demisto, "incident", return_value={"id": "42"})
    execute = mocker.patch.object(m.demisto, "executeCommand", return_value=[{"Type": 4, "Contents": "not found"}])
    fields, notes = m.enrich({"section": "iocs", "ip_addresses": "1.2.3.4"})
    assert execute.call_count == 3
    assert [c.args for c in sleep.call_args_list] == [(5,), (5,)]
    assert any(n.startswith("indicators: linking failed") for n in notes)
    assert "dataminrcttiipaddress" in fields


def test_link_indicators_succeeds_on_second_attempt(mocker):
    sleep = mocker.patch.object(m.time, "sleep")
    mocker.patch.object(m.demisto, "incident", return_value={"id": "42"})
    execute = mocker.patch.object(
        m.demisto, "executeCommand", side_effect=[[{"Type": 4, "Contents": "not yet"}], [{"Type": 1, "Contents": "ok"}]]
    )
    m.link_indicators(["1.2.3.4"])
    assert execute.call_count == 2
    assert sleep.call_count == 1


""" Sections """


@pytest.mark.parametrize(
    "section, args, written",
    [
        ("match_reasons", {"alert_id": "a1", "saved_search": "S"}, {"dataminrcttimatchreasons"}),
        ("vulnerabilities", {"vulnerabilities": "CVE-1"}, {"dataminrcttivulnerability"}),
        ("threat_actors", {"threat_actors": "apt28"}, {"dataminrcttithreatactor"}),
        ("iocs", {"ip_addresses": "1.2.3.4"}, {"dataminrcttiipaddress"}),
    ],
)
def test_each_section_writes_only_its_own_fields(mocker, section, args, written):
    reasons = {"queryMatches": [{"fieldName": "f", "operator": "o", "matches": ["x"]}]}
    mocker.patch.object(m, "fetch_match_reasons", return_value=reasons)
    entities = {
        "vulnerability": [{"entity": "cve-1", "payload": {"id": "CVE-1", "cvss": 5.0}}],
        "threatActor": [{"entity": "apt28", "payload": {"name": "APT28"}}],
        "ipAddress": [{"entity": "1.2.3.4", "payload": {"ip": "1.2.3.4"}}],
    }
    fetch = mocker.patch.object(m, "fetch_entities", side_effect=lambda entity_type, ids: entities[entity_type])
    mocker.patch.object(m, "link_indicators")
    every = {
        "vulnerabilities": "CVE-1",
        "threat_actors": "apt28",
        "ip_addresses": "1.2.3.4",
        "alert_id": "a1",
        "saved_search": "S",
    }
    fields, _ = m.enrich({**every, **args, "section": section})
    assert set(fields) == written
    if section == "match_reasons":
        fetch.assert_not_called()


def test_entity_section_looks_up_every_id_and_links_them(mocker):
    """No TIM pre-check: every ID goes to one ioc-enrich call per type, then all are linked."""
    run = mocker.patch.object(
        m,
        "_run",
        return_value=[
            {
                "EntryContext": {
                    "DataminrCTTI.Entity": [{"entity": "1.1.1.1", "payload": {}}, {"entity": "2.2.2.2", "payload": {}}]
                }
            }
        ],
    )
    link = mocker.patch.object(m, "link_indicators")
    m.enrich({"section": "iocs", "ip_addresses": "1.1.1.1,2.2.2.2"})
    run.assert_called_once_with("dataminrctti-ioc-enrich", {"entity_type": "ipAddress", "entity_ids": "1.1.1.1,2.2.2.2"})
    link.assert_called_once_with(["1.1.1.1", "2.2.2.2"])


@pytest.mark.parametrize("section", [None, "", "everything"])
def test_unknown_or_missing_section_is_rejected(section):
    with pytest.raises(ValueError, match="section must be one of"):
        m.enrich({"section": section})


""" live_brief_refresh """


URL = "https://ctti.example/alert/a1"
RENDERED = {
    "updatedAt": "2026-07-09T15:28:22.597Z",
    "live_brief_md": "Brief",
    "intel_agents_md": "Agents",
    "predictive_md": "Table",
    "mitigations_md": "- Do X",
}


def _refresh(mocker, current, rti=None):
    mocker.patch.object(m, "fetch_rti", return_value=rti or RENDERED)
    mocker.patch.object(m.demisto, "incident", return_value={"id": "1", "CustomFields": {m.FIELD_INTEL_TIMESTAMP: current}})
    return m.enrich({"section": "live_brief_refresh", "event_id": "e1", "alert_url": URL})


def test_live_brief_refresh_writes_only_when_newer(mocker):
    fields, notes = _refresh(mocker, "2026-07-10T00:00:00Z")
    assert fields == {}
    assert any("already has the latest" in n for n in notes)
    fields, _ = _refresh(mocker, "2026-07-01T00:00:00Z")
    assert fields[m.FIELD_LIVE_BRIEF] == "Brief"
    assert fields[m.FIELD_INTEL_TIMESTAMP] == RENDERED["updatedAt"]


def test_live_brief_refresh_writes_when_field_empty(mocker):
    fields, _ = _refresh(mocker, "")
    assert set(fields) == {
        m.FIELD_LIVE_BRIEF,
        m.FIELD_INTEL_AGENTS,
        m.FIELD_PREDICTIVE,
        m.FIELD_MITIGATIONS,
        m.FIELD_INTEL_TIMESTAMP,
    }


@pytest.mark.parametrize("current", ["0001-01-01T00:00:00Z", "not a date", None])
def test_live_brief_refresh_treats_year_one_and_unparseable_as_empty(mocker, current):
    fields, _ = _refresh(mocker, current)
    assert fields[m.FIELD_LIVE_BRIEF] == "Brief"


def test_live_brief_refresh_compares_parsed_dates(mocker):
    """The same instant with and without milliseconds is not newer; 597 ms later is."""
    fields, _ = _refresh(mocker, "2026-07-09T15:28:22.597Z")
    assert fields == {}
    fields, _ = _refresh(mocker, "2026-07-09T15:28:22Z")
    assert fields[m.FIELD_LIVE_BRIEF] == "Brief"


def test_live_brief_refresh_reads_current_timestamp_from_the_issue(mocker):
    incident = mocker.patch.object(m.demisto, "incident", return_value={"CustomFields": {}})
    mocker.patch.object(m, "fetch_rti", return_value=RENDERED)
    m.enrich({"section": "live_brief_refresh", "event_id": "e1"})
    incident.assert_called()


def test_live_brief_refresh_skips_without_event(mocker):
    fetch = mocker.patch.object(m, "fetch_rti")
    fields, notes = m.enrich({"section": "live_brief_refresh"})
    fetch.assert_not_called()
    assert fields == {}
    assert any("no event" in n for n in notes)


def test_live_brief_refresh_passes_the_alert_url(mocker):
    run = mocker.patch.object(m, "_run", return_value=[{"EntryContext": {"DataminrCTTI.RealTimeIntelligence": [RENDERED]}}])
    assert m.fetch_rti("e1", URL) == RENDERED
    run.assert_called_once_with("dataminrctti-real-time-intelligence-get", {"event_id": "e1", "alert_url": URL})
