"""Unit tests for DataminrCTTIEnrichIssue: row building, Markdown rendering, and the
independent-steps behavior of ``enrich``."""

import json
import pathlib
import urllib.parse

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
        "exploitPocLinks": ["https://poc/1", "https://poc/2"],
        "products": [{"productVendor": "gitlab", "productName": "gitlab ce", "productVersion": ">=19.2"}],
    }
    row = m.build_rows("vulnerability_row", [{"entity": "cve-2026-1", "payload": payload}])[0]
    assert row["id"] == "CVE-2026-1"
    assert row["epss"] == 0.5
    assert row["isexploitable"] is True
    assert row["products"] == "gitlab gitlab ce >=19.2"
    assert row["exploitpoclinks"] == "https://poc/1\nhttps://poc/2"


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


RTI = {
    "updatedAt": "2026-10-19T16:55:56Z",
    "tailoredLiveBrief": {"summary": "Brief text", "timestamp": "2026-10-21T17:43:29.343Z"},
    "agenticContext": [
        {
            "summary": [
                {"type": "CYBER", "title": "Attribution", "content": "Body"},
                {"type": "PHYSICAL", "title": "Site", "content": ["One", "Two"]},
            ]
        }
    ],
    "tacticalPredictiveIntelligence": {
        "summary": [{"type": "CYBER", "content": "Hunt for X"}],
        "report": [{"title": "T", "timeframe": "now", "probability": "Medium", "confidence": 78, "likelyNextAction": "a|b"}],
    },
}
URL = "https://ctti.example/alert/a1"


def test_live_brief_layout():
    """Timestamp line, summary, rule, then a link to the alert."""
    text = m.render_live_brief(RTI, URL)
    assert text.startswith("21 Oct 2026, 05:43 PM UTC\n\nBrief text")
    assert text.endswith(f"---\nView latest in Dataminr CTTI: [{URL}]({URL})")
    assert m.render_live_brief({}) == ""


def test_intel_agents_grouped_by_context():
    text = m.render_intel_agents(RTI, URL)
    assert "#### Cyber Context\n- **Attribution**: Body" in text
    assert "#### Physical Context\n- **Site**: One\n- **Site**: Two" in text
    assert "explore entities in Dataminr CTTI:" in text
    assert m.render_intel_agents({"agenticContext": []}) == ""


def test_predictive_is_the_report_table_only():
    predictive = m.render_predictive(RTI)
    assert predictive.startswith("| Title | Timeframe |")
    assert "| T | now | Medium | a/b |" in predictive  # pipe in cell is escaped
    assert "Confidence" not in predictive
    assert "Hunt for X" not in predictive  # the summary items are the mitigations
    assert m.render_predictive({}) == ""


def test_mitigations_are_the_summary_bullets():
    assert m.render_mitigations(RTI) == "- Hunt for X"
    assert m.render_mitigations({"tacticalPredictiveIntelligence": {"report": [{"title": "T"}]}}) == ""


def test_mitigations_and_predictive_from_live_sample():
    """Fixture trimmed from a live alert search: summary[] = recommended actions, report[] = predictions."""
    rti = util_load_json("rti_tactical_predictive.json")
    mitigations = m.render_mitigations(rti).split("\n")
    assert len(mitigations) == 4
    assert mitigations[0] == (
        "- Patch Apache HTTP Server to 2.4.71 (and mod_h2 equivalents) across all nodes, including RHEL-derived deployments."
    )
    predictive = m.render_predictive(rti)
    assert "| Active exploitation emergence | 1-7 days | Medium |" in predictive
    assert "Patch Apache" not in predictive


def test_predictions_sort_by_probability_only():
    rti = {
        "tacticalPredictiveIntelligence": {
            "report": [
                {"title": "Medium first", "probability": "Medium", "confidence": 55},
                {"title": "Low", "probability": "Low", "confidence": 99},
                {"title": "Medium second", "probability": "Medium", "confidence": 78},
                {"title": "High", "probability": "High", "confidence": 86},
                {"title": "Unknown", "probability": None, "confidence": None},
            ]
        }
    }
    titles = [row.split(" | ")[0].strip("| ") for row in m.render_predictive(rti).split("\n")[2:]]
    assert titles == ["High", "Medium first", "Medium second", "Low", "Unknown"]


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


def test_enrich_writes_fields_and_steps_are_independent(mocker):
    mocker.patch.object(m, "fetch_rti", return_value=RTI)
    mocker.patch.object(m, "fetch_match_reasons", side_effect=RuntimeError("boom"))
    mocker.patch.object(m, "fetch_entities", return_value=[{"entity": "cve-1", "payload": {"id": "CVE-1", "cvss": 5.0}}])
    mocker.patch.object(m, "fetch_media", return_value=[])
    mocker.patch.object(m, "link_indicators")
    fields, notes = m.enrich(
        {"event_id": "e1", "alert_id": "a1", "saved_search": "S", "vulnerabilities": "CVE-1", "alert_url": URL}
    )
    assert "Brief text" in fields[m.FIELD_LIVE_BRIEF]
    assert fields[m.FIELD_MITIGATIONS] == "- Hunt for X"
    assert fields[m.FIELD_INTEL_TIMESTAMP] == "2026-10-19T16:55:56Z"
    assert m.FIELD_MATCH_REASONS not in fields
    assert json.loads(fields["dataminrcttivulnerability"]) == [{"id": "CVE-1", "cvss": 5.0}]
    assert any("match reasons failed" in n for n in notes)


def test_empty_intelligence_shows_na(mocker):
    mocker.patch.object(m, "fetch_rti", return_value={"updatedAt": "x"})
    fields, _ = m.enrich({"event_id": "e1"})
    assert fields[m.FIELD_LIVE_BRIEF] == fields[m.FIELD_INTEL_AGENTS] == fields[m.FIELD_PREDICTIVE] == "N/A"
    assert fields[m.FIELD_MITIGATIONS] == "N/A"


def test_alert_without_event_shows_na(mocker):
    """Some alerts carry no eventId (and so no intelligence); the cards still say N/A."""
    rti = mocker.patch.object(m, "fetch_rti")
    fields, notes = m.enrich({"alert_id": "a1"})
    rti.assert_not_called()
    assert fields[m.FIELD_LIVE_BRIEF] == fields[m.FIELD_INTEL_AGENTS] == fields[m.FIELD_PREDICTIVE] == "N/A"
    assert fields[m.FIELD_MITIGATIONS] == "N/A"
    assert any("no event" in n for n in notes)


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
        m.FIELD_MEDIA,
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
    fields, _ = m.enrich({"alert_id": "a1", "saved_search": '["Ransomware Intelligence","Other"]'})
    fetch.assert_called_once_with("a1", ["Ransomware Intelligence", "Other"])
    assert m.FIELD_MATCH_REASONS in fields


def test_no_saved_search_skips_match_reasons(mocker):
    """The rules write "none" when nothing matched; there is nothing to explain then."""
    fetch = mocker.patch.object(m, "fetch_match_reasons")
    m.enrich({"alert_id": "a1", "saved_search": "none"})
    fetch.assert_not_called()


""" Media, YARA and indicator linking """


def test_render_media_shows_every_item_as_a_link():
    media = [{"type": "photo", "href": "https://m/1.jpg"}, {"type": "video", "href": "https://m/2.mp4"}, {"type": "image"}]
    assert m.render_media(media) == "[photo](https://m/1.jpg)\n\n[video](https://m/2.mp4)"
    assert m.render_media([]) == ""


def test_fetch_media_reads_core_alert_source_media(mocker):
    """``{href, type}`` items, confirmed live (audio); the photo/video items are from the API spec."""
    run = mocker.patch.object(m, "_run", return_value=[util_load_json("alerts_get_with_media.json")])
    media = m.fetch_media("a1")
    run.assert_called_once_with("dataminrctti-alerts-get", {"alert_id": "a1"})
    assert [i["type"] for i in media] == ["photo", "video", "audio"]
    assert m.render_media(media).endswith("[audio](https://audio.dataminr.com/prod/2026/11/12/1794512801.8714905ch0segment0.wav)")


def test_enrich_writes_media_or_na(mocker):
    mocker.patch.object(m, "fetch_media", return_value=[{"type": "image", "href": "https://m/1.png"}])
    fields, _ = m.enrich({"alert_id": "a1"})
    assert fields[m.FIELD_MEDIA] == "[image](https://m/1.png)"
    mocker.patch.object(m, "fetch_media", return_value=[])
    fields, notes = m.enrich({"alert_id": "a1"})
    assert fields[m.FIELD_MEDIA] == "N/A"
    assert "media: none on the alert" in notes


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
    fields, notes = m.enrich({"malware": "blackcat"})
    assert "rule a {}" in fields[m.FIELD_YARA]
    assert "YARA rules: ok" in notes


def test_indicator_values_follow_the_collector_rules():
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


def test_enrich_links_all_indicators_in_one_call(mocker):
    by_type = {
        "vulnerability": [{"entity": "cve-2026-1", "payload": {"id": "CVE-2026-1"}}],
        "malware": [{"entity": "blackcat", "payload": {"name": "BlackCat"}}],
    }
    mocker.patch.object(m, "fetch_entities", side_effect=lambda entity_type, ids: by_type[entity_type])
    mocker.patch.object(m.demisto, "incident", return_value={"id": "42"})
    execute = mocker.patch.object(m.demisto, "executeCommand", return_value=[{"Type": 1, "Contents": "ok"}])
    _, notes = m.enrich({"vulnerabilities": "CVE-2026-1", "malware": "blackcat"})
    execute.assert_called_once_with(
        "associateIndicatorsToAlert", {"issueId": "42", "indicatorsValues": ["CVE-2026-1", "BlackCat"]}
    )
    assert "indicators: linked 2" in notes


def test_failed_linking_is_noted_not_retried(mocker):
    mocker.patch.object(m, "fetch_entities", return_value=[{"entity": "1.2.3.4", "payload": {}}])
    mocker.patch.object(m.demisto, "incident", return_value={"id": "42"})
    execute = mocker.patch.object(m.demisto, "executeCommand", return_value=[{"Type": 4, "Contents": "not found"}])
    fields, notes = m.enrich({"ip_addresses": "1.2.3.4"})
    assert execute.call_count == 1
    assert any(n.startswith("indicators: linking failed") for n in notes)
    assert "dataminrcttiipaddress" in fields


def test_media_only_keeps_http_and_https_links():
    media = [
        {"type": "photo", "href": "https://media.example.com/a.jpg"},
        {"type": "video", "href": "http://media.example.com/b.mp4"},
        {"type": "photo", "href": "javascript:alert(1)"},
        {"type": "photo", "href": "data:text/html;base64,AAAA"},
    ]
    assert m.render_media(media) == "[photo](https://media.example.com/a.jpg)\n\n[video](http://media.example.com/b.mp4)"
