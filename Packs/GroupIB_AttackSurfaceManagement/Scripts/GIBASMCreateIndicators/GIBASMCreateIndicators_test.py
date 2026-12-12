import json
import os
from types import SimpleNamespace

import pytest
import yaml
from CommonServerPython import CommandResults, EntityRelationship, EntryType

import demistomock as demisto
import GIBASMCreateIndicators as script

HERE = os.path.dirname(os.path.realpath(__file__))
SOURCE = "Group-IB Attack Surface Management"

CVE_SPEC = {
    "value": "CVE-2099-0001",
    "type": "CVE",
    "source": SOURCE,
    "reputation": "",
    "tags": ["Group-IB ASM"],
    "description": (
        "Group-IB ASM found CVE-2099-0001 in nginx. Each linked incident names the company, host, port and "
        "software version where it was found. The hosts are its related indicators as well."
    ),
    "fields": {"cvss": "7.5"},
    "firstseenbysource": "2023-12-05T23:38:32+00:00",
    "lastseenbysource": "2025-04-16T04:13:30+00:00",
    "relationships": [{"name": "related-to", "entity_b": "203.0.113.10", "entity_b_type": "IP"}],
}
DOMAIN_SPEC = {
    "value": "example-anon1.example",
    "type": "Domain",
    "source": SOURCE,
    "reputation": "Suspicious",
    "tags": ["Group-IB ASM", "Group-IB ASM look-alike domain"],
    "description": "Look-alike of example-anon1.test detected by Group-IB ASM.",
    "fields": {"domainname": "example-anon1.example"},
    "firstseenbysource": "2025-03-24T02:10:47+00:00",
    "lastseenbysource": "2025-04-16T02:29:12+00:00",
    "relationships": [],
}
RELATED_DOMAIN_SPEC = {
    **DOMAIN_SPEC,
    "relationships": [{"name": "impersonates", "entity_b": "example-anon1.test", "entity_b_type": "Domain"}],
}
OK = [{"Type": EntryType.NOTE, "Contents": "ok"}]
FAILURE = [{"Type": EntryType.ERROR, "Contents": "refused"}]


def _incident(*specs, incident_id="302"):
    return {"id": incident_id, "CustomFields": {"gibasmindicatordata": json.dumps(list(specs)) if specs else ""}}


def _run(mocker, incident, args=None, answers=None, existing=(), search=None):
    """Run the script on `incident`; `answers` maps a command, or a (command, value) pair, to the entries it returns."""
    answers = answers or {}

    def execute(command, arguments):
        answer = answers.get((command, arguments.get("value")), answers.get(command, OK))
        if isinstance(answer, Exception):
            raise answer
        return answer

    def search_indicators(query="", **_):
        iocs = [{"value": value, "indicator_type": "IP"} for value in existing if f'value:"{value}"' in query]
        return {"iocs": iocs, "total": len(iocs)}

    mocker.patch.object(demisto, "incident", return_value=incident)
    mocker.patch.object(demisto, "args", return_value=args or {})
    executed = mocker.patch.object(demisto, "executeCommand", side_effect=execute)
    searched = mocker.patch.object(demisto, "searchIndicators", side_effect=search or search_indicators)
    context = mocker.patch.object(demisto, "setContext")
    results = mocker.patch.object(script, "return_results")
    errors = mocker.patch.object(script, "return_error")
    script.main()
    [[path, outputs]] = [call.args for call in context.call_args_list]
    assert path == "GIBASM.Indicator"
    return SimpleNamespace(
        executed=executed,
        searched=searched,
        results=results.call_args.args[0] if results.called else None,
        errors=errors,
        outputs=outputs,
    )


def _calls(executed, command):
    return [call.args[1] for call in executed.call_args_list if call.args[0] == command]


def _created_values(executed):
    return [arguments["value"] for arguments in _calls(executed, "createNewIndicator")]


def _relationship_entries(results):
    """The relationships the script returns, as the server receives them."""
    return [relationship.to_entry() for result in results for relationship in result.relationships or []]


def _outcome(value, kind, created=True, relationships=0, error=""):
    return {"value": value, "type": kind, "created": created, "relationships": relationships, "error": error}


def test_a_cve_is_created_with_its_fields_linked_to_the_incident(mocker):
    run = _run(mocker, _incident({**CVE_SPEC, "relationships": []}))
    run.errors.assert_not_called()
    assert _calls(run.executed, "createNewIndicator") == [
        {
            "cvss": "7.5",
            "value": "CVE-2099-0001",
            "type": "CVE",
            "source": SOURCE,
            "tags": "Group-IB ASM",
            "description": CVE_SPEC["description"],
            "firstseenbysource": "2023-12-05T23:38:32+00:00",
            "lastseenbysource": "2025-04-16T04:13:30+00:00",
            "relatedIncidents": "302",
        }
    ]
    assert run.outputs == [_outcome("CVE-2099-0001", "CVE")]


def test_a_look_alike_domain_takes_its_reputation_and_both_tags(mocker):
    run = _run(mocker, _incident(DOMAIN_SPEC))
    [arguments] = _calls(run.executed, "createNewIndicator")
    assert (arguments["reputation"], arguments["tags"]) == ("Suspicious", "Group-IB ASM,Group-IB ASM look-alike domain")
    assert arguments["domainname"] == "example-anon1.example"
    assert run.outputs == [_outcome("example-anon1.example", "Domain")]


def test_each_relationship_is_returned_in_the_script_s_own_result_for_the_server_to_save(mocker):
    run = _run(mocker, _incident(CVE_SPEC, RELATED_DOMAIN_SPEC))
    assert _relationship_entries(run.results) == [
        {
            "name": "related-to",
            "reverseName": "related-to",
            "type": "IndicatorToIndicator",
            "entityA": "CVE-2099-0001",
            "entityAFamily": "Indicator",
            "entityAType": "CVE",
            "entityB": "203.0.113.10",
            "entityBFamily": "Indicator",
            "entityBType": "IP",
            "fields": {"firstSeenBySource": "2023-12-05T23:38:32+00:00", "lastSeenBySource": "2025-04-16T04:13:30+00:00"},
            "brand": SOURCE,
        },
        {
            "name": "impersonates",
            "reverseName": "impersonated-by",
            "type": "IndicatorToIndicator",
            "entityA": "example-anon1.example",
            "entityAFamily": "Indicator",
            "entityAType": "Domain",
            "entityB": "example-anon1.test",
            "entityBFamily": "Indicator",
            "entityBType": "Domain",
            "fields": {"firstSeenBySource": "2025-03-24T02:10:47+00:00", "lastSeenBySource": "2025-04-16T02:29:12+00:00"},
            "brand": SOURCE,
        },
    ]
    assert [output["relationships"] for output in run.outputs] == [1, 1]


def test_the_relationships_travel_in_an_entry_of_their_own_that_names_no_indicator(mocker):
    """The server extracts indicators from that entry's text; the indicators' own entry opts out of extraction."""
    run = _run(mocker, _incident(CVE_SPEC, RELATED_DOMAIN_SPEC))
    indicators, relationships = run.results
    assert (indicators.relationships, indicators.ignore_auto_extract) == (None, True)
    assert len(relationships.relationships) == 2
    assert relationships.ignore_auto_extract is False
    assert relationships.outputs is None
    assert relationships.readable_output == (
        "Sent 2 relationship(s) between this incident's indicators and the hosts and domains they concern, "
        "for the server to save."
    )
    for value in ("CVE-2099-0001", "203.0.113.10", "example-anon1.example", "example-anon1.test"):
        assert value not in relationships.readable_output


def test_a_far_side_that_does_not_exist_is_created_with_its_value_and_type_alone(mocker):
    run = _run(mocker, _incident(CVE_SPEC))
    assert _calls(run.executed, "createNewIndicator")[1] == {"value": "203.0.113.10", "type": "IP"}
    assert [call.kwargs["query"] for call in run.searched.call_args_list] == ['value:"203.0.113.10"']


def test_a_far_side_that_exists_is_not_created_again(mocker):
    run = _run(mocker, _incident(CVE_SPEC), existing=("203.0.113.10",))
    assert _created_values(run.executed) == ["CVE-2099-0001"]
    assert len(_relationship_entries(run.results)) == 1


def test_a_far_side_shared_by_several_indicators_is_searched_and_created_once(mocker):
    second = {**CVE_SPEC, "value": "CVE-2099-0002"}
    run = _run(mocker, _incident(CVE_SPEC, second))
    assert _created_values(run.executed) == ["CVE-2099-0001", "CVE-2099-0002", "203.0.113.10"]
    assert [entry["entityA"] for entry in _relationship_entries(run.results)] == ["CVE-2099-0001", "CVE-2099-0002"]
    assert run.searched.call_count == 1


def test_far_sides_are_searched_a_hundred_values_at_a_time(mocker):
    hosts = [f"198.51.100.{index}" for index in range(1, 151)]
    specs = [
        {**CVE_SPEC, "value": f"CVE-2099-{number:04d}", "relationships": [{**CVE_SPEC["relationships"][0], "entity_b": host}]}
        for number, host in enumerate(hosts, start=1)
    ]
    run = _run(mocker, _incident(*specs), existing=(hosts[0], hosts[-1]))
    queries = [call.kwargs["query"] for call in run.searched.call_args_list]
    assert [query.count("value:") for query in queries] == [100, 50]
    assert [call.kwargs["size"] for call in run.searched.call_args_list] == [100, 100]
    assert len(_created_values(run.executed)) == 150 + 148


def test_a_search_that_pages_finds_the_values_on_the_second_page(mocker):
    """The server pages the matches of one query with `searchAfter`."""
    hosts = [f"198.51.100.{index}" for index in range(1, 101)]
    specs = [
        {**CVE_SPEC, "value": f"CVE-2099-{number:04d}", "relationships": [{**CVE_SPEC["relationships"][0], "entity_b": host}]}
        for number, host in enumerate(hosts, start=1)
    ]

    def search(query="", searchAfter=None, **_):
        found = hosts[60:] if searchAfter else hosts[:60]
        next_page = None if searchAfter else ["60"]
        return {"iocs": [{"value": value} for value in found], "total": len(hosts), "searchAfter": next_page}

    run = _run(mocker, _incident(*specs), search=search)
    assert [call.kwargs.get("searchAfter") for call in run.searched.call_args_list] == [None, ["60"]]
    assert _created_values(run.executed) == [spec["value"] for spec in specs]
    assert [output["relationships"] for output in run.outputs] == [1] * 100


def test_a_far_side_with_a_quote_or_a_backslash_is_searched_as_an_escaped_phrase(mocker):
    """Unescaped, either character would end the quoted phrase and fail the search."""
    host = 'quo"te\\back.example'
    spec = {**CVE_SPEC, "relationships": [{"name": "related-to", "entity_b": host, "entity_b_type": "Domain"}]}
    debug = mocker.patch.object(demisto, "debug")
    run = _run(mocker, _incident(spec))
    assert [call.kwargs["query"] for call in run.searched.call_args_list] == ['value:"quo\\"te\\\\back.example"']
    assert not [call for call in debug.call_args_list if "search failed" in call.args[0]]
    assert _created_values(run.executed) == ["CVE-2099-0001", host]
    assert run.outputs == [_outcome("CVE-2099-0001", "CVE", relationships=1)]


@pytest.mark.parametrize(
    "search",
    [ValueError("search is down"), lambda **_: {"iocs": [{"value": "203.0.113.10"}]}],
    ids=["raised", "no-total"],
)
def test_a_search_that_fails_has_every_far_side_created(mocker, search):
    """Creating an indicator that exists keeps it; a relationship the server saves needs both of its sides."""
    debug = mocker.patch.object(demisto, "debug")
    run = _run(mocker, _incident(CVE_SPEC), search=search if callable(search) else mocker.Mock(side_effect=search))
    assert _created_values(run.executed) == ["CVE-2099-0001", "203.0.113.10"]
    assert run.outputs == [_outcome("CVE-2099-0001", "CVE", relationships=1)]
    prefix = "[GIBASM][GIBASMCreateIndicators] the indicator search failed, so every host and domain is created: "
    assert [call.args[0] for call in debug.call_args_list if call.args[0].startswith(prefix)] != []


@pytest.mark.parametrize("failure", [FAILURE, ValueError("refused")], ids=["error-entry", "raised"])
def test_a_far_side_that_cannot_be_created_keeps_the_indicator_and_drops_its_relationship(mocker, failure):
    run = _run(mocker, _incident(CVE_SPEC, RELATED_DOMAIN_SPEC), answers={("createNewIndicator", "203.0.113.10"): failure})
    run.errors.assert_not_called()
    assert run.outputs == [
        _outcome(
            "CVE-2099-0001",
            "CVE",
            error="The indicator 203.0.113.10 could not be created, so its relationship was not sent: refused",
        ),
        _outcome("example-anon1.example", "Domain", relationships=1),
    ]
    assert [entry["entityB"] for entry in _relationship_entries(run.results)] == ["example-anon1.test"]


def test_no_relationship_is_sent_when_no_far_side_could_be_created(mocker):
    run = _run(mocker, _incident(CVE_SPEC), answers={("createNewIndicator", "203.0.113.10"): FAILURE})
    [indicators] = run.results
    assert "relationship" not in indicators.readable_output.split("\n")[0]


def test_the_script_runs_no_command_but_the_indicator_builtin(mocker):
    run = _run(mocker, _incident(CVE_SPEC, RELATED_DOMAIN_SPEC))
    assert {call.args[0] for call in run.executed.call_args_list} == {"createNewIndicator"}


def test_an_indicator_that_cannot_be_created_is_reported_and_the_others_are_created(mocker):
    run = _run(mocker, _incident(CVE_SPEC, DOMAIN_SPEC), answers={("createNewIndicator", "CVE-2099-0001"): FAILURE})
    run.errors.assert_not_called()
    assert _created_values(run.executed) == ["CVE-2099-0001", "example-anon1.example"]
    run.searched.assert_not_called()
    assert run.outputs == [
        _outcome("CVE-2099-0001", "CVE", created=False, error="createNewIndicator failed: refused"),
        _outcome("example-anon1.example", "Domain"),
    ]
    assert "Created 1 of 2 indicators" in run.results[0].readable_output


def test_a_command_that_raises_counts_as_a_failure_of_its_indicator(mocker):
    run = _run(mocker, _incident(CVE_SPEC, DOMAIN_SPEC), answers={("createNewIndicator", "CVE-2099-0001"): ValueError("busy")})
    assert [(output["created"], output["error"]) for output in run.outputs] == [
        (False, "createNewIndicator failed: busy"),
        (True, ""),
    ]


def test_when_no_indicator_can_be_created_the_script_fails_with_every_reason(mocker):
    run = _run(mocker, _incident(CVE_SPEC, DOMAIN_SPEC), answers={"createNewIndicator": FAILURE})
    assert run.results is None
    message = run.errors.call_args.args[0]
    assert message.startswith("GIBASMCreateIndicators created none of the 2 indicators:")
    assert "CVE-2099-0001: createNewIndicator failed: refused" in message
    assert "example-anon1.example: createNewIndicator failed: refused" in message
    assert [output["created"] for output in run.outputs] == [False, False]


def test_an_incident_without_indicator_data_creates_nothing_and_says_why(mocker):
    run = _run(mocker, _incident())
    run.executed.assert_not_called()
    run.errors.assert_not_called()
    [result] = run.results
    assert "carries no Group-IB ASM indicator data" in result.readable_output
    assert result.ignore_auto_extract is True
    assert run.outputs == []


def test_each_run_replaces_the_outcomes_of_the_run_before(mocker):
    """A playbook that reads the outcomes sees only the last run's, even when that run created nothing."""
    first = _run(mocker, _incident(DOMAIN_SPEC))
    assert first.outputs == [_outcome("example-anon1.example", "Domain")]
    second = _run(mocker, _incident())
    assert second.outputs == []


def test_a_run_that_fails_before_it_creates_anything_leaves_no_outcome_behind(mocker):
    run = _run(mocker, _incident(), args={"indicator_data": "{not json"})
    assert run.outputs == []
    run.errors.assert_called_once()


def test_the_argument_replaces_the_incident_data(mocker):
    run = _run(mocker, _incident(CVE_SPEC), args={"indicator_data": json.dumps([DOMAIN_SPEC])})
    assert _created_values(run.executed) == ["example-anon1.example"]
    run = _run(mocker, _incident(CVE_SPEC), args={"indicator_data": [DOMAIN_SPEC]})
    assert _created_values(run.executed) == ["example-anon1.example"]


def test_a_spec_without_a_value_or_a_type_is_reported_and_the_others_are_created(mocker):
    run = _run(mocker, _incident({"value": "", "type": "CVE"}, "junk", DOMAIN_SPEC))
    assert _created_values(run.executed) == ["example-anon1.example"]
    assert [(output["value"], output["created"]) for output in run.outputs] == [
        ("", False),
        ("", False),
        ("example-anon1.example", True),
    ]
    assert run.outputs[0]["error"] == "The entry names no indicator value and type."


@pytest.mark.parametrize(
    "data,reason",
    [
        ("{not json", "indicator_data is not a JSON list of indicators: "),
        ("42", "indicator_data is not a JSON list of indicators."),
        (json.dumps({"value": "CVE-2099-0001"}), "indicator_data must be a JSON list of indicator objects, not a single object."),
    ],
    ids=["not-json", "not-a-list", "one-object"],
)
def test_an_argument_that_is_not_a_json_list_fails_the_script_and_is_named(mocker, data, reason):
    """The argument replaces the field, so the error names the argument the author passed, not the field."""
    run = _run(mocker, _incident(CVE_SPEC), args={"indicator_data": data})
    run.executed.assert_not_called()
    assert run.results is None
    assert run.errors.call_args.args[0].startswith(f"GIBASMCreateIndicators failed: {reason}")


@pytest.mark.parametrize(
    "data,reason",
    [
        ("{not json", "GIB ASM Indicator Data is not a JSON list of indicators: "),
        ('"CVE-2099-0001"', "GIB ASM Indicator Data is not a JSON list of indicators."),
        (
            json.dumps({"value": "CVE-2099-0001"}),
            "GIB ASM Indicator Data must be a JSON list of indicator objects, not a single object.",
        ),
    ],
    ids=["not-json", "not-a-list", "one-object"],
)
def test_a_field_that_is_not_a_json_list_fails_the_script_and_is_named(mocker, data, reason):
    run = _run(mocker, {"id": "302", "CustomFields": {"gibasmindicatordata": data}})
    run.executed.assert_not_called()
    assert run.results is None
    assert run.errors.call_args.args[0].startswith(f"GIBASMCreateIndicators failed: {reason}")


def test_a_json_object_given_as_the_argument_is_refused_in_plain_words(mocker):
    """A playbook can hand the argument one context object; parsing its text form would quote a Python repr."""
    run = _run(mocker, _incident(CVE_SPEC), args={"indicator_data": {"value": "CVE-2099-0001", "type": "CVE"}})
    run.executed.assert_not_called()
    assert run.results is None
    assert run.errors.call_args.args[0] == (
        "GIBASMCreateIndicators failed: indicator_data must be a JSON list of indicator objects, not a single object."
    )
    assert run.outputs == []


@pytest.mark.parametrize(
    "tags,expected",
    [("Group-IB ASM", "Group-IB ASM"), ("Group-IB ASM, look-alike", "Group-IB ASM,look-alike"), (["a", "", "b"], "a,b")],
    ids=["one-tag", "comma-joined", "list"],
)
def test_tags_are_read_as_tags_whether_given_as_a_list_or_as_text(mocker, tags, expected):
    run = _run(mocker, _incident({**DOMAIN_SPEC, "tags": tags}))
    [arguments] = _calls(run.executed, "createNewIndicator")
    assert arguments["tags"] == expected


@pytest.mark.parametrize("relationships", [CVE_SPEC["relationships"][0], "related-to"], ids=["object", "string"])
def test_relationships_that_are_not_a_list_are_reported_and_the_indicator_is_still_created(mocker, relationships):
    run = _run(mocker, _incident({**CVE_SPEC, "relationships": relationships}, DOMAIN_SPEC))
    run.errors.assert_not_called()
    run.searched.assert_not_called()
    assert _created_values(run.executed) == ["CVE-2099-0001", "example-anon1.example"]
    assert run.outputs == [
        _outcome("CVE-2099-0001", "CVE", error="The entry's relationships are not a list, so none was sent."),
        _outcome("example-anon1.example", "Domain"),
    ]
    assert len(run.results) == 1


def test_an_indicator_takes_no_argument_its_spec_leaves_empty(mocker):
    spec = {**CVE_SPEC, "description": "", "firstseenbysource": None, "fields": {"cvss": ""}, "relationships": []}
    run = _run(mocker, _incident(spec, incident_id=""))
    assert _calls(run.executed, "createNewIndicator") == [
        {
            "value": "CVE-2099-0001",
            "type": "CVE",
            "source": SOURCE,
            "tags": "Group-IB ASM",
            "lastseenbysource": spec["lastseenbysource"],
        }
    ]


def test_a_relationship_takes_no_date_its_indicator_leaves_empty(mocker):
    spec = {**CVE_SPEC, "firstseenbysource": None, "lastseenbysource": ""}
    run = _run(mocker, _incident(spec))
    [entry] = _relationship_entries(run.results)
    assert entry["fields"] == {}


def test_the_result_lists_every_indicator_and_opts_out_of_extraction(mocker):
    run = _run(mocker, _incident(CVE_SPEC, DOMAIN_SPEC))
    indicators = run.results[0]
    assert isinstance(indicators, CommandResults)
    assert indicators.outputs is None
    assert indicators.ignore_auto_extract is True
    assert indicators.readable_output.startswith(
        "Created 2 of 2 indicators and linked them to this incident, and sent 1 relationship(s) for the server to save."
    )
    assert "|value|type|created|relationships|" in indicators.readable_output
    assert "example-anon1.example" in indicators.readable_output


def test_the_yaml_declares_the_argument_and_every_output_key():
    with open(os.path.join(HERE, "GIBASMCreateIndicators.yml"), encoding="utf-8") as handle:
        spec = yaml.safe_load(handle)
    assert [argument["name"] for argument in spec["args"]] == ["indicator_data"]
    assert {output["contextPath"] for output in spec["outputs"]} == {
        f"GIBASM.Indicator.{key}" for key in script.Outcome("", "", False).output()
    }
    assert spec["name"] == spec["commonfields"]["id"] == "GIBASMCreateIndicators"


def test_a_relationship_that_does_not_name_its_three_parts_is_left_out(mocker):
    spec = {**CVE_SPEC, "relationships": ["junk", {"name": "related-to", "entity_b": "203.0.113.10"}, *CVE_SPEC["relationships"]]}
    run = _run(mocker, _incident(spec))
    assert [entry["entityB"] for entry in _relationship_entries(run.results)] == ["203.0.113.10"]


def test_a_relationship_is_an_entity_relationship_of_the_server_s_kind(mocker):
    run = _run(mocker, _incident(CVE_SPEC))
    [relationship] = run.results[1].relationships
    assert isinstance(relationship, EntityRelationship)
