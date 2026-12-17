import json
import os
import re
import time
from copy import deepcopy
from itertools import islice

import pytest

import demistomock as demisto
from CommonServerPython import EntryType

from GIBASMIncidentUpdate import (
    _ASM_FIELD_PREFIX,
    _PROPAGATED_NATIVE_FIELDS,
    MAX_INCIDENTS,
    NOT_RUN_BY_A_RULE,
    PAGE_SIZE,
    CloseReason,
    ExistingIncident,
    FieldComparator,
    IncidentStore,
    IncomingRecord,
    IncomingRecordHandler,
    Verdict,
    main,
)

GIBASMID = "asm-issue-9f3aabbb-1111-2222-3333-444455556666"

# As a pre-processing rule passes it: not created yet, so without an ID.
INCOMING_INCIDENT = {
    "name": "Test GIB ASM Issue",
    "type": "GIB ASM Issue",
    "status": 1,
    "labels": [
        {"type": "id", "value": GIBASMID},
        {"type": "Brand", "value": "Group-IB Attack Surface Management"},
    ],
    "CustomFields": {
        "gibasmid": GIBASMID,
        "gibasmstatus": "Detected",
        "gibasmseverity": "high",
        "gibasmcategory": "Misconfiguration",
        "gibasmasset": "example.com",
    },
}


def _wrap_page(data, total=None):
    """A `getIncidents` answer: one page of incidents and the number of matches."""
    return [{"Type": EntryType.NOTE, "Contents": {"data": data, "total": len(data) if total is None else total}}]


def _incident(incident_id, company=None, **custom_fields):
    """An incident as `getIncidents` returns it: the pack's fields sit under `CustomFields`."""
    fields = {"gibasmid": GIBASMID, **custom_fields}
    if company is not None:
        fields["gibasmcompanyid"] = company
    return {"id": str(incident_id), "CustomFields": fields}


GET_INCIDENTS_FOUND = _wrap_page([_incident(100)])
GET_INCIDENTS_EMPTY = _wrap_page([])
GET_INCIDENTS_MULTIPLE = _wrap_page([_incident(incident_id) for incident_id in (100, 101, 102)])
OK_ENTRY = [{"Type": EntryType.NOTE, "Contents": "ok"}]


def _error_entry(message):
    return [{"Type": EntryType.ERROR, "Contents": message}]


def _record(incident):
    """The record an incoming incident carries, under the test identifier when the incident names none."""
    record = IncomingRecord.from_incident({"gibasmid": GIBASMID, **incident})
    assert record is not None
    return record


def _changed_fields(search_result, updates):
    return FieldComparator().changed_fields(ExistingIncident.from_search_result(search_result), updates)


def test_gibasmid_from_custom_fields():
    assert IncomingRecord.find_record_id({"CustomFields": {"gibasmid": GIBASMID}}) == GIBASMID


def test_gibasmid_from_top_level():
    assert IncomingRecord.find_record_id({"gibasmid": GIBASMID}) == GIBASMID


def test_gibasmid_from_raw_json_id():
    assert IncomingRecord.find_record_id({"rawJSON": json.dumps({"id": GIBASMID})}) == GIBASMID


def test_gibasmid_from_dbot_mirror_id():
    assert IncomingRecord.find_record_id({"dbotMirrorId": GIBASMID}) == GIBASMID


def test_gibasmid_missing():
    assert IncomingRecord.find_record_id({"name": "test"}) is None


def test_gibasmid_whitespace_only_is_missing():
    assert IncomingRecord.find_record_id({"CustomFields": {"gibasmid": "   "}}) is None


def test_gibasmid_malformed_raw_json_is_ignored():
    assert IncomingRecord.find_record_id({"rawJSON": "{not-valid-json"}) is None


def test_gibasmid_is_read_from_the_custom_field_first():
    incident = {
        "CustomFields": {"gibasmid": "cf"},
        "gibasmid": "top",
        "rawJSON": json.dumps({"id": "raw"}),
        "dbotMirrorId": "mirror",
    }
    assert IncomingRecord.find_record_id(incident) == "cf"


def test_a_blank_gibasmid_falls_through_to_the_next_source():
    assert IncomingRecord.find_record_id({"CustomFields": {"gibasmid": " "}, "gibasmid": "top"}) == "top"


def test_an_incident_without_a_gibasmid_carries_no_record():
    assert IncomingRecord.from_incident({"name": "test"}) is None


def _make_full_page() -> list[dict]:
    return [_incident(i) for i in range(PAGE_SIZE)]


def test_the_search_filters_on_the_identifier_alone(mocker):
    """`gibasmid` is the one searchable field of the pack; the company is compared in the script."""
    execute = mocker.patch.object(demisto, "executeCommand", return_value=GET_INCIDENTS_EMPTY)
    list(IncidentStore().open_duplicates(GIBASMID, "company-a"))
    assert execute.call_args.args[1]["query"] == f'gibasmid:"{GIBASMID}" and -status:Closed'


def test_open_duplicates_keeps_only_the_incidents_of_the_incoming_company(mocker):
    """An ID that collides across companies must not merge one company's finding into another's."""
    page = [_incident(100, "company-a"), _incident(101, "company-b"), _incident(102), _incident(103, " company-a ")]
    mocker.patch.object(demisto, "executeCommand", return_value=_wrap_page(page))
    assert [incident.incident_id for incident in IncidentStore().open_duplicates(GIBASMID, "company-a")] == ["100", "103"]


def test_open_duplicates_of_a_record_without_a_company_are_every_match(mocker):
    page = [_incident(100, "company-a"), _incident(101)]
    mocker.patch.object(demisto, "executeCommand", return_value=_wrap_page(page))
    assert [incident.incident_id for incident in IncidentStore().open_duplicates(GIBASMID)] == ["100", "101"]


def test_open_duplicates_query_shape(mocker):
    execute_command_mock = mocker.patch.object(demisto, "executeCommand", return_value=GET_INCIDENTS_FOUND)
    list(IncidentStore().open_duplicates(GIBASMID))

    args = execute_command_mock.call_args.args
    assert args[0] == "getIncidents"
    assert args[1]["query"] == f'gibasmid:"{GIBASMID}" and -status:Closed'
    assert args[1]["sort"] == "created.desc"
    assert args[1]["size"] == PAGE_SIZE
    assert args[1]["page"] == 0


def test_open_duplicates_query_escapes_a_quote_in_the_identifier(mocker):
    execute_command_mock = mocker.patch.object(demisto, "executeCommand", return_value=GET_INCIDENTS_EMPTY)
    list(IncidentStore().open_duplicates('inj"ected:id'))
    query = execute_command_mock.call_args.args[1]["query"]
    assert 'gibasmid:"inj\\"ected:id"' in query


def test_the_phrase_escape_doubles_a_backslash_before_escaping_a_quote():
    assert IncidentStore._escape_lucene_phrase('a\\"b') == 'a\\\\\\"b'
    assert IncidentStore._escape_lucene_phrase("a\r\nb\x00") == "a  b"


def test_open_duplicates_stops_on_partial_page(mocker):
    execute_command_mock = mocker.patch.object(demisto, "executeCommand", return_value=GET_INCIDENTS_FOUND)
    result = list(IncidentStore().open_duplicates(GIBASMID))
    assert result == [ExistingIncident("100", _incident(100))]
    assert execute_command_mock.call_count == 1


def test_open_duplicates_fetches_subsequent_pages_when_full(mocker):
    pages = [
        _wrap_page(_make_full_page()),
        _wrap_page([_incident(999)]),
    ]
    execute_command_mock = mocker.patch.object(demisto, "executeCommand", side_effect=pages)
    result = list(IncidentStore().open_duplicates(GIBASMID))

    assert execute_command_mock.call_count == 2
    assert len(result) == PAGE_SIZE + 1
    assert execute_command_mock.call_args_list[0].args[1]["page"] == 0
    assert execute_command_mock.call_args_list[1].args[1]["page"] == 1


def test_a_search_whose_pages_never_run_short_stops_at_the_pages_max_incidents_needs(mocker):
    execute = mocker.patch.object(demisto, "executeCommand", return_value=_wrap_page(_make_full_page()))
    store = IncidentStore(max_incidents=2 * PAGE_SIZE)
    read = list(islice(store._results("gibasmid:any", PAGE_SIZE), 10 * PAGE_SIZE))
    assert len(read) == 3 * PAGE_SIZE
    assert execute.call_count == 3


def test_open_duplicates_respects_the_max_incidents_cap(mocker):
    pages = [_wrap_page(_make_full_page())] * 10
    execute_command_mock = mocker.patch.object(demisto, "executeCommand", side_effect=pages)

    result = list(IncidentStore(max_incidents=50).open_duplicates(GIBASMID))

    assert len(result) == 50
    assert execute_command_mock.call_count == 1


def _cap_lines(debug):
    return [call.args[0] for call in debug.call_args_list if "reached max_incidents" in call.args[0]]


def test_the_cap_line_is_written_only_when_a_search_result_is_left_unread(mocker):
    debug = mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "executeCommand", return_value=_wrap_page([_incident(100), _incident(101)]))
    assert len(list(IncidentStore(max_incidents=2).open_duplicates(GIBASMID))) == 2
    assert _cap_lines(debug) == []

    mocker.patch.object(demisto, "executeCommand", return_value=_wrap_page([_incident(100), _incident(101), _incident(102)]))
    assert len(list(IncidentStore(max_incidents=2).open_duplicates(GIBASMID))) == 2
    assert _cap_lines(debug) == [f"[GIB-ASM-dedup] reached max_incidents=2 for gibasmid={GIBASMID}; remaining duplicates skipped"]


def test_open_duplicates_handles_error_response_gracefully(mocker):
    mocker.patch.object(demisto, "executeCommand", return_value=_error_entry("boom"))
    logged = mocker.patch.object(demisto, "error")
    assert list(IncidentStore().open_duplicates(GIBASMID)) == []
    assert logged.call_args.args[0].startswith("[GIB-ASM-dedup] getIncidents error or empty on page=0: ")


def test_a_failed_search_page_ends_the_search_with_what_was_read(mocker):
    pages = [_wrap_page(_make_full_page()), _error_entry("boom")]
    mocker.patch.object(demisto, "executeCommand", side_effect=pages)
    mocker.patch.object(demisto, "error")
    assert len(list(IncidentStore().open_duplicates(GIBASMID))) == PAGE_SIZE


def test_open_duplicates_handles_empty_response(mocker):
    mocker.patch.object(demisto, "executeCommand", return_value=GET_INCIDENTS_EMPTY)
    assert list(IncidentStore().open_duplicates(GIBASMID)) == []


def test_open_duplicates_handles_none_response(mocker):
    mocker.patch.object(demisto, "executeCommand", return_value=None)
    mocker.patch.object(demisto, "error")
    assert list(IncidentStore().open_duplicates(GIBASMID)) == []


@pytest.mark.parametrize(
    "answer",
    [[{"Type": EntryType.NOTE, "Contents": "No incidents found"}], ["not an entry"]],
    ids=["text-contents", "no-entry"],
)
def test_a_search_answer_without_a_result_object_is_taken_as_no_data(mocker, answer):
    """`getIncidents` can answer with a note whose Contents is text; that must not fail the rule on the incoming incident."""
    mocker.patch.object(demisto, "incident", return_value=deepcopy(INCOMING_INCIDENT))
    mocker.patch.object(demisto, "executeCommand", return_value=answer)
    debug = mocker.patch.object(demisto, "debug")
    failed = mocker.patch("GIBASMIncidentUpdate.return_error")
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    failed.assert_not_called()
    results.assert_called_once_with(True)
    assert "[GIB-ASM-dedup] getIncidents answered page=0 without a result object; taken as no data" in [
        call.args[0] for call in debug.call_args_list
    ]


def test_open_duplicates_skips_a_search_result_without_an_id(mocker):
    """Without an id there is nothing `setIncident` or `closeInvestigation` could address."""
    page = [{"id": " ", "CustomFields": {"gibasmid": GIBASMID}}, _incident(100), {"CustomFields": {"gibasmid": GIBASMID}}]
    mocker.patch.object(demisto, "executeCommand", return_value=_wrap_page(page))
    assert [incident.incident_id for incident in IncidentStore().open_duplicates(GIBASMID)] == ["100"]


def _paged(*pages):
    """A `getIncidents` mock that answers each page number with the page given for it, and nothing after."""

    def execute(command, args):
        return _wrap_page(pages[args["page"]] if args["page"] < len(pages) else [])

    return execute


def test_newest_closed_reads_one_page_and_takes_the_newest_closed_incident_of_the_company(mocker):
    closed = _incident(77, "company-a", gibasmstatus="Solved")
    page = [_incident(76, "company-b"), {"id": " "}, closed, _incident(78, "company-a")]
    execute = mocker.patch.object(demisto, "executeCommand", side_effect=_paged(page))
    assert IncidentStore().newest_closed(GIBASMID, "company-a") == ExistingIncident("77", closed)
    execute.assert_called_once_with(
        "getIncidents",
        {"query": f'gibasmid:"{GIBASMID}" and status:Closed', "sort": "created.desc", "size": PAGE_SIZE, "page": 0},
    )


def test_newest_closed_reads_the_next_page_when_the_first_holds_only_other_companies(mocker):
    pages = [[_incident(index, "company-b") for index in range(PAGE_SIZE)], [_incident(77, "company-a")]]
    execute = mocker.patch.object(demisto, "executeCommand", side_effect=_paged(*pages))
    assert IncidentStore().newest_closed(GIBASMID, "company-a").incident_id == "77"
    assert [call.args[1]["page"] for call in execute.call_args_list] == [0, 1]


def test_newest_closed_is_none_without_a_closed_incident(mocker):
    mocker.patch.object(demisto, "executeCommand", return_value=GET_INCIDENTS_EMPTY)
    assert IncidentStore().newest_closed(GIBASMID) is None


def test_a_closed_lookup_that_reaches_its_cap_writes_no_cap_line(mocker):
    debug = mocker.patch.object(demisto, "debug")
    other = {"CustomFields": {"gibasmid": GIBASMID, "gibasmcompanyid": "company-b"}}
    page = [dict(other, id="1"), dict(other, id="2"), _incident(3, "company-a")]
    execute = mocker.patch.object(demisto, "executeCommand", side_effect=_paged(page))
    assert IncidentStore(max_incidents=2).newest_closed(GIBASMID, "company-a") is None
    assert [call.args[1]["page"] for call in execute.call_args_list] == [0]
    assert _cap_lines(debug) == []


def test_the_close_sends_the_reason_as_the_plain_string_xsoar_knows(mocker):
    execute = mocker.patch.object(demisto, "executeCommand", return_value=OK_ENTRY)
    assert IncidentStore().close("100", CloseReason.FALSE_POSITIVE, "note") is True
    execute.assert_called_once_with("closeInvestigation", {"id": "100", "closeReason": "False Positive", "closeNotes": "note"})
    assert type(execute.call_args.args[1]["closeReason"]) is str


@pytest.mark.parametrize("command", ["setIncident", "closeInvestigation"])
def test_a_failed_command_is_written_to_the_error_log(mocker, command):
    mocker.patch.object(demisto, "executeCommand", return_value=_error_entry("refused"))
    logged = mocker.patch.object(demisto, "error")
    store = IncidentStore()
    succeeded = (
        store.update("100", {"gibasmstatus": "Solved"})
        if command == "setIncident"
        else store.close("100", CloseReason.RESOLVED, "")
    )
    assert succeeded is False
    logged.assert_called_once_with(f"[GIB-ASM-dedup] {command} failed for 100: refused")


def test_update_fields_propagates_what_asm_owns():
    incident = deepcopy(INCOMING_INCIDENT)
    incident["occurred"] = "2025-01-01T00:00:00Z"
    incident["severity"] = 3

    update_fields = _record(incident).update_fields

    assert update_fields["gibasmid"] == GIBASMID
    assert update_fields["gibasmstatus"] == "Detected"
    assert update_fields["gibasmseverity"] == "high"
    assert update_fields["name"] == "Test GIB ASM Issue"
    assert update_fields["occurred"] == "2025-01-01T00:00:00Z"
    assert update_fields["severity"] == 3


def test_update_fields_leaves_analyst_owned_fields_alone():
    """`owner`, `status`, `phase` and `dueDate` belong to XSOAR and the analyst."""
    incident = deepcopy(INCOMING_INCIDENT)
    incident.update({"owner": "analyst", "phase": "Investigation", "dueDate": "2025-02-01T00:00:00Z"})

    update_fields = _record(incident).update_fields

    for key in ("id", "CustomFields", "status", "owner", "phase", "dueDate", "labels", "type", "rawJSON"):
        assert key not in update_fields, f"{key} must not be propagated"


def test_update_fields_ignores_non_asm_custom_fields():
    incident = {"name": "x", "CustomFields": {"gibasmid": GIBASMID, "someothertool": "value"}}
    update_fields = _record(incident).update_fields
    assert update_fields["gibasmid"] == GIBASMID
    assert "someothertool" not in update_fields


def test_update_fields_drops_none_values():
    incident = {"name": "x", "severity": None, "CustomFields": {"gibasmid": GIBASMID, "gibasmseverity": None}}
    update_fields = _record(incident).update_fields
    assert "severity" not in update_fields
    assert "gibasmseverity" not in update_fields


def test_main_no_gibasmid_returns_true(mocker):
    mocker.patch.object(demisto, "incident", return_value={"name": "test"})
    mock_results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    mock_results.assert_called_once_with(True)


def test_main_no_duplicate_returns_true(mocker):
    mocker.patch.object(demisto, "incident", return_value=deepcopy(INCOMING_INCIDENT))
    mocker.patch.object(demisto, "executeCommand", return_value=GET_INCIDENTS_EMPTY)
    mock_results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    mock_results.assert_called_once_with(True)


def _incident_with_status(status):
    incident = deepcopy(INCOMING_INCIDENT)
    incident["CustomFields"]["gibasmstatus"] = status
    return incident


def _execute_with_closed_incident(open_page, closed_page):
    """`getIncidents` answers the open search with `open_page` and the closed one with `closed_page`, on page 0 only."""

    def execute(command, args):
        if command == "getIncidents":
            if args["page"] > 0:
                return GET_INCIDENTS_EMPTY
            return closed_page if " and status:Closed" in args["query"] else open_page
        return OK_ENTRY

    return execute


CLOSED_INCIDENT = _wrap_page([_incident(77, gibasmstatus="Detected")])


@pytest.mark.parametrize(
    "status, expected",
    [
        ("Solved", True),
        # How a solve made by a person or through the API reads back.
        ("Manually solved", True),
        ("Ignored", True),
        ("False positive", True),
        # The triage playbook escalates an issue by moving it to this status.
        ("Under review", True),
        ("confirmed", True),
        ("false", True),
        ("Detected", False),
        ("new", False),
        ("", False),
        (None, False),
    ],
)
def test_records_a_decision_reads_the_statuses_the_playbooks_and_analysts_write(status, expected):
    assert _record({"CustomFields": {"gibasmstatus": status}}).records_a_decision is expected


@pytest.mark.parametrize("status", ["False positive", "Solved", "Ignored", "Under review", "confirmed", "false"])
def test_a_record_whose_decision_was_written_and_whose_incident_is_closed_opens_no_new_incident(mocker, status):
    """The playbooks write the status to ASM and the incident is closed; the next full re-walk brings the record back,
    and keeping it would open a new incident for every decision on the same finding."""
    mocker.patch.object(demisto, "incident", return_value=_incident_with_status(status))
    execute = mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, CLOSED_INCIDENT)
    )
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    results.assert_called_once_with(False)

    queries = [c.args[1]["query"] for c in execute.call_args_list if c.args[0] == "getIncidents"]
    assert queries == [f'gibasmid:"{GIBASMID}" and -status:Closed', f'gibasmid:"{GIBASMID}" and status:Closed']
    set_calls = [c.args[1] for c in execute.call_args_list if c.args[0] == "setIncident"]
    assert len(set_calls) == 1
    assert set_calls[0]["id"] == "77"
    assert set_calls[0]["gibasmstatus"] == status


def test_a_solved_record_with_no_incident_at_all_is_kept(mocker):
    """With no status selected for closing, a first fetch that includes solved issues still creates their incidents."""
    mocker.patch.object(demisto, "incident", return_value=_incident_with_status("Solved"))
    mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, GET_INCIDENTS_EMPTY)
    )
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    results.assert_called_once_with(True)


def test_an_active_record_whose_incident_is_closed_opens_a_new_incident(mocker):
    """A finding that comes back after its incident was closed is a new piece of work."""
    mocker.patch.object(demisto, "incident", return_value=_incident_with_status("Detected"))
    execute = mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, CLOSED_INCIDENT)
    )
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    results.assert_called_once_with(True)
    assert all(
        "status:Closed" not in c.args[1]["query"] or "-status:Closed" in c.args[1]["query"] for c in execute.call_args_list
    )


def test_a_solved_record_with_an_open_incident_updates_that_incident(mocker):
    mocker.patch.object(demisto, "incident", return_value=_incident_with_status("Solved"))
    execute = mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_FOUND, CLOSED_INCIDENT)
    )
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    results.assert_called_once_with(False)
    set_calls = [c.args[1] for c in execute.call_args_list if c.args[0] == "setIncident"]
    assert [call["id"] for call in set_calls] == ["100"]


def test_the_closed_incident_of_another_company_is_not_refreshed(mocker):
    incident = _incident_with_status("Solved")
    incident["CustomFields"]["gibasmcompanyid"] = "company-a"
    mocker.patch.object(demisto, "incident", return_value=incident)
    execute = mocker.patch.object(
        demisto,
        "executeCommand",
        side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, _wrap_page([_incident(77, "company-b")])),
    )
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    assert [c for c in execute.call_args_list if c.args[0] == "setIncident"] == []
    results.assert_called_once_with(True)


def test_a_closed_incident_without_an_id_is_not_one_to_refresh(mocker):
    mocker.patch.object(demisto, "incident", return_value=_incident_with_status("Solved"))
    execute = mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, _wrap_page([{"id": " "}]))
    )
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    assert [c for c in execute.call_args_list if c.args[0] == "setIncident"] == []
    results.assert_called_once_with(True)


def test_a_failed_refresh_of_the_closed_incident_still_drops_the_echo(mocker):
    """The closed incident exists; whether its fields could be written does not decide whether a new one opens."""
    mocker.patch.object(demisto, "incident", return_value=_incident_with_status("Solved"))
    mocker.patch.object(demisto, "error")

    def execute(command, args):
        if command == "getIncidents":
            if args["page"] > 0 or " and status:Closed" not in args["query"]:
                return GET_INCIDENTS_EMPTY
            return CLOSED_INCIDENT
        return _error_entry("refused")

    executed = mocker.patch.object(demisto, "executeCommand", side_effect=execute)
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    assert [call.args[1]["id"] for call in executed.call_args_list if call.args[0] == "setIncident"] == ["77"]
    results.assert_called_once_with(False)


def _handler():
    return IncomingRecordHandler(IncidentStore(), FieldComparator(), {})


def test_the_verdict_explains_a_drop_without_an_open_incident_in_the_debug_log(mocker):
    mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, CLOSED_INCIDENT)
    )
    debug = mocker.patch.object(demisto, "debug")

    echo = _handler().evaluate(_incident_with_status("Solved"))
    assert echo == Verdict(keep=False, reason=f"gibasmid={GIBASMID} arrived as 'Solved' and its incident is closed; dropped")
    assert debug.call_args.args[0] == f"[GIB-ASM-dedup] {echo.reason}"

    closing = deepcopy(INCOMING_INCIDENT)
    closing["CustomFields"]["gibasmclosereason"] = "Resolved"
    closed = _handler().evaluate(closing)
    assert closed == Verdict(
        keep=False, reason=f"gibasmid={GIBASMID} arrived as 'Detected', which closes an incident, and has none; dropped"
    )
    assert debug.call_args.args[0] == f"[GIB-ASM-dedup] {closed.reason}"


def test_the_verdict_keeps_a_new_finding_and_an_incident_without_a_record(mocker):
    mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, CLOSED_INCIDENT)
    )
    debug = mocker.patch.object(demisto, "debug")
    info = mocker.patch.object(demisto, "info")
    assert _handler().evaluate(_incident_with_status("Detected")) == Verdict(keep=True)
    info.assert_called_once_with(
        f"[GIB-ASM-dedup] gibasmid={GIBASMID} has no incident the script can read; a new incident is created. "
        "An incident that carries roles is read only when the script's Run as role may read it."
    )
    assert _handler().evaluate({"name": "test"}) == Verdict(keep=True)
    assert debug.call_args.args[0] == "[GIB-ASM-dedup] gibasmid=None"
    assert info.call_count == 1


def test_the_script_runs_as_a_role_that_reads_incidents_with_roles():
    """Under Limited User `getIncidents` returns no incident that carries roles, so their records would open duplicates."""
    with open(os.path.join(os.path.dirname(__file__), "GIBASMIncidentUpdate.yml"), encoding="utf-8") as handle:
        assert re.search(r"^runas: DBotRole$", handle.read(), re.MULTILINE)
    with open(os.path.join(os.path.dirname(__file__), "..", "..", ".pack-ignore"), encoding="utf-8") as handle:
        assert "[file:GIBASMIncidentUpdate.yml]\nignore=SC106\n" in handle.read()


def test_main_keeps_the_incident_and_logs_the_failure_when_the_context_carries_no_incident(mocker):
    mocker.patch.object(demisto, "incident", return_value=None)
    logged = mocker.patch.object(demisto, "error")
    failed = mocker.patch("GIBASMIncidentUpdate.return_error")
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    message = "The pre-processing context carried no incident object; got NoneType."
    [[text]] = [call.args for call in logged.call_args_list]
    assert text.startswith(f"[GIB-ASM-dedup] failed, the incoming incident is kept: {message}\nTraceback")
    results.assert_called_once_with(True)
    failed.assert_not_called()


def test_main_keeps_the_incoming_incident_when_the_rule_fails_on_it(mocker):
    """A failure of the script must not cost the record: the incident is created and the error log has the traceback."""
    mocker.patch.object(demisto, "incident", return_value=deepcopy(INCOMING_INCIDENT))
    mocker.patch("GIBASMIncidentUpdate.IncomingRecordHandler.evaluate", side_effect=RuntimeError("search broke"))
    logged = mocker.patch.object(demisto, "error")
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    results.assert_called_once_with(True)
    assert "the incoming incident is kept: search broke" in logged.call_args.args[0]
    assert "RuntimeError: search broke" in logged.call_args.args[0]


def _existing(incident_id="302", **custom_fields):
    """An incident that exists already, as `demisto.incident()` returns it to a script run in its War Room."""
    incident = deepcopy(INCOMING_INCIDENT)
    incident["id"] = incident_id
    incident["CustomFields"].update(custom_fields)
    return incident


def _answering_by_query(by_id, by_record):
    """`executeCommand` answering the search by incident ID with `by_id` and the searches by record with `by_record`."""

    def execute(command, args):
        if command != "getIncidents":
            return OK_ENTRY
        return by_id if "id" in args else by_record

    return execute


@pytest.mark.parametrize("stored_id", ["302", 302], ids=["text", "number"])
def test_run_on_an_incident_that_exists_already_the_script_changes_nothing_and_says_so(mocker, stored_id):
    """A rule runs before its incident is created, so an existing incident means a run by hand, as DBotRole: the open
    incidents of the record, the analyst's own and those they cannot see, stay as they are."""
    incident = _existing(gibasmclosereason="Resolved")
    mocker.patch.object(demisto, "incident", return_value=incident)
    execute = _answering_by_query(
        _wrap_page([{"id": stored_id, "CustomFields": incident["CustomFields"]}]), GET_INCIDENTS_MULTIPLE
    )
    executed = mocker.patch.object(demisto, "executeCommand", side_effect=execute)
    info = mocker.patch.object(demisto, "info")
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    assert [call.args for call in executed.call_args_list] == [("getIncidents", {"id": "302", "size": 1})]
    results.assert_called_once_with(
        "GIBASMIncidentUpdate works only as the script of a pre-processing rule, on an incident that is not created yet. "
        "Incident 302 already exists, so the script changed nothing."
    )
    assert results.call_args.args[0] == NOT_RUN_BY_A_RULE.format(incident_id="302")
    info.assert_called_once_with("[GIB-ASM-dedup] incident 302 already exists, so no rule ran the script; nothing is changed")


@pytest.mark.parametrize(
    "found",
    [[], [{"id": "100"}], [{"CustomFields": {}}], ["302"]],
    ids=["nothing", "another-incident", "no-id", "not-an-incident"],
)
def test_an_incoming_incident_whose_id_no_incident_has_yet_is_the_rule_s(mocker, found):
    """Only a search result with the same ID makes the incident an existing one."""
    mocker.patch.object(demisto, "incident", return_value=_existing())
    executed = mocker.patch.object(
        demisto, "executeCommand", side_effect=_answering_by_query(_wrap_page(found), GET_INCIDENTS_FOUND)
    )
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    results.assert_called_once_with(False)
    assert [call.args[1]["id"] for call in executed.call_args_list if call.args[0] == "setIncident"] == ["100"]


@pytest.mark.parametrize("incident_id", [None, "", "  "], ids=["none", "empty", "blank"])
def test_an_incoming_incident_without_an_id_is_not_looked_up(mocker, incident_id):
    mocker.patch.object(demisto, "incident", return_value=_existing(incident_id))
    executed = mocker.patch.object(demisto, "executeCommand", return_value=GET_INCIDENTS_EMPTY)
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    results.assert_called_once_with(True)
    searches = [call.args[1] for call in executed.call_args_list]
    assert searches
    assert all("id" not in search and search["query"].startswith("gibasmid:") for search in searches)


@pytest.mark.parametrize(
    "answer,reason",
    [
        (None, "no result object"),
        ([], "no result object"),
        (OK_ENTRY, "no result object"),
        (_error_entry("search is down"), "search is down"),
    ],
    ids=["none", "empty", "no-result-object", "error"],
)
def test_a_search_that_cannot_tell_whether_the_incident_exists_writes_nothing_and_keeps_it(mocker, answer, reason):
    """Without the answer the run may be one by hand, so nothing is written on a guess."""
    mocker.patch.object(demisto, "incident", return_value=_existing(gibasmclosereason="Resolved"))
    executed = mocker.patch.object(demisto, "executeCommand", side_effect=_answering_by_query(answer, GET_INCIDENTS_MULTIPLE))
    logged = mocker.patch.object(demisto, "error")
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    assert [call.args[0] for call in executed.call_args_list] == ["getIncidents"]
    results.assert_called_once_with(True)
    assert logged.call_args.args[0].startswith(
        "[GIB-ASM-dedup] failed, the incoming incident is kept: "
        f"getIncidents could not tell whether incident 302 exists: {reason}\nTraceback"
    )


def test_main_duplicate_found_calls_setincident_and_returns_false(mocker):
    mocker.patch.object(demisto, "incident", return_value=deepcopy(INCOMING_INCIDENT))

    def mock_execute_command(command, args):
        if command == "getIncidents":
            return GET_INCIDENTS_FOUND
        return OK_ENTRY

    execute_command_mock = mocker.patch.object(demisto, "executeCommand", side_effect=mock_execute_command)
    mock_results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    mock_results.assert_called_once_with(False)

    set_calls = [c for c in execute_command_mock.call_args_list if c.args[0] == "setIncident"]
    assert len(set_calls) == 1
    payload = set_calls[0].args[1]
    assert payload["id"] == "100"
    assert payload["name"] == "Test GIB ASM Issue"
    assert payload["gibasmstatus"] == "Detected"
    assert "gibasmid" not in payload, "a field the duplicate already holds is not written"


def test_main_updates_all_open_duplicates(mocker):
    mocker.patch.object(demisto, "incident", return_value=deepcopy(INCOMING_INCIDENT))

    def mock_execute_command(command, args):
        if command == "getIncidents":
            return GET_INCIDENTS_MULTIPLE
        return OK_ENTRY

    execute_command_mock = mocker.patch.object(demisto, "executeCommand", side_effect=mock_execute_command)
    mocker.patch("GIBASMIncidentUpdate.return_results")
    main()

    set_calls = [c for c in execute_command_mock.call_args_list if c.args[0] == "setIncident"]
    assert [c.args[1]["id"] for c in set_calls] == ["100", "101", "102"]


def test_main_setincident_failure_does_not_abort_remaining_updates(mocker):
    mocker.patch.object(demisto, "incident", return_value=deepcopy(INCOMING_INCIDENT))
    mocker.patch.object(demisto, "error")

    def mock_execute_command(command, args):
        if command == "getIncidents":
            return GET_INCIDENTS_MULTIPLE
        if args["id"] == "101":
            return _error_entry("boom")
        return OK_ENTRY

    execute_command_mock = mocker.patch.object(demisto, "executeCommand", side_effect=mock_execute_command)
    mock_results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()

    set_calls = [c for c in execute_command_mock.call_args_list if c.args[0] == "setIncident"]
    assert [c.args[1]["id"] for c in set_calls] == ["100", "101", "102"]
    mock_results.assert_called_once_with(False)


def test_main_updates_at_most_max_incidents_duplicates(mocker):
    mocker.patch.object(demisto, "incident", return_value=deepcopy(INCOMING_INCIDENT))

    full_page = _wrap_page(_make_full_page())

    def mock_execute_command(command, args):
        if command == "getIncidents":
            return full_page
        return OK_ENTRY

    execute_command_mock = mocker.patch.object(demisto, "executeCommand", side_effect=mock_execute_command)
    mocker.patch("GIBASMIncidentUpdate.return_results")
    main()

    set_calls = [c for c in execute_command_mock.call_args_list if c.args[0] == "setIncident"]
    assert len(set_calls) == MAX_INCIDENTS


PACK_ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", ".."))


def _mapper_asm_targets():
    """The cliNames of the ASM fields the incoming mapper populates."""
    path = os.path.join(PACK_ROOT, "Classifiers", "classifier-Group-IB_Attack_Surface_Management_(mapper).json")
    with open(path, encoding="utf-8") as handle:
        mapper = json.load(handle)
    fields_dir = os.path.join(PACK_ROOT, "IncidentFields")
    name_to_cli = {}
    for filename in os.listdir(fields_dir):
        if filename.endswith(".json"):
            with open(os.path.join(fields_dir, filename), encoding="utf-8") as handle:
                field = json.load(handle)
            name_to_cli[field["name"]] = field["cliName"]
    targets = set()
    for spec in mapper["mapping"].values():
        for target in spec["internalMapping"]:
            cli = name_to_cli.get(target)
            if cli and cli.startswith(_ASM_FIELD_PREFIX):
                targets.add(cli)
    return targets


def _pack_asm_field_clinames():
    fields_dir = os.path.join(PACK_ROOT, "IncidentFields")
    clinames = set()
    for filename in os.listdir(fields_dir):
        if filename.endswith(".json"):
            with open(os.path.join(fields_dir, filename), encoding="utf-8") as handle:
                clinames.add(json.load(handle)["cliName"])
    return {cli for cli in clinames if cli.startswith(_ASM_FIELD_PREFIX)}


def test_every_asm_field_of_the_pack_is_one_the_feed_populates():
    """The script copies every `gibasm` field of an incoming incident, so none may be one a playbook or an analyst sets."""
    assert _pack_asm_field_clinames() == _mapper_asm_targets()


def test_the_remediation_sla_timer_is_not_propagated():
    """The triage playbook starts the standard Remediation SLA timer; copying the incoming one would reset it."""
    incident = {"CustomFields": {"gibasmid": GIBASMID, "remediationsla": {"runStatus": "running"}}}
    assert "remediationsla" not in _record(incident).update_fields


def _matching_duplicate() -> dict:
    """A duplicate that already holds what the incoming incident carries."""
    return {
        "id": "100",
        "name": INCOMING_INCIDENT["name"],
        "CustomFields": dict(INCOMING_INCIDENT["CustomFields"]),
    }


def _run_main_with_skip(mocker, duplicates, skip="true"):
    mocker.patch.object(demisto, "incident", return_value=deepcopy(INCOMING_INCIDENT))
    mocker.patch.object(demisto, "args", return_value={"skip_unchanged_updates": skip})

    def mock_execute_command(command, args):
        if command == "getIncidents":
            return _wrap_page(duplicates)
        return OK_ENTRY

    execute = mocker.patch.object(demisto, "executeCommand", side_effect=mock_execute_command)
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    return execute, results


def test_changed_fields_reports_nothing_when_the_duplicate_already_matches():
    updates = _record(INCOMING_INCIDENT).update_fields
    assert _changed_fields(_matching_duplicate(), updates) == {}


def test_changed_fields_reports_only_what_moved():
    duplicate = _matching_duplicate()
    duplicate["CustomFields"]["gibasmstatus"] = "Fixed"
    assert _changed_fields(duplicate, _record(INCOMING_INCIDENT).update_fields) == {"gibasmstatus": "Detected"}


def test_a_field_the_duplicate_does_not_carry_counts_as_changed():
    """A search result that omits a field must be written, not assumed equal."""
    duplicate = _matching_duplicate()
    del duplicate["CustomFields"]["gibasmcategory"]
    assert "gibasmcategory" in _changed_fields(duplicate, _record(INCOMING_INCIDENT).update_fields)


@pytest.mark.parametrize(
    "stored,incoming",
    [
        ("2026-01-31T10:00:00Z", "2026-01-31T10:00:00+00:00"),
        ("7", 7),
        ("7.0", 7),
        (["b", "a"], ["a", "b"]),
        ([{"port": 443, "service": "https"}, {"port": 22}], [{"port": 22}, {"service": "https", "port": 443}]),
    ],
    ids=["timestamp-offset", "number-as-text", "number-precision", "multiselect-order", "grid-order"],
)
def test_the_same_content_in_a_different_shape_is_not_a_change(stored, incoming):
    """XSOAR reshapes values on the round-trip; if that read as a change, skipping could never fire."""
    duplicate = {"id": "100", "CustomFields": {"gibasmid": GIBASMID, "gibasmlastseen": stored}}
    assert _changed_fields(duplicate, {"gibasmlastseen": incoming}) == {}


# Two rows of the darkweb mentions grid, as the integration maps them.
MENTION_ROWS = [
    {
        "datetime": "2025-04-14T09:30:00Z",
        "forum": "forum.example",
        "nickname": "invented-nick",
        "topic": "Access for sale",
        "message": "\u2026 the admin panel of example.com, contact in private \u2026",
    },
    {
        "datetime": "2025-04-15T11:00:00Z",
        "forum": "chat.example",
        "nickname": "other-nick",
        "topic": "",
        "message": "example.com",
    },
]


def test_a_grid_that_comes_back_with_its_rows_and_their_keys_reordered_is_not_rewritten():
    stored = [dict(reversed(list(row.items()))) for row in reversed(MENTION_ROWS)]
    duplicate = {"id": "100", "CustomFields": {"gibasmid": GIBASMID, "gibasmdarkwebmentions": stored}}
    assert _changed_fields(duplicate, {"gibasmdarkwebmentions": deepcopy(MENTION_ROWS)}) == {}


@pytest.mark.parametrize(
    "stored",
    [[{}], [{"forum": "", "nickname": None}], [{}, {}]],
    ids=["placeholder-row", "row-of-empty-values", "two-placeholder-rows"],
)
def test_the_placeholder_row_of_an_unfilled_grid_matches_an_empty_grid(stored):
    """A grid that was never filled can be stored as a row without a value; it holds no row, as `[]` does."""
    duplicate = {"id": "100", "CustomFields": {"gibasmid": GIBASMID, "gibasmdarkwebmentions": stored}}
    assert _changed_fields(duplicate, {"gibasmdarkwebmentions": []}) == {}
    assert _changed_fields(duplicate, {"gibasmdarkwebmentions": MENTION_ROWS[:1]}) == {"gibasmdarkwebmentions": MENTION_ROWS[:1]}


@pytest.mark.parametrize(
    "incoming",
    [
        [MENTION_ROWS[0], dict(MENTION_ROWS[1], topic="Database for sale")],
        [*MENTION_ROWS, dict(MENTION_ROWS[1], nickname="third-nick")],
        MENTION_ROWS[:1],
        [*MENTION_ROWS, MENTION_ROWS[0]],
        [],
    ],
    ids=["changed-row", "added-row", "removed-row", "repeated-row", "emptied"],
)
def test_a_grid_whose_rows_changed_is_written_whole(incoming):
    """`setIncident` replaces a grid; the write carries every row the record has, not only the one that changed."""
    duplicate = {"id": "100", "CustomFields": {"gibasmid": GIBASMID, "gibasmdarkwebmentions": deepcopy(MENTION_ROWS)}}
    assert _changed_fields(duplicate, {"gibasmdarkwebmentions": incoming}) == {"gibasmdarkwebmentions": incoming}


@pytest.mark.parametrize("changed", [False, True], ids=["unchanged", "changed"])
def test_the_rule_writes_a_grid_to_the_duplicate_as_its_list_of_rows_only_when_a_row_changed(mocker, changed):
    details = [{"name": "CVE", "value": "CVE-2099-0001"}, {"name": "Port", "value": "443"}]
    incident = deepcopy(INCOMING_INCIDENT)
    incident["CustomFields"]["gibasmfindingdetails"] = details
    held = [details[1], {"name": "CVE", "value": "CVE-2099-0002" if changed else "CVE-2099-0001"}]
    duplicate = {
        "id": "100",
        "name": incident["name"],
        "CustomFields": {**incident["CustomFields"], "gibasmfindingdetails": held},
    }
    executed, results = _run_main(mocker, incident, [duplicate], args={"skip_unchanged_updates": "true"})
    assert _calls(executed, "setIncident") == ([{"id": "100", "gibasmfindingdetails": details}] if changed else [])
    results.assert_called_once_with(False)


def test_skip_enabled_writes_nothing_when_the_duplicate_is_up_to_date(mocker):
    execute, results = _run_main_with_skip(mocker, [_matching_duplicate()])
    assert [c for c in execute.call_args_list if c.args[0] == "setIncident"] == []
    results.assert_called_once_with(False)


def test_skip_enabled_writes_only_the_stale_duplicates(mocker):
    stale = _matching_duplicate()
    stale["id"] = "101"
    stale["CustomFields"]["gibasmstatus"] = "Fixed"
    execute, _ = _run_main_with_skip(mocker, [_matching_duplicate(), stale])

    set_calls = [c for c in execute.call_args_list if c.args[0] == "setIncident"]
    assert [c.args[1]["id"] for c in set_calls] == ["101"]
    assert set(set_calls[0].args[1]) == {"id", "gibasmstatus"}


def test_skip_disabled_writes_the_full_field_set_even_when_nothing_moved(mocker):
    execute, _ = _run_main_with_skip(mocker, [_matching_duplicate()], skip="false")
    set_calls = [c for c in execute.call_args_list if c.args[0] == "setIncident"]
    assert len(set_calls) == 1
    assert set_calls[0].args[1] == {"id": "100", **_record(INCOMING_INCIDENT).update_fields}


def test_with_no_setting_at_all_a_matching_duplicate_is_left_untouched(mocker):
    """With neither a stamp on the record nor an argument, the default skips a write that changes nothing."""
    mocker.patch.object(demisto, "incident", return_value=deepcopy(INCOMING_INCIDENT))
    mocker.patch.object(demisto, "args", return_value={})

    def mock_execute_command(command, args):
        if command == "getIncidents":
            return _wrap_page([_matching_duplicate()])
        return OK_ENTRY

    execute = mocker.patch.object(demisto, "executeCommand", side_effect=mock_execute_command)
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    assert not [c for c in execute.call_args_list if c.args[0] == "setIncident"]
    results.assert_called_once_with(False)


def test_the_yml_declares_the_argument_the_script_reads():
    """The YAML declares `skip_unchanged_updates` with the default the script assumes."""
    import yaml

    with open(os.path.join(os.path.dirname(os.path.realpath(__file__)), "GIBASMIncidentUpdate.yml"), encoding="utf-8") as handle:
        spec = yaml.safe_load(handle)
    declared = {arg["name"]: arg for arg in spec.get("args") or []}
    assert "skip_unchanged_updates" in declared
    assert declared["skip_unchanged_updates"]["defaultValue"] == "true"


@pytest.mark.parametrize(
    "stored,incoming",
    [
        ("1.20", "1.2"),
        ("1.10", "1.1"),
        ("007", "7"),
        ("1e3", "1000"),
    ],
    ids=["version-trailing-zero", "version-minor", "zero-padded-id", "exponent-notation"],
)
def test_two_different_strings_are_not_the_same_number(stored, incoming):
    """`1.20` and `1.2` are different software versions; reading them as numbers hides a change."""
    assert not FieldComparator().values_match(stored, incoming)
    duplicate = {"id": "100", "CustomFields": {"gibasmsoftwareversion": stored}}
    assert _changed_fields(duplicate, {"gibasmsoftwareversion": incoming})


@pytest.mark.parametrize(
    "stored,incoming,expected",
    [
        (None, None, True),
        (None, "", False),
        ("", None, False),
        (True, "true", True),
        (False, "false", True),
        (True, "false", False),
        (0, "0", True),
        (7, 7.0, True),
        ({"k": 1}, {"k": "1"}, False),
    ],
    ids=[
        "both-null",
        "null-vs-empty",
        "empty-vs-null",
        "bool-true",
        "bool-false",
        "bool-mismatch",
        "zero",
        "int-vs-float",
        "dict-inner-type",
    ],
)
def test_value_matching_edges(stored, incoming, expected):
    assert FieldComparator().values_match(stored, incoming) is expected


@pytest.mark.parametrize(
    "stored,incoming,expected",
    [
        (["Vulnerabilities"], "Vulnerabilities", True),
        ("Vulnerabilities", ["Vulnerabilities"], True),
        (["Vulnerabilities"], " Vulnerabilities ", True),
        (["a", "b"], "b, a", True),
        ([], "", True),
        (["7"], 7, True),
        (["a", "b"], "a", False),
        (["a"], "b", False),
        (["a"], None, False),
        ([{"k": "a"}], "a", False),
        (["a"], {"k": "a"}, False),
    ],
    ids=[
        "one-value",
        "one-value-reversed",
        "padded",
        "comma-joined-reordered",
        "cleared",
        "number",
        "fewer-values",
        "other-value",
        "null",
        "grid-vs-scalar",
        "list-vs-dict",
    ],
)
def test_a_multi_select_comes_back_as_a_list_of_what_the_mapper_wrote_as_a_string(stored, incoming, expected):
    """The mapper writes one value, or several joined by commas, into a multi-select; `getIncidents` returns a list."""
    assert FieldComparator().values_match(stored, incoming) is expected


@pytest.mark.parametrize("held,written", [(["Vulnerabilities"], []), (["Misconfiguration"], ["100"])], ids=["same", "moved"])
def test_a_cortex_multi_select_the_mapper_filled_with_one_value_is_rewritten_only_when_it_moved(mocker, held, written):
    """`externalcategoryname` is a multi-select the mapper fills with the record's category, a string."""
    incident = _stamped_incident(externalcategoryname="Vulnerabilities", gibasmskipunchangedupdates=True)
    duplicate = {
        "id": "100",
        "name": incident["name"],
        "CustomFields": {**incident["CustomFields"], "externalcategoryname": held},
    }
    executed, results = _run_main(mocker, incident, [duplicate])
    assert [call["id"] for call in _calls(executed, "setIncident")] == written
    if written:
        assert _calls(executed, "setIncident") == [{"id": "100", "externalcategoryname": "Vulnerabilities"}]
    results.assert_called_once_with(False)


@pytest.fixture
def local_time_west_of_utc():
    """Runs the test with the machine clock in a zone behind UTC, so a naive instant read as local time differs."""
    previous = os.environ.get("TZ")
    os.environ["TZ"] = "America/Los_Angeles"
    time.tzset()
    yield
    if previous is None:
        del os.environ["TZ"]
    else:
        os.environ["TZ"] = previous
    time.tzset()


@pytest.mark.usefixtures("local_time_west_of_utc")
@pytest.mark.parametrize(
    "stored,incoming,expected",
    [
        ("2026-01-31T10:00:00", "2026-01-31T10:00:00Z", True),
        ("2026-01-31T12:00:00+02:00", "2026-01-31T10:00:00Z", True),
        ("2026-01-31T10:00:00", "2026-01-31T10:00:01Z", False),
        (7, " 7 ", True),
        (7, "seven", False),
    ],
    ids=["offset-lost-in-round-trip", "same-instant-other-offset", "different-instant", "padded-number", "number-vs-word"],
)
def test_value_matching_reads_instants_in_utc_and_numbers_only_against_numbers(stored, incoming, expected):
    assert FieldComparator().values_match(stored, incoming) is expected


def _stamped_incident(**custom_fields):
    incident = deepcopy(INCOMING_INCIDENT)
    incident["CustomFields"].update(custom_fields)
    return incident


def _run_main(mocker, incident, duplicates, args=None, failing=()):
    mocker.patch.object(demisto, "incident", return_value=incident)
    mocker.patch.object(demisto, "args", return_value=args or {})
    mocker.patch.object(demisto, "error")

    def execute(command, command_args):
        if command == "getIncidents":
            return _wrap_page([] if "and status:Closed" in command_args["query"] else duplicates)
        if command in failing:
            return _error_entry("refused")
        return OK_ENTRY

    executed = mocker.patch.object(demisto, "executeCommand", side_effect=execute)
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    return executed, results


def _calls(executed, command):
    return [call.args[1] for call in executed.call_args_list if call.args[0] == command]


@pytest.mark.parametrize(
    "stamped,argument,expected",
    [
        # The instance's setting decides, whatever the rule's argument says.
        (True, "false", True),
        (False, "true", False),
        ("true", "false", True),
        ("false", "true", False),
        # A record that carries no setting leaves the decision to the argument.
        (None, "true", True),
        (None, "false", False),
        ("", "false", False),
        ("not a boolean", "false", False),
        # Neither says anything: only what changed is written.
        (None, None, True),
    ],
)
def test_the_instance_setting_wins_and_the_argument_is_the_fallback(stamped, argument, expected):
    """A pre-processing script reads no instance parameter, so the integration stamps the setting on every record."""
    incident = {"CustomFields": {} if stamped is None else {"gibasmskipunchangedupdates": stamped}}
    args = {} if argument is None else {"skip_unchanged_updates": argument}
    assert _record(incident).skips_unchanged(args) is expected


def test_an_argument_that_is_not_a_boolean_leaves_the_default_in_force_and_says_so(mocker):
    """A record's own setting is read without the argument; without a setting, the argument cannot fail the rule."""
    debug = mocker.patch.object(demisto, "debug")
    unreadable = {"skip_unchanged_updates": "maybe"}
    assert _record({"CustomFields": {"gibasmskipunchangedupdates": "false"}}).skips_unchanged(unreadable) is False
    debug.assert_not_called()
    assert _record({"CustomFields": {}}).skips_unchanged(unreadable) is True
    debug.assert_called_once_with("[GIB-ASM-dedup] skip_unchanged_updates='maybe' is not a boolean; the default (True) applies")


def test_a_run_with_an_argument_that_is_not_a_boolean_skips_a_matching_duplicate_instead_of_failing(mocker):
    incident = deepcopy(INCOMING_INCIDENT)
    failed = mocker.patch("GIBASMIncidentUpdate.return_error")
    executed, results = _run_main(mocker, incident, [_matching_duplicate()], args={"skip_unchanged_updates": "maybe"})
    failed.assert_not_called()
    assert _calls(executed, "setIncident") == []
    results.assert_called_once_with(False)


def test_an_instance_that_asks_for_every_write_gets_it_despite_the_argument(mocker):
    incident = _stamped_incident(gibasmskipunchangedupdates=False)
    duplicate = {"id": "100", "name": incident["name"], "CustomFields": dict(incident["CustomFields"])}
    executed, _ = _run_main(mocker, incident, [duplicate], args={"skip_unchanged_updates": "true"})
    assert len(_calls(executed, "setIncident")) == 1


def test_an_instance_that_asks_for_changes_only_gets_it_despite_the_argument(mocker):
    incident = _stamped_incident(gibasmskipunchangedupdates=True)
    duplicate = {"id": "100", "name": incident["name"], "CustomFields": dict(incident["CustomFields"])}
    executed, results = _run_main(mocker, incident, [duplicate], args={"skip_unchanged_updates": "false"})
    assert _calls(executed, "setIncident") == []
    results.assert_called_once_with(False)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("Resolved", "Resolved"),
        ("False Positive", "False Positive"),
        ("Other", "Other"),
        (" Resolved ", "Resolved"),
        ("", None),
        (None, None),
        # Only the close reasons the integration writes are honored.
        ("resolved", None),
        ("Duplicate", None),
        ("anything", None),
    ],
)
def test_the_close_reason_is_read_from_the_record(value, expected):
    assert _record({"CustomFields": {"gibasmclosereason": value}}).close_reason == expected
    assert _record({}).close_reason is None


def test_a_record_that_asks_for_it_updates_the_open_incident_and_then_closes_it(mocker):
    incident = _stamped_incident(gibasmstatus="Solved", gibasmclosereason="Resolved")
    executed, results = _run_main(mocker, incident, [_incident(100)])

    commands = [call.args[0] for call in executed.call_args_list]
    assert commands == ["getIncidents", "setIncident", "closeInvestigation"], "the fields are written before the close"
    assert _calls(executed, "setIncident")[0]["gibasmstatus"] == "Solved"
    close = _calls(executed, "closeInvestigation")[0]
    assert close["id"] == "100"
    assert close["closeReason"] == "Resolved"
    assert "'Solved'" in close["closeNotes"]
    # A hex record ID in a close note would be auto-extracted as an indicator.
    assert GIBASMID not in close["closeNotes"]
    results.assert_called_once_with(False)


def test_a_close_without_an_asm_status_still_closes_and_names_no_status(mocker):
    """The close reason alone asks for the close; the note must not quote a status the record does not carry."""
    incident = _stamped_incident(gibasmstatus="", gibasmclosereason="Resolved")
    executed, results = _run_main(mocker, incident, [_incident(100)])
    [close] = _calls(executed, "closeInvestigation")
    assert close["closeNotes"] == (
        "Group-IB ASM reports the record in a status the integration instance closes on, "
        "so the incident was closed automatically."
    )
    assert "None" not in close["closeNotes"]
    results.assert_called_once_with(False)

    debug = mocker.patch.object(demisto, "debug")
    _, results = _run_main(mocker, incident, [])
    assert debug.call_args.args[0] == (
        f"[GIB-ASM-dedup] gibasmid={GIBASMID} arrived in a status the integration instance closes on, "
        "which closes an incident, and has none; dropped"
    )
    results.assert_called_once_with(False)


@pytest.mark.parametrize("reason", ["Resolved", "False Positive", "Other"])
def test_every_open_duplicate_is_closed_with_the_reason_the_record_carries(mocker, reason):
    incident = _stamped_incident(gibasmclosereason=reason)
    duplicates = [_incident(incident_id) for incident_id in (100, 101)]
    executed, _ = _run_main(mocker, incident, duplicates)
    assert [(call["id"], call["closeReason"]) for call in _calls(executed, "closeInvestigation")] == [
        ("100", reason),
        ("101", reason),
    ]


class _IncidentServer:
    """In-memory incidents whose search pages by status as the server does, so a close made mid-search shifts later pages."""

    def __init__(self, open_incidents: int) -> None:
        self.closed: set[str] = set()
        self.incidents = [_incident(incident_id) for incident_id in range(open_incidents)]

    def execute(self, command, args):
        if command == "getIncidents":
            want_closed = " and status:Closed" in args["query"]
            matching = [incident for incident in self.incidents if (incident["id"] in self.closed) == want_closed]
            start = args["page"] * args["size"]
            return _wrap_page(matching[start : start + args["size"]], total=len(matching))
        if command == "closeInvestigation":
            self.closed.add(args["id"])
        return OK_ENTRY


def test_every_open_duplicate_is_closed_when_they_span_several_pages(mocker):
    server = _IncidentServer(open_incidents=2 * PAGE_SIZE + 50)
    mocker.patch.object(demisto, "incident", return_value=_stamped_incident(gibasmclosereason="Resolved"))
    mocker.patch.object(demisto, "executeCommand", side_effect=server.execute)
    debug = mocker.patch.object(demisto, "debug")
    mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    assert len(server.closed) == len(server.incidents)
    assert debug.call_args.args[0] == "[GIB-ASM-dedup] updated 450/450 existing duplicates (0 already up to date), closed 450"


def test_an_incident_that_is_already_up_to_date_is_still_closed(mocker):
    """The status reached the incident on an earlier arrival; the close must not depend on a write."""
    incident = _stamped_incident(gibasmstatus="Solved", gibasmclosereason="Resolved", gibasmskipunchangedupdates=True)
    duplicate = {"id": "100", "name": incident["name"], "CustomFields": dict(incident["CustomFields"])}
    executed, results = _run_main(mocker, incident, [duplicate])
    assert _calls(executed, "setIncident") == []
    assert [call["id"] for call in _calls(executed, "closeInvestigation")] == ["100"]
    results.assert_called_once_with(False)


def test_a_record_that_asks_for_nothing_closes_nothing(mocker):
    executed, _ = _run_main(mocker, _stamped_incident(gibasmstatus="Solved"), [_incident(100)])
    assert _calls(executed, "closeInvestigation") == []
    executed, _ = _run_main(mocker, _stamped_incident(gibasmstatus="Solved", gibasmclosereason="Duplicate"), [_incident(100)])
    assert _calls(executed, "closeInvestigation") == []


def test_a_failed_write_does_not_stop_the_close_nor_a_failed_close_the_next_duplicate(mocker):
    incident = _stamped_incident(gibasmclosereason="Resolved")
    duplicates = [_incident(incident_id) for incident_id in (100, 101)]
    executed, results = _run_main(mocker, incident, duplicates, failing=("setIncident",))
    assert [call["id"] for call in _calls(executed, "closeInvestigation")] == ["100", "101"]

    executed, results = _run_main(mocker, incident, duplicates, failing=("closeInvestigation",))
    assert [call["id"] for call in _calls(executed, "setIncident")] == ["100", "101"]
    assert [call["id"] for call in _calls(executed, "closeInvestigation")] == ["100", "101"]
    results.assert_called_once_with(False)


def test_the_debug_line_counts_only_the_writes_and_closes_that_succeeded(mocker):
    incident = _stamped_incident(gibasmclosereason="Resolved")
    debug = mocker.patch.object(demisto, "debug")
    _run_main(mocker, incident, [_incident(100), _incident(101)], failing=("setIncident", "closeInvestigation"))
    assert debug.call_args.args[0] == "[GIB-ASM-dedup] updated 0/2 existing duplicates (0 already up to date), closed 0"


@pytest.mark.parametrize(
    "status,reason", [("Solved", "Resolved"), ("False positive", "False Positive"), ("confirmed", "Resolved")]
)
def test_a_record_that_asks_for_a_close_and_has_no_incident_at_all_opens_none(mocker, status, reason):
    incident = _stamped_incident(gibasmstatus=status, gibasmclosereason=reason)
    executed, results = _run_main(mocker, incident, [])
    assert _calls(executed, "closeInvestigation") == []
    assert _calls(executed, "setIncident") == []
    results.assert_called_once_with(False)


def test_a_record_that_asks_for_a_close_still_refreshes_its_closed_incident(mocker):
    incident = _stamped_incident(gibasmstatus="Solved", gibasmclosereason="Resolved")
    mocker.patch.object(demisto, "incident", return_value=incident)
    mocker.patch.object(demisto, "args", return_value={})
    executed = mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, CLOSED_INCIDENT)
    )
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    assert [call["id"] for call in _calls(executed, "setIncident")] == ["77"]
    assert _calls(executed, "closeInvestigation") == []
    results.assert_called_once_with(False)


@pytest.mark.parametrize(
    "value,expected",
    [
        (True, True),
        ("true", True),
        (" True ", True),
        (False, False),
        ("false", False),
        (None, False),
        ("", False),
        ("yes", False),
    ],
)
def test_the_source_unchanged_stamp_is_read_from_the_record(value, expected):
    """The integration sets it on a record fetched again only because a setting or a pack update changed what it carries."""
    assert _record({"CustomFields": {"gibasmsourceunchanged": value}}).source_unchanged is expected


def test_a_record_without_the_source_unchanged_stamp_is_taken_as_changed_in_asm():
    assert _record({"CustomFields": {}}).source_unchanged is False


@pytest.mark.parametrize("close_reason,closed", [("", []), ("Resolved", ["100"])], ids=["active", "closing-status"])
def test_a_record_unchanged_in_asm_updates_its_open_incident_as_any_duplicate(mocker, close_reason, closed):
    incident = _stamped_incident(gibasmstatus="Solved", gibasmclosereason=close_reason, gibasmsourceunchanged=True)
    executed, results = _run_main(mocker, incident, [_incident(100)])
    assert [call["id"] for call in _calls(executed, "setIncident")] == ["100"]
    assert [call["id"] for call in _calls(executed, "closeInvestigation")] == closed
    results.assert_called_once_with(False)


@pytest.mark.parametrize("status", ["Detected", "new"])
def test_a_record_unchanged_in_asm_whose_incident_is_closed_refreshes_it_and_opens_no_new_one(mocker, status):
    """Even a status that records no decision, such as `Detected` or `new`, opens no new incident."""
    mocker.patch.object(demisto, "incident", return_value=_stamped_incident(gibasmstatus=status, gibasmsourceunchanged=True))
    executed = mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, CLOSED_INCIDENT)
    )
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    refreshed = _calls(executed, "setIncident")
    assert [call["id"] for call in refreshed] == ["77"]
    assert refreshed[0]["gibasmstatus"] == status
    assert _calls(executed, "closeInvestigation") == []
    results.assert_called_once_with(False)


@pytest.mark.parametrize("close_reason,keep", [("", True), ("Resolved", False)], ids=["active", "closing-status"])
def test_a_record_unchanged_in_asm_with_no_incident_at_all_follows_the_rules_for_any_record(mocker, close_reason, keep):
    incident = _stamped_incident(gibasmclosereason=close_reason, gibasmsourceunchanged=True)
    executed, results = _run_main(mocker, incident, [])
    assert _calls(executed, "setIncident") == []
    results.assert_called_once_with(keep)


@pytest.mark.parametrize(
    "stamp",
    [{"gibasmsourceunchanged": False}, {"gibasmsourceunchanged": "false"}, {}],
    ids=["false", "false-as-text", "missing"],
)
def test_an_active_record_that_changed_in_asm_and_whose_incident_is_closed_still_opens_a_new_one(mocker, stamp):
    mocker.patch.object(demisto, "incident", return_value=_stamped_incident(gibasmstatus="Detected", **stamp))
    executed = mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, CLOSED_INCIDENT)
    )
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    assert _calls(executed, "setIncident") == []
    results.assert_called_once_with(True)


def test_the_verdict_explains_the_drop_of_a_record_unchanged_in_asm_in_the_debug_log(mocker):
    mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, CLOSED_INCIDENT)
    )
    debug = mocker.patch.object(demisto, "debug")
    verdict = _handler().evaluate(_stamped_incident(gibasmsourceunchanged=True))
    assert verdict == Verdict(
        keep=False, reason=f"gibasmid={GIBASMID} arrived unchanged in ASM and its incident is closed; dropped"
    )
    assert debug.call_args.args[0] == f"[GIB-ASM-dedup] {verdict.reason}"


@pytest.mark.parametrize(
    "value,expected", [(True, True), ("true", True), (False, False), ("false", False), (None, False), ("", False)]
)
def test_the_outside_filters_stamp_is_read_from_the_record(value, expected):
    """A full re-walk asks without the filters on values that change, such as the severity; the integration stamps a
    record it let through although the filters leave it out."""
    assert _record({"CustomFields": {"gibasmoutsidefilters": value}}).outside_filters is expected


@pytest.mark.parametrize("close_reason,closed", [("", []), ("Resolved", ["100"])], ids=["active", "closing-status"])
def test_a_record_outside_the_filters_updates_its_open_incident_and_closes_it_when_asked(mocker, close_reason, closed):
    incident = _stamped_incident(gibasmstatus="Solved", gibasmclosereason=close_reason, gibasmoutsidefilters=True)
    executed, results = _run_main(mocker, incident, [_incident(100)])
    assert [call["id"] for call in _calls(executed, "setIncident")] == ["100"]
    assert [call["id"] for call in _calls(executed, "closeInvestigation")] == closed
    results.assert_called_once_with(False)


def test_an_active_record_outside_the_filters_whose_incident_is_closed_refreshes_it_and_opens_no_new_one(mocker):
    """Its data changed in ASM, its severity among them, and it is still active, yet the filters leave it out."""
    incident = _stamped_incident(gibasmstatus="Detected", gibasmsourceunchanged=False, gibasmoutsidefilters=True)
    mocker.patch.object(demisto, "incident", return_value=incident)
    executed = mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, CLOSED_INCIDENT)
    )
    results = mocker.patch("GIBASMIncidentUpdate.return_results")
    main()
    assert [call["id"] for call in _calls(executed, "setIncident")] == ["77"]
    assert _calls(executed, "closeInvestigation") == []
    results.assert_called_once_with(False)


@pytest.mark.parametrize("close_reason", ["", "Resolved"], ids=["active", "closing-status"])
def test_a_record_outside_the_filters_with_no_incident_at_all_opens_none(mocker, close_reason):
    incident = _stamped_incident(gibasmstatus="Detected", gibasmclosereason=close_reason, gibasmoutsidefilters=True)
    executed, results = _run_main(mocker, incident, [])
    assert _calls(executed, "setIncident") == []
    results.assert_called_once_with(False)


def test_the_verdict_explains_the_drop_of_a_record_outside_the_filters_in_the_debug_log(mocker):
    debug = mocker.patch.object(demisto, "debug")
    mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, CLOSED_INCIDENT)
    )
    refreshed = _handler().evaluate(_stamped_incident(gibasmoutsidefilters=True))
    assert refreshed == Verdict(
        keep=False,
        reason=f"gibasmid={GIBASMID} arrived outside the integration instance's filters and its incident is closed; dropped",
    )
    mocker.patch.object(
        demisto, "executeCommand", side_effect=_execute_with_closed_incident(GET_INCIDENTS_EMPTY, GET_INCIDENTS_EMPTY)
    )
    dropped = _handler().evaluate(_stamped_incident(gibasmoutsidefilters=True))
    assert dropped == Verdict(
        keep=False, reason=f"gibasmid={GIBASMID} arrived outside the integration instance's filters and has no incident; dropped"
    )
    assert debug.call_args.args[0] == f"[GIB-ASM-dedup] {dropped.reason}"


def test_the_policy_fields_reach_the_duplicate_with_the_other_asm_fields():
    """A duplicate then shows what the instance last asked for, not what it asked for when it was created."""
    fields = _record(_stamped_incident(gibasmclosereason="", gibasmskipunchangedupdates=True)).update_fields
    assert fields["gibasmclosereason"] == ""
    assert fields["gibasmskipunchangedupdates"] is True


def test_a_run_over_open_duplicates_ends_with_the_documented_debug_line(mocker):
    incident = _stamped_incident(gibasmclosereason="Resolved")
    current = {"id": "100", "name": incident["name"], "CustomFields": dict(incident["CustomFields"])}
    stale = {"id": "101", "name": incident["name"], "CustomFields": {**incident["CustomFields"], "gibasmstatus": "Fixed"}}
    debug = mocker.patch.object(demisto, "debug")
    _run_main(mocker, incident, [current, stale])
    assert debug.call_args.args[0] == "[GIB-ASM-dedup] updated 1/2 existing duplicates (1 already up to date), closed 2"


def _mapper_native_targets():
    """The cliNames of the fields the incoming mapper fills that the pack does not define, built-in ones aside."""
    with open(
        os.path.join(PACK_ROOT, "Classifiers", "classifier-Group-IB_Attack_Surface_Management_(mapper).json"), encoding="utf-8"
    ) as handle:
        mapper = json.load(handle)
    pack_fields = set()
    for filename in os.listdir(os.path.join(PACK_ROOT, "IncidentFields")):
        if filename.endswith(".json"):
            with open(os.path.join(PACK_ROOT, "IncidentFields", filename), encoding="utf-8") as handle:
                pack_fields.add(json.load(handle)["name"])
    built_in = {"occurred", "severity", "name", "details", "owner"}
    return {
        re.sub(r"[^a-z0-9]", "", target.lower())
        for spec in mapper["mapping"].values()
        for target in spec["internalMapping"]
        if target not in pack_fields and target not in built_in
    }


def test_the_rule_writes_every_cortex_field_the_mapper_fills_from_the_record():
    assert _mapper_native_targets() == set(_PROPAGATED_NATIVE_FIELDS)


def test_update_fields_carry_the_details_and_the_cortex_fields_of_the_record():
    incident = deepcopy(INCOMING_INCIDENT)
    incident["details"] = "Found HTTP response header: Server.\nStatus in ASM: Detected"
    incident["category"] = "Network Security"
    incident["CustomFields"].update(
        {
            "externalstatus": ["Detected"],
            "externalcategoryname": ["Network Security"],
            "domainname": ["example.com"],
            "externallink": "https://asm.group-ib.com/issues?issueId=1",
        }
    )
    update_fields = _record(incident).update_fields
    assert update_fields["details"] == incident["details"]
    assert update_fields["externalstatus"] == ["Detected"]
    assert update_fields["externalcategoryname"] == ["Network Security"]
    assert update_fields["domainname"] == ["example.com"]
    assert update_fields["externallink"].startswith("https://asm.group-ib.com/")
    assert "category" not in update_fields


def test_a_duplicate_whose_details_and_cortex_fields_already_match_is_left_untouched():
    incident = deepcopy(INCOMING_INCIDENT)
    incident["details"] = "Status in ASM: Detected"
    incident["CustomFields"]["externalstatus"] = ["Detected"]
    stored = {
        "id": "100",
        "name": incident["name"],
        "details": "Status in ASM: Detected",
        "CustomFields": dict(incident["CustomFields"]),
    }
    assert _changed_fields(stored, _record(incident).update_fields) == {}
    moved = deepcopy(stored)
    moved["details"] = "Status in ASM: Solved"
    moved["CustomFields"]["externalstatus"] = ["Solved"]
    assert _changed_fields(moved, _record(incident).update_fields) == {
        "details": "Status in ASM: Detected",
        "externalstatus": ["Detected"],
    }
