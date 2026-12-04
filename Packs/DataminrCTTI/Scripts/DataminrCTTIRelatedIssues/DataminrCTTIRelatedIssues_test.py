"""Unit tests for DataminrCTTIRelatedIssues."""

import DataminrCTTIRelatedIssues as m
import pytest


def test_lists_other_issues_with_the_same_event_id(mocker):
    found = [
        {"id": "1", "name": "This issue", "severity": 3, "status": 1, "created": "t1"},
        {"id": "2", "name": "Other issue", "severity": 4, "status": 1, "created": "t2"},
    ]
    execute = mocker.patch.object(m.demisto, "executeCommand", return_value=[{"Type": 1, "Contents": {"data": found}}])
    rows = m.related_issues({"id": "1", "CustomFields": {"eventid": "e1"}})
    execute.assert_called_once_with("getIncidents", {"query": 'eventid:"e1"', "size": 50})
    assert rows == [{"ID": "2", "Name": "Other issue", "Severity": "Critical", "Status": "In Progress", "Created": "t2"}]


def test_no_event_id_means_no_lookup(mocker):
    execute = mocker.patch.object(m.demisto, "executeCommand")
    assert m.related_issues({"id": "1"}) == []
    execute.assert_not_called()


def test_no_matches(mocker):
    mocker.patch.object(m.demisto, "executeCommand", return_value=[{"Type": 1, "Contents": {"data": None}}])
    assert m.related_issues({"id": "1", "eventid": "e1"}) == []


def test_event_id_is_escaped_in_the_query(mocker):
    execute = mocker.patch.object(m.demisto, "executeCommand", return_value=[{"Type": 1, "Contents": {"data": []}}])
    m.related_issues({"id": "1", "eventid": 'e"1\\ or eventid:*'})
    assert execute.call_args.args[1]["query"] == 'eventid:"e\\"1\\\\ or eventid:*"'


def test_event_id_is_read_from_custom_fields(mocker):
    execute = mocker.patch.object(m.demisto, "executeCommand", return_value=[{"Type": 1, "Contents": {"data": []}}])
    m.related_issues({"id": "1", "CustomFields": {"eventid": "e9"}})
    assert execute.call_args.args[1]["query"] == 'eventid:"e9"'


def test_a_failed_lookup_raises(mocker):
    mocker.patch.object(m.demisto, "executeCommand", return_value=[{"Type": 4, "Contents": "boom", "ContentsFormat": "text"}])
    with pytest.raises(m.DemistoException, match="boom"):
        m.related_issues({"id": "1", "eventid": "e1"})
