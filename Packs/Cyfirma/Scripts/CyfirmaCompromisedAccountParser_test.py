import json

import pytest

import CyfirmaCompromisedAccountParser as parser
from CyfirmaCompromisedAccountParser import main


@pytest.fixture
def run(mocker):
    """Mock the incident and capture what main() passes to return_results / return_error."""
    results = mocker.patch.object(parser, "return_results")
    error = mocker.patch.object(parser, "return_error")

    def _run(incident):
        mocker.patch.object(parser.demisto, "incident", return_value=incident)
        main()
        return results, error

    return _run


def _outputs(results):
    return results.call_args[0][0].outputs


def test_empty_custom_fields_calls_return_error(run):
    results, error = run({"CustomFields": {}})
    error.assert_called_once_with("CustomFields is empty on this incident")
    results.assert_not_called()


def test_missing_custom_fields_key(run):
    results, error = run({})
    error.assert_called_once_with("CustomFields is empty on this incident")
    results.assert_not_called()


def test_custom_fields_none(run):
    results, error = run({"CustomFields": None})
    error.assert_called_once()
    results.assert_not_called()


def test_account_details_parsed(run):
    rows = [
        {"fields": "Email", "values": "user@example.com"},
        {"fields": "Source", "values": "Dark web"},
    ]
    results, error = run({"CustomFields": {"cyfirmacompromisedaccountdetails": rows}})
    error.assert_not_called()
    cr = results.call_args[0][0]
    assert cr.outputs_prefix == "Cyfirma.CA"
    expected = {"Email": "user@example.com", "Source": "Dark web"}
    assert cr.outputs == expected
    assert "Parsed alert" in cr.readable_output
    assert json.dumps(expected, indent=2) in cr.readable_output


def test_invalid_rows_skipped(run):
    rows = [
        "not a dict",
        {"values": "no fields key"},
        {"fields": "", "values": "empty name"},
        {"fields": "Ok", "values": "yes"},
        {"fields": "NoValue"},
    ]
    results, _ = run({"CustomFields": {"cyfirmacompromisedaccountdetails": rows}})
    assert _outputs(results) == {"Ok": "yes", "NoValue": None}


def test_duplicate_fields_last_wins(run):
    rows = [{"fields": "A", "values": "1"}, {"fields": "A", "values": "2"}]
    results, _ = run({"CustomFields": {"cyfirmacompromisedaccountdetails": rows}})
    assert _outputs(results) == {"A": "2"}


def test_only_unrelated_custom_fields_gives_empty_result(run):
    results, error = run({"CustomFields": {"other": "x"}})
    error.assert_not_called()
    assert _outputs(results) == {}


def test_empty_details_list_gives_empty_result(run):
    results, error = run({"CustomFields": {"cyfirmacompromisedaccountdetails": []}})
    error.assert_not_called()
    assert _outputs(results) == {}


def test_non_serializable_value_uses_default_str(run):
    class Obj:
        def __str__(self):
            return "OBJ"

    rows = [{"fields": "X", "values": Obj()}]
    results, error = run({"CustomFields": {"cyfirmacompromisedaccountdetails": rows}})
    error.assert_not_called()
    assert "OBJ" in results.call_args[0][0].readable_output


def test_exception_calls_return_error(run):
    # a non-iterable details value raises inside the try block
    results, error = run({"CustomFields": {"cyfirmacompromisedaccountdetails": 5}})
    results.assert_not_called()
    error.assert_called_once()
    assert "Failed to parse Cyfirma alert" in error.call_args[0][0]
