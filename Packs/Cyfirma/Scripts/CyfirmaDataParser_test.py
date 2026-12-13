import json

import pytest

import CyfirmaDataParser as parser
from CyfirmaDataParser import grid_to_dict, main


# -------------------------------------------------------------- grid_to_dict
def test_grid_to_dict_basic():
    rows = [{"fields": "A", "values": "1"}, {"fields": "B", "values": "2"}]
    assert grid_to_dict(rows) == {"A": "1", "B": "2"}


@pytest.mark.parametrize("rows", [None, [], ()])
def test_grid_to_dict_empty_inputs(rows):
    assert grid_to_dict(rows) == {}


def test_grid_to_dict_skips_invalid_rows():
    rows = [
        "not a dict",
        None,
        {"values": "no fields key"},
        {"fields": "", "values": "empty name"},
        {"fields": "Ok", "values": "yes"},
        {"fields": "NoValue"},
    ]
    assert grid_to_dict(rows) == {"Ok": "yes", "NoValue": None}


def test_grid_to_dict_duplicate_last_wins():
    rows = [{"fields": "A", "values": "1"}, {"fields": "A", "values": "2"}]
    assert grid_to_dict(rows) == {"A": "2"}


# ---------------------------------------------------------------------- main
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


def test_alert_details_only(run):
    rows = [{"fields": "Alertid", "values": "A1"}, {"fields": "Category", "values": "Brand"}]
    results, error = run({"CustomFields": {"cyfirmaalertdetails": rows}})
    error.assert_not_called()
    cr = results.call_args[0][0]
    expected = {"Alertid": "A1", "Category": "Brand"}
    assert cr.outputs_prefix == "Cyfirma.Alert"
    assert cr.outputs == expected
    assert "DigitalFootprints" not in cr.outputs
    assert "Parsed alert" in cr.readable_output
    assert json.dumps(expected, indent=2) in cr.readable_output


def test_digital_footprints_added(run):
    custom = {
        "cyfirmaalertdetails": [{"fields": "Alertid", "values": "A1"}],
        "cyfirmadigitalfootprints": [{"fields": "Open Ports", "values": "80,443"}],
    }
    results, _ = run({"CustomFields": custom})
    assert _outputs(results) == {
        "Alertid": "A1",
        "DigitalFootprints": {"Open Ports": "80,443"},
    }


def test_digital_footprints_omitted_when_no_valid_rows(run):
    custom = {
        "cyfirmaalertdetails": [{"fields": "Alertid", "values": "A1"}],
        "cyfirmadigitalfootprints": ["bad", {"values": "x"}],
    }
    results, _ = run({"CustomFields": custom})
    assert "DigitalFootprints" not in _outputs(results)


def test_footprints_without_alert_details(run):
    custom = {"cyfirmadigitalfootprints": [{"fields": "K", "values": "V"}]}
    results, _ = run({"CustomFields": custom})
    assert _outputs(results) == {"DigitalFootprints": {"K": "V"}}


def test_only_unrelated_custom_fields_gives_empty_result(run):
    results, error = run({"CustomFields": {"other": "x"}})
    error.assert_not_called()
    assert _outputs(results) == {}


def test_non_serializable_value_uses_default_str(run):
    class Obj:
        def __str__(self):
            return "OBJ"

    custom = {"cyfirmaalertdetails": [{"fields": "X", "values": Obj()}]}
    results, error = run({"CustomFields": custom})
    error.assert_not_called()
    assert "OBJ" in results.call_args[0][0].readable_output


def test_exception_calls_return_error(run):
    # `incident()` returning a non-dict makes .get() raise inside the try block
    results, error = run([])
    results.assert_not_called()
    error.assert_called_once()
    assert "Failed to parse Cyfirma alert" in error.call_args[0][0]
