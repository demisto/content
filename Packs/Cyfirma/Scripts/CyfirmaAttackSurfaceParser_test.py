import json

import pytest

import CyfirmaAttackSurfaceParser as parser
from CyfirmaAttackSurfaceParser import main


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


def test_alert_details_parsed(run):
    results, error = run(
        {
            "CustomFields": {
                "cyfirmaalertdetails": [
                    {"fields": "Alertid", "values": "A1"},
                    {"fields": "Category", "values": "Attack Surface"},
                ]
            }
        }
    )
    error.assert_not_called()
    cr = results.call_args[0][0]
    assert cr.outputs_prefix == "Cyfirma.Al.AS"
    assert cr.outputs == {"Alertid": "A1", "Category": "Attack Surface"}
    assert "Parsed alert" in cr.readable_output
    assert json.dumps({"Alertid": "A1", "Category": "Attack Surface"}, indent=2) in cr.readable_output


def test_rows_skipped_when_invalid(run):
    results, _ = run(
        {
            "CustomFields": {
                "cyfirmaalertdetails": [
                    "not a dict",
                    {"values": "no fields key"},
                    {"fields": "", "values": "empty name"},
                    {"fields": "Ok", "values": "yes"},
                    {"fields": "NoValue"},
                ]
            }
        }
    )
    assert _outputs(results) == {"Ok": "yes", "NoValue": None}


def test_network_attributes_added(run):
    results, _ = run(
        {
            "CustomFields": {
                "cyfirmaalertdetails": [{"fields": "Alertid", "values": "A1"}],
                "cyfirmanetworkattributes": [
                    {"fields": "Ip", "values": "1.1.1.1"},
                    {"fields": "Asn", "values": "AS1"},
                ],
            }
        }
    )
    assert _outputs(results) == {
        "Alertid": "A1",
        "NetworkAttributes": {"Ip": "1.1.1.1", "Asn": "AS1"},
    }


def test_network_attributes_omitted_when_no_valid_rows(run):
    results, _ = run(
        {
            "CustomFields": {
                "cyfirmaalertdetails": [{"fields": "Alertid", "values": "A1"}],
                "cyfirmanetworkattributes": ["bad", {"values": "x"}],
            }
        }
    )
    assert "NetworkAttributes" not in _outputs(results)


def test_vulnerabilities_and_sorted_unique_cves(run):
    vulns = [
        {"cve": "CVE-2024-2", "cvssscore": "9"},
        {"cve": "CVE-2024-1", "cvssscore": "7"},
        {"cve": "CVE-2024-2", "cvssscore": "9"},
        {"cvssscore": "5"},  # no cve
        "not a dict",
    ]
    results, _ = run({"CustomFields": {"cyfirmavulnerabilities": vulns}})
    out = _outputs(results)
    assert out["CVEs"] == ["CVE-2024-1", "CVE-2024-2"]
    assert out["Vulnerabilities"] == vulns


def test_vulnerabilities_without_any_cve(run):
    vulns = [{"cvssscore": "5"}]
    results, _ = run({"CustomFields": {"cyfirmavulnerabilities": vulns}})
    out = _outputs(results)
    assert out["CVEs"] == []
    assert out["Vulnerabilities"] == vulns


def test_no_vulnerabilities_keys_absent(run):
    results, _ = run({"CustomFields": {"cyfirmaalertdetails": [{"fields": "A", "values": "1"}]}})
    out = _outputs(results)
    assert "CVEs" not in out
    assert "Vulnerabilities" not in out


def test_only_unrelated_custom_fields_gives_empty_result(run):
    results, error = run({"CustomFields": {"other": "x"}})
    error.assert_not_called()
    assert _outputs(results) == {}


def test_non_serializable_value_uses_default_str(run):
    class Obj:
        def __str__(self):
            return "OBJ"

    results, error = run({"CustomFields": {"cyfirmaalertdetails": [{"fields": "X", "values": Obj()}]}})
    error.assert_not_called()
    assert "OBJ" in results.call_args[0][0].readable_output


def test_exception_calls_return_error(run):
    # a non-iterable alert details value triggers an exception inside the try block
    results, error = run({"CustomFields": {"cyfirmaalertdetails": 5}})
    results.assert_not_called()
    error.assert_called_once()
    assert "Failed to parse Cyfirma alert" in error.call_args[0][0]
