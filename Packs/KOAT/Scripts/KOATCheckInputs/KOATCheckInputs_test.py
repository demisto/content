import demistomock as demisto
import pytest

import KOATCheckInputs as C


@pytest.mark.parametrize("cve", ["CVE-2024-3400", "cve-2026-12345", " CVE-2023-0001 "])
def test_well_formed_cve_is_accepted(cve):
    assert C.check_inputs({"cve": cve}, ["cve"]) == ""


@pytest.mark.parametrize("cve", ["CVE-24-3400", "CVE-2024-3400 OR *", 'CVE-2024-3400"', "not a cve"])
def test_malformed_cve_is_refused(cve):
    assert "not a CVE ID" in C.check_inputs({"cve": cve}, [])


@pytest.mark.parametrize("text", ['Citrix" OR *:* OR "', "back\\slash"])
def test_quotes_and_backslashes_are_refused(text):
    for name in ("vendor", "product", "entity"):
        assert "quotes or backslashes" in C.check_inputs({name: text}, [])


def test_required_inputs_must_be_present():
    assert C.check_inputs({"product": "NetScaler"}, ["product", "inventory_json"]) == "inventory_json is required but empty."
    assert C.check_inputs({"product": "  "}, ["product"]) == "product is required but empty."
    assert C.check_inputs({}, []) == ""


def test_overlong_input_is_refused():
    assert "longer than" in C.check_inputs({"vendor": "a" * 201}, [])


def test_inventory_json_may_contain_quotes():
    assert C.check_inputs({"inventory_json": '[{"name": "a"}]'}, ["inventory_json"]) == ""


def test_main_reports_valid_and_invalid(monkeypatch):
    seen = []
    monkeypatch.setattr(C, "return_results", seen.append)
    for args, valid in (({"vendor": "Citrix", "required": "vendor"}, "true"), ({"vendor": 'a"b', "required": "vendor"}, "false")):
        monkeypatch.setattr(demisto, "args", lambda args=args: args)
        C.main()
        assert seen[-1].outputs["Valid"] == valid
    assert "quotes" in seen[-1].outputs["Problem"]
