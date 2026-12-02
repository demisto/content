import demistomock as demisto
import pytest
from CommonServerPython import DemistoException

import KOATExposureMatch as M

FIXED = ["14.1-73.41", "13.1-64.28"]
INVENTORY = [
    {
        "name": "ns-gw-01",
        "vendor": "Citrix",
        "product": "NetScaler Gateway",
        "version": "14.1-72.25",
        "internet_facing": True,
        "saml_configured": True,
    },
    {
        "name": "ns-gw-02",
        "vendor": "Citrix",
        "product": "NetScaler Gateway",
        "version": "13.1-63.10",
        "internet_facing": True,
        "saml_configured": False,
    },
    {
        "name": "ns-adc-03",
        "vendor": "Citrix",
        "product": "NetScaler ADC",
        "version": "14.1-73.41",
        "internet_facing": False,
        "saml_configured": True,
    },
    {
        "name": "mail-gw-01",
        "vendor": "Fortinet",
        "product": "FortiMail",
        "version": "7.2.6",
        "internet_facing": True,
        "saml_configured": False,
    },
]


def run(**kw):
    kw.setdefault("inventory", INVENTORY)
    return M.exposure_match(
        kw["inventory"], kw.get("vendor", ""), kw.get("product", ""), kw.get("fixed", FIXED), kw.get("pre", "saml_configured")
    )


def by_name(result):
    return {a["name"]: a for a in result["Assets"]}


def test_netscaler_statuses():
    r = by_name(run(product="NetScaler"))
    assert r["ns-gw-01"]["status"] == "Exposed"  # below fix, SAML on
    assert r["ns-gw-02"]["status"] == "Vulnerable"  # below fix, SAML off
    assert r["ns-adc-03"]["status"] == "Not vulnerable"  # at fixed build


def test_counts():
    r = run(product="NetScaler")
    assert (r["Matched"], r["ExposedCount"], r["InternetFacingExposed"]) == (3, 1, 1)


def test_vendor_match_and_no_match():
    assert run(vendor="Fortinet", fixed=[], pre="")["Matched"] == 1
    assert run(product="Nonexistent")["Matched"] == 0


def test_unknown_branch():
    inv = [{"name": "x", "product": "NetScaler", "version": "12.1-55.1", "saml_configured": True}]
    assert run(inventory=inv, product="NetScaler")["Assets"][0]["status"] == "Unknown"


def test_version_key():
    assert M.version_key("14.1-73.41") == [14, 1, 73, 41]
    assert M.version_key(None) == []


def test_parse_inventory_accepts_a_list_of_assets():
    assert M.parse_inventory('[{"name": "a"}]') == [{"name": "a"}]


@pytest.mark.parametrize("raw", [None, "", "not json", "{}", "[1, 2]", '{"name": "a"}'])
def test_parse_inventory_rejects_bad_input(raw):
    with pytest.raises(DemistoException):
        M.parse_inventory(raw)


def asset(**kw):
    return {"name": "x", "vendor": "Citrix", "product": "NetScaler", "version": "14.1-72.25", "internet_facing": True, **kw}


def test_version_with_fewer_numbers_is_not_below_the_fix():
    assert M.at_or_above([14, 1], [14, 1, 0])
    assert not M.at_or_above([14, 1], [14, 1, 1])
    r = run(inventory=[asset(version="14.1", saml_configured=True)], product="NetScaler", fixed=["14.1.0"])
    assert r["Assets"][0]["status"] == "Not vulnerable"


@pytest.mark.parametrize("value", ["false", "False", "no", "0", "", None, False, 0])
def test_a_precondition_that_is_not_set_is_not_exposed(value):
    r = run(inventory=[asset(saml_configured=value)], product="NetScaler")
    status = r["Assets"][0]["status"]
    assert status == ("Unknown" if value is None else "Vulnerable")
    assert r["ExposedCount"] == 0


@pytest.mark.parametrize("value", ["true", "True", "yes", "1", True, 1])
def test_a_precondition_that_is_set_is_exposed(value):
    assert run(inventory=[asset(saml_configured=value)], product="NetScaler")["ExposedCount"] == 1


def test_assets_that_cannot_be_assessed_are_counted_for_review():
    inv = [
        asset(name="a", version="12.1-55.1", saml_configured=True),
        asset(name="b"),
    ]  # no fixed build for 12.1; b has no saml field
    r = run(inventory=inv, product="NetScaler")
    assert [a["status"] for a in r["Assets"]] == ["Unknown", "Unknown"]
    assert (r["ExposedCount"], r["ReviewCount"]) == (0, 2)


def test_internet_facing_given_as_a_string():
    r = run(
        inventory=[asset(internet_facing="false", saml_configured=True), asset(internet_facing="true", saml_configured=True)],
        product="NetScaler",
    )
    assert (r["ExposedCount"], r["InternetFacingExposed"]) == (2, 1)


def test_matching_is_by_whole_word_on_the_right_fields():
    inv = [
        {"name": "Casablanca-fw", "vendor": "Cisco", "product": "Firewall", "version": "1.0"},
        {"name": "edge", "vendor": "Cisco", "product": "ASA", "version": "1.0"},
        {"name": "edge2", "vendor": "Other", "product": "ASA", "version": "1.0"},
    ]
    assert [a["name"] for a in run(inventory=inv, product="ASA", fixed=[], pre="")["Assets"]] == ["edge", "edge2"]
    assert [a["name"] for a in run(inventory=inv, vendor="Cisco", product="ASA", fixed=[], pre="")["Assets"]] == ["edge"]
    assert run(inventory=inv, fixed=[], pre="")["Matched"] == 0


def test_main_writes_the_exposure_result(monkeypatch):
    import json

    seen = []
    args = {
        "product": "NetScaler",
        "fixed_versions": "14.1-73.41,13.1-64.28",
        "precondition": "saml_configured",
        "inventory_json": json.dumps(INVENTORY),
    }
    monkeypatch.setattr(demisto, "args", lambda: args)
    monkeypatch.setattr(M, "return_results", seen.append)
    M.main()
    assert seen[0].outputs_prefix == "KOAT.Exposure"
    assert (seen[0].outputs["Matched"], seen[0].outputs["ExposedCount"]) == (3, 1)


def test_main_needs_a_vendor_or_product(monkeypatch):
    monkeypatch.setattr(demisto, "args", lambda: {"inventory_json": "[]"})
    with pytest.raises(DemistoException, match="vendor or a product"):
        M.run()


def test_main_turns_an_error_into_return_error(monkeypatch):
    errors = []
    monkeypatch.setattr(demisto, "args", lambda: {"inventory_json": "[]"})
    monkeypatch.setattr(M, "return_error", errors.append)
    M.main()
    assert "vendor or a product" in errors[0]


def test_parse_inventory_accepts_an_already_parsed_list():
    assert M.parse_inventory([{"name": "a"}]) == [{"name": "a"}]
    assert M.parse_inventory({"name": "a"}) == [{"name": "a"}]
    with pytest.raises(DemistoException, match="list of asset objects"):
        M.parse_inventory([1, 2])
