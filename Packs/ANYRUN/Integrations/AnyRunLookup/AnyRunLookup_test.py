from typing import Any

import pytest

import AnyRunLookup as lookup
from AnyRunLookup import get_authentication


def test_get_authentication_add_a_valid_prefix():
    params = {"credentials": {"password": "asdAD13SADm1"}}
    assert get_authentication(params) == "API-KEY asdAD13SADm1"


def test_numeric_teamspace_ids_are_strings() -> None:
    params = {"enable_teamspace": "Enabled", "team_id": 123, "customer_id": 456}
    assert lookup.get_teamspace_parameters(params) == {"team_id": "123", "customer_id": "456"}


@pytest.mark.parametrize("enabled", ["Enabled", "Disabled", None, "", False, "false"])
@pytest.mark.parametrize("operation", ["test_module", "get_intelligence", "get_enrichment"])
def test_lookup_operations_use_only_enabled_teamspace_scope(mocker: Any, enabled: bool | str | None, operation: str) -> None:
    factory = mocker.patch.object(lookup, "LookupConnector")
    factory.return_value.__enter__.return_value.get_intelligence.return_value = {}
    mocker.patch.object(lookup, "return_results")
    mocker.patch.object(lookup, "fileResult")
    mocker.patch.object(lookup, "parse_results")
    params = {"enable_teamspace": enabled, "team_id": " team ", "customer_id": " customer "}
    if operation == "test_module":
        assert lookup.test_module(params) == "ok"
    elif operation == "get_intelligence":
        lookup.get_intelligence(params, {"query": "test"})
    else:
        lookup.get_enrichment(params, "destination_ip", "192.0.2.1")
    expected = {"team_id": "team", "customer_id": "customer"} if enabled == "Enabled" else {}
    assert {key: value for key, value in factory.call_args.kwargs.items() if key in ("team_id", "customer_id")} == expected


@pytest.mark.parametrize("enabled", ["Disabled", None, ""])
def test_lookup_empty_ids_and_disabled_invalid_values(enabled: str | None) -> None:
    assert lookup.get_teamspace_parameters({"enable_teamspace": "Enabled", "team_id": "", "customer_id": " "}) == {}
    assert lookup.get_teamspace_parameters({"enable_teamspace": enabled, "team_id": 123, "customer_id": False}) == {}
