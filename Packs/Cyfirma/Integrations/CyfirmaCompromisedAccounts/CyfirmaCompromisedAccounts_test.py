"""Unit tests for the CYFIRMA Compromised Accounts integration."""

import json
import re
from datetime import datetime, UTC

import CyfirmaCompromisedAccounts as cf
import pytest
import demistomock as demisto

from CommonServerPython import DemistoException, IncidentSeverity

BASE_URL = "https://api.cyfirma.test/api/ex/v3/da"
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


class ReturnErrorCalled(Exception):
    """Raised by the patched return_error so execution stops like the real one."""


def raise_return_error(message):
    raise ReturnErrorCalled(message)


@pytest.fixture
def client():
    return cf.Client(base_url=BASE_URL, verify=False, headers={"X-Api-Key": "key"})


# ----------------------------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------------------------


def test_kv_fields_no_skip():
    assert cf.kv_fields({"abc": 1, "lastModifiedDate": "x"}) == [
        {"fields": "Abc", "values": 1},
        {"fields": "Lastmodifieddate", "values": "x"},
    ]


def test_kv_fields_with_skip():
    assert cf.kv_fields({"a": 1, "b": 2}, frozenset({"a"})) == [{"fields": "B", "values": 2}]


def test_kv_fields_empty():
    assert cf.kv_fields({}) == []


@pytest.mark.parametrize("value", [None, ""])
def test_parse_date_empty(value):
    assert cf.parse_date(value) is None


def test_parse_date_absolute():
    assert cf.parse_date("2024-01-01T00:00:00Z") == datetime(2024, 1, 1, tzinfo=UTC)


def test_parse_date_relative():
    result = cf.parse_date("2 days ago")
    assert result is not None
    # compare timestamps: dateparser may return a naive or an aware datetime for relative dates
    assert result.timestamp() < datetime.now().timestamp()


def test_parse_date_unparsable():
    assert cf.parse_date("this is not a date at all") is None


# ----------------------------------------------------------------------------------------------
# Client.populate_custom_fields / build_incident_json
# ----------------------------------------------------------------------------------------------

EVENT = {
    "uid": "u-1",
    "title": "Leaked creds",
    "category": "CA",
    "categoryLabel": "Compromised Accounts",
    "subCategory": "CUS",
    "subCategoryLabel": "Customer Accounts",
    "createdDate": "2024-03-01T00:00:00Z",
    "lastModifiedDate": "2024-03-05T10:20:30Z",
    "hasActive": True,
    "isSafe": False,
    "user": "bob",
    "domain": "example.com",
    "compromisedDetails": {"password": "x", "ip": "1.1.1.1"},
}


def test_populate_custom_fields(client):
    rows = client.populate_custom_fields(EVENT)["cyfirmacompromisedaccountdetails"]
    assert rows[0] == {"fields": "Subcategory", "values": "Customer Accounts"}
    assert rows[1] == {"fields": "Category", "values": "Compromised Accounts"}
    labels = [r["fields"] for r in rows]
    assert "Uid" in labels
    assert "Domain" in labels
    assert "Password" not in labels
    assert "Ip" in labels
    assert "Hasactive" not in labels
    assert "User" not in labels
    assert "Compromiseddetails" not in labels


@pytest.mark.parametrize("details", [None, {}])
def test_populate_custom_fields_null_or_empty_details(client, details):
    rows = client.populate_custom_fields({"compromisedDetails": details})["cyfirmacompromisedaccountdetails"]
    assert rows == [
        {"fields": "Subcategory", "values": ""},
        {"fields": "Category", "values": ""},
    ]


def test_build_incident_json(client):
    incident = client.build_incident_json(EVENT)
    assert incident["type"] == "Compromised Accounts"
    assert incident["name"] == "Leaked creds"
    assert incident["occurred"] == "2024-03-05T10:20:30Z"
    assert incident["datetimeofthebreach"] is None
    assert incident["severity"] == IncidentSeverity.CRITICAL
    assert json.loads(incident["rawJSON"]) == EVENT
    assert incident["category"] == "CA"
    assert incident["subCategory"] == "CUS"
    assert incident["dbotMirrorId"] == "u-1"
    assert incident["sourceBrand"] == "CYFIRMA"
    assert incident["labels"] == []
    assert "cyfirmacompromisedaccountdetails" in incident["CustomFields"]


def test_build_incident_json_breach_date(client):
    event = {**EVENT, "compromisedDetails": {"breachDate": "2024-02-01T00:00:00Z"}}
    incident = client.build_incident_json(event)
    assert incident["datetimeofthebreach"] == "2024-02-01T00:00:00Z"


def test_build_incident_json_falls_back_to_created_date(client):
    incident = client.build_incident_json({"createdDate": "2024-03-01T00:00:00Z"})
    assert incident["occurred"] == "2024-03-01T00:00:00Z"


def test_build_incident_json_no_dates_and_defaults(client):
    incident = client.build_incident_json({})
    assert incident["occurred"] is None
    assert incident["datetimeofthebreach"] is None
    assert incident["type"] == ""
    assert incident["name"] == ""
    assert incident["category"] == ""
    assert incident["subCategory"] == ""
    assert incident["dbotMirrorId"] == ""


# ----------------------------------------------------------------------------------------------
# Client.get_incidents (requests go through ``Client.get``)
# ----------------------------------------------------------------------------------------------


def test_get_incidents_paginates_all_endpoints(client, mocker):
    cus, emp, pub = cf._API_PATHS["CUS"], cf._API_PATHS["EMP"], cf._API_PATHS["PUB"]
    responses = {
        (cus, 0): {"data": [{"uid": "1"}, {"uid": "2"}], "metaData": {"isLast": False}},
        (emp, 0): {},  # no data, no metaData -> loop stops
        (pub, 0): {"data": [{"uid": "4"}], "metaData": {}},  # isLast missing -> treated as last
    }
    calls: list = []
    headers_seen: list = []

    def fake_get(path, params=None, headers=None, **kwargs):
        page = int((params or {}).get("page", 0))
        calls.append((path, page))
        headers_seen.append(headers)
        return responses.get((path, page), {})

    mocker.patch.object(client, "call_get_request", side_effect=fake_get)

    base_params = {"size": 10}
    incidents = client.get_incidents(base_params)

    assert [i["dbotMirrorId"] for i in incidents] == ["1", "2", "4"]
    assert calls == [(cus, 0), (emp, 0), (pub, 0)]
    assert all("X-Request-ID" in h for h in headers_seen)
    assert base_params == {"size": 10, "page": 0}


def test_get_incidents_stops_at_size_cap(client, mocker):
    get = mocker.patch.object(
        client,
        "call_get_request",
        return_value={"data": [{"uid": "1"}, {"uid": "2"}, {"uid": "3"}], "metaData": {"isLast": False}},
    )
    incidents = client.get_incidents({"size": 2})
    assert len(incidents) == 9
    assert get.call_count == 3


def test_get_incidents_zero_size(client, mocker):
    get = mocker.patch.object(client, "call_get_request", return_value={})
    assert client.get_incidents({"size": 0}) == []
    assert get.call_count == 3


# ----------------------------------------------------------------------------------------------
# test_module
# ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("exc_msg", ["Forbidden", "Unauthorized"])
def test_test_module_auth_error(client, mocker, exc_msg):
    mocker.patch.object(client, "call_get_request", side_effect=DemistoException(exc_msg))
    with pytest.raises(DemistoException, match="Authorization Error"):
        cf.test_module(client)


@pytest.mark.parametrize(
    "response",
    [{}, {"isOrgActive": False}, {"isOrgActive": True, "isCompanyActive": False}],
)
def test_test_module_not_authorized(client, mocker, response):
    mocker.patch.object(client, "call_get_request", return_value=response)
    with pytest.raises(DemistoException, match="Not Authorized"):
        cf.test_module(client)


@pytest.mark.parametrize("response", [{"isOrgActive": True, "isCompanyActive": True}, {"isOrgActive": True}])
def test_test_module_ok(client, mocker, response):
    mocker.patch.object(client, "call_get_request", return_value=response)
    assert cf.test_module(client) == "ok"


def test_test_module_other_error_reraised(client, mocker):
    mocker.patch.object(client, "call_get_request", side_effect=DemistoException("Server exploded"))
    with pytest.raises(DemistoException):
        cf.test_module(client)


def test_test_module_pings_test_path(client, mocker):
    get = mocker.patch.object(client, "call_get_request", return_value={"isOrgActive": True})
    cf.test_module(client)
    get.assert_called_once_with(cf._TEST_PATH)


# ----------------------------------------------------------------------------------------------
# fetch_incidents (params and last_run are passed in by ``main``)
# ----------------------------------------------------------------------------------------------


@pytest.fixture
def fetch_env(mocker):
    return {
        "incidents": mocker.patch.object(demisto, "incidents"),
        "set_last_run": mocker.patch.object(demisto, "setLastRun"),
    }


def test_fetch_incidents_first_run(client, mocker, fetch_env):
    get_inc = mocker.patch.object(client, "get_incidents", return_value=[{"name": "a"}])

    cf.fetch_incidents(client, "60 days ago", 25, {}, {})

    # fetch_incidents passes the query parameters as ``req_params``; the page is added by get_incidents
    request_params = get_inc.call_args.kwargs["req_params"]
    assert request_params["size"] == 25
    assert request_params["includeThirdParty"] is False
    assert isinstance(request_params["after"], int)
    fetch_env["incidents"].assert_called_once_with([{"name": "a"}])
    saved = fetch_env["set_last_run"].call_args.args[0]["last_fetch"]
    assert DATE_RE.fullmatch(saved)


def test_fetch_incidents_uses_last_run_and_third_party(client, mocker, fetch_env):
    get_inc = mocker.patch.object(client, "get_incidents", return_value=[])

    cf.fetch_incidents(
        client,
        "60 days ago",
        10,
        {"includeThirdPartyCompromisedAccounts": True},
        {"last_fetch": "2024-01-01T00:00:00Z"},
    )

    request_params = get_inc.call_args.kwargs["req_params"]
    assert request_params["after"] == 1704067200000
    assert request_params["includeThirdParty"] is True
    fetch_env["incidents"].assert_called_once_with([])


def test_fetch_incidents_empty_last_fetch_falls_back_to_first_fetch(client, mocker, fetch_env):
    get_inc = mocker.patch.object(client, "get_incidents", return_value=[])
    cf.fetch_incidents(client, "7 days ago", 10, {}, {"last_fetch": ""})
    assert isinstance(get_inc.call_args.kwargs["req_params"]["after"], int)
    fetch_env["set_last_run"].assert_called_once()


def test_fetch_incidents_invalid_first_fetch(client, mocker, fetch_env):
    get_inc = mocker.patch.object(client, "get_incidents")
    with pytest.raises(DemistoException, match="Invalid 'First fetch'"):
        cf.fetch_incidents(client, "this is not a date at all", 10, {}, {})
    get_inc.assert_not_called()
    fetch_env["set_last_run"].assert_not_called()


# ----------------------------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------------------------

BASE_PARAMS = {"url": "https://api.cyfirma.test/", "api_key": {"password": "k"}}


@pytest.fixture
def main_env(mocker):
    """Patch the client and auth handler so main() never builds a real HTTP client."""
    mocker.patch.object(demisto, "info")
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "error")
    return {
        "client_cls": mocker.patch.object(cf, "Client"),
        "auth_handler": mocker.patch.object(cf, "APIKeyAuthHandler"),
    }


def _setup(mocker, params=None, command=None, last_run=None):
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "command", return_value=command)
    mocker.patch.object(demisto, "getLastRun", return_value=last_run if last_run is not None else {})


@pytest.mark.parametrize(
    "params",
    [{}, {"url": "https://example.com"}, {"api_key": {"password": "k"}}, {"url": "https://example.com", "api_key": {}}],
)
def test_main_missing_credentials(mocker, main_env, params):
    _setup(mocker, params, "test-module")
    err = mocker.patch.object(cf, "return_error", side_effect=SystemExit)
    with pytest.raises(SystemExit):
        cf.main()
    err.assert_called_once()
    assert "Server URL and API Key are required" in err.call_args.args[0]


def test_main_builds_client(mocker, main_env):
    _setup(mocker, BASE_PARAMS, "test-module")
    mocker.patch.object(cf, "test_module", return_value="ok")
    mocker.patch.object(cf, "return_results")
    cf.main()
    main_env["auth_handler"].assert_called_once_with(key="k", header_name="X-Api-Key")
    kwargs = main_env["client_cls"].call_args.kwargs
    assert kwargs["base_url"].rstrip("/") == BASE_URL
    assert kwargs["verify"] is True
    assert kwargs["proxy"] is False
    assert kwargs["auth_handler"] is main_env["auth_handler"].return_value


def test_main_test_module(mocker, main_env):
    _setup(mocker, BASE_PARAMS, "test-module")
    tm = mocker.patch.object(cf, "test_module", return_value="ok")
    results = mocker.patch.object(cf, "return_results")
    cf.main()
    tm.assert_called_once_with(main_env["client_cls"].return_value)
    results.assert_called_once_with("ok")


def test_main_fetch_incidents_defaults(mocker, main_env):
    _setup(mocker, BASE_PARAMS, "fetch-incidents")
    fetch = mocker.patch.object(cf, "fetch_incidents")
    cf.main()
    fetch.assert_called_once_with(
        main_env["client_cls"].return_value,
        cf.DEFAULT_FIRST_FETCH,
        cf.DEFAULT_MAX_FETCH,
        BASE_PARAMS,
        {},
    )


def test_main_fetch_incidents_custom_params(mocker, main_env):
    params = {
        **BASE_PARAMS,
        "max_fetch": "50",
        "first_fetch": "  7 days  ",
        "insecure": True,
        "proxy": True,
    }
    last_run = {"last_fetch": "2024-01-01T00:00:00Z"}
    _setup(mocker, params, "fetch-incidents", last_run=last_run)
    fetch = mocker.patch.object(cf, "fetch_incidents")
    cf.main()
    fetch.assert_called_once_with(main_env["client_cls"].return_value, "7 days", 50, params, last_run)
    client_kwargs = main_env["client_cls"].call_args.kwargs
    assert client_kwargs["verify"] is False
    assert client_kwargs["proxy"] is True


def test_main_last_run_none_becomes_empty_dict(mocker, main_env):
    _setup(mocker, BASE_PARAMS, "fetch-incidents")
    mocker.patch.object(demisto, "getLastRun", return_value=None)
    fetch = mocker.patch.object(cf, "fetch_incidents")
    cf.main()
    assert fetch.call_args.args[4] == {}


def test_main_invalid_max_fetch_raises(mocker, main_env):
    _setup(mocker, {**BASE_PARAMS, "max_fetch": "abc"}, "fetch-incidents")
    mocker.patch.object(cf, "return_error", side_effect=ValueError)
    with pytest.raises(ValueError):
        cf.main()


def test_main_unknown_command(mocker, main_env):
    _setup(mocker, BASE_PARAMS, "bogus-command")
    err = mocker.patch.object(cf, "return_error")
    cf.main()
    err.assert_called_once()
    message = err.call_args.args[0]
    assert "bogus-command" in message
    assert "is not implemented" in message


def test_main_forbidden_error(mocker, main_env):
    _setup(mocker, BASE_PARAMS, "test-module")
    mocker.patch.object(cf, "test_module", side_effect=DemistoException("403 Forbidden"))
    mocker.patch.object(cf, "return_error", side_effect=raise_return_error)
    with pytest.raises(ReturnErrorCalled, match="Authorization Error"):
        cf.main()


def test_main_generic_error(mocker, main_env):
    _setup(mocker, BASE_PARAMS, "test-module")
    mocker.patch.object(cf, "test_module", side_effect=DemistoException("kaboom"))
    mocker.patch.object(cf, "return_error", side_effect=raise_return_error)
    with pytest.raises(ReturnErrorCalled, match=r"Failed to execute test-module command.[\s\S]*kaboom"):
        cf.main()


def test_extract_json_dict_passthrough(client):
    data = {"data": []}
    assert client._extract_json(data, (200,)) is data


def test_extract_json_ok_response(client, mocker):
    response = mocker.Mock(status_code=200, content=b"{}")
    response.json.return_value = {"a": 1}
    assert client._extract_json(response, (200,)) == {"a": 1}


@pytest.mark.parametrize("status_code, content", [(204, b"x"), (200, b"")])
def test_extract_json_unusable_response(client, mocker, status_code, content):
    response = mocker.Mock(status_code=status_code, content=content)
    assert client._extract_json(response, (200,)) == {}
    response.json.assert_not_called()


def test_call_get_request_default_headers(client, mocker):
    http = mocker.patch.object(client, "_http_request", return_value={"ok": True})
    assert client.call_get_request("/p", params={"a": 1}) == {"ok": True}
    kwargs = http.call_args.kwargs
    assert kwargs["method"] == "GET"
    assert kwargs["url_suffix"] == "/p"
    assert kwargs["params"] == {"a": 1}
    assert "X-Request-ID" in kwargs["headers"]


def test_call_get_request_custom_headers(client, mocker):
    http = mocker.patch.object(client, "_http_request", return_value={})
    client.call_get_request("/p", headers={"H": "v"})
    assert http.call_args.kwargs["headers"] == {"H": "v"}


# ----------------------------------------------------------------------------------------------
# Pagination
# ----------------------------------------------------------------------------------------------


def _run_pages(client, mocker, page_response):
    """Run get_incidents on a single endpoint and return (incidents, requested pages)."""
    mocker.patch.object(cf, "_API_PATHS", {"CUS": "/p"})
    pages: list = []

    def fake_get(path, params=None, headers=None):
        assert params is not None
        pages.append(params["page"])
        return page_response(params["page"])

    mocker.patch.object(client, "call_get_request", side_effect=fake_get)
    return client.get_incidents({"size": 10}), pages


def test_get_incidents_follows_total_pages(client, mocker):
    incidents, pages = _run_pages(client, mocker, lambda page: {"data": [{"uid": str(page)}], "metaData": {"totalPages": 3}})
    assert pages == [0, 1, 2]
    assert [i["dbotMirrorId"] for i in incidents] == ["0", "1", "2"]


def test_get_incidents_follows_has_next(client, mocker):
    incidents, pages = _run_pages(
        client,
        mocker,
        lambda page: {"data": [{"uid": str(page)}], "metaData": {"isLast": page == 1, "hasNext": page == 0}},
    )
    assert pages == [0, 1]
    assert len(incidents) == 2


def test_get_incidents_stops_on_empty_page(client, mocker):
    incidents, pages = _run_pages(
        client,
        mocker,
        lambda page: {"data": [{"uid": "1"}] if page == 0 else [], "metaData": {"totalPages": 99}},
    )
    assert pages == [0, 1]
    assert len(incidents) == 1


def test_build_incident_json_null_details(client):
    incident = client.build_incident_json({"uid": "1", "compromisedDetails": None})
    assert incident["datetimeofthebreach"] is None
    assert incident["dbotMirrorId"] == "1"
