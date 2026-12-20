"""Axonius Integration for Cortex XSOAR - Unit Tests file."""

import ast
import json
from unittest.mock import MagicMock, patch

import demistomock as demisto
import pytest

from Axonius import (
    DEFAULT_FIELDS,
    _get_all_items,
    _fetch_all_pages,
    _flatten_instance,
    _handle_api_response,
    get_assets,
    get_asset_types,
    get_custom_data,
    create_custom_data,
    delete_custom_data,
    get_enforcements,
    run_enforcement,
    get_queries,
    create_query,
    delete_query,
    get_grouped_vulnerabilities,
    make_api_call,
    parse_kv,
    qualify_field,
    run_command,
)
from CommonServerPython import CommandResults, DemistoException

from TestData.Expected_data import EXPECTED_DEVICE, EXPECTED_DEVICE_TAGS, EXPECTED_USERS_SQS
from TestData.Raw_data import (
    DUMMY_ASSET_TYPES,
    DUMMY_CUSTOM_DATA,
    DUMMY_DEVICES,
    DUMMY_DEVICES_IDS,
    DUMMY_ENFORCEMENTS,
    DUMMY_QUERIES,
    DUMMY_TAGS,
    DUMMY_USER_IDS,
    DUMMY_V2_ASSETS_RESPONSE,
    DUMMY_V2_ASSETS_RESPONSE_WITH_CURSOR,
    DUMMY_VULNERABILITY_INSTANCES,
    USERS_SQS,
)


def _run(
    command: str,
    args: dict,
    responses: list[dict],
) -> tuple[CommandResults | str, MagicMock]:
    """Run a command over the given API responses. Return its result and the mock of the API call."""
    with (
        patch("Axonius.make_api_call", side_effect=[_make_ok_response(body) for body in responses]) as api_call,
        patch.object(demisto, "args", return_value=args),
    ):
        result = run_command(args=args, command=command)
    return result, api_call


def test_client() -> None:
    """
    Given: valid credentials
    When: running test-module
    Then: an authenticated API v2 call is made and "ok" is returned
    """
    result, api_call = _run(command="test-module", args={}, responses=[{"asset_types": DUMMY_ASSET_TYPES}])

    assert result == "ok"
    assert api_call.call_args.kwargs["endpoint"] == "api/v2/assets/asset_types"


def test_client_bad_credentials_raises() -> None:
    """
    Given: an API that answers HTTP 401
    When: running test-module
    Then: the error is raised and not hidden
    """
    mock_resp = MagicMock()
    mock_resp.ok = False
    mock_resp.status_code = 401
    mock_resp.text = "Unauthorized"
    with patch("Axonius.make_api_call", return_value=mock_resp), pytest.raises(DemistoException, match="HTTP 401"):
        run_command(args={}, command="test-module")


def test_get_saved_queries() -> None:
    """
    Given: the saved queries of the users asset type
    When: running axonius-get-saved-queries
    Then: the queries of that asset type are requested from API v2 and all of them are returned
    """
    # API v2 answers each saved query with a 'uuid' and no 'id'.
    v2_queries: list[dict] = [{key: value for key, value in query.items() if key != "id"} for query in USERS_SQS]
    result, api_call = _run(command="axonius-get-saved-queries", args={"type": "users"}, responses=[{"queries": v2_queries}])

    assert len(EXPECTED_USERS_SQS) == len(result.outputs)
    assert [saved_query["id"] for saved_query in result.outputs] == [saved_query["uuid"] for saved_query in USERS_SQS]
    assert result.outputs_prefix == "Axonius.Users.saved_queries"
    assert api_call.call_args.kwargs["endpoint"] == "api/v2/queries"
    assert api_call.call_args.kwargs["query_params"]["query"] == 'module in ["users"]'


def test_get_tags() -> None:
    """
    Given: the tags of the devices asset type
    When: running axonius-get-tags
    Then: the tag names are returned and the request filters by the asset type
    """
    tags_response: dict = {"tags": [{"name": tag, "asset_type": "devices"} for tag in DUMMY_TAGS]}
    result, api_call = _run(command="axonius-get-tags", args={"type": "devices"}, responses=[tags_response])

    assert result.outputs == EXPECTED_DEVICE_TAGS
    assert result.outputs_prefix == "Axonius.tags.devices"
    assert api_call.call_args.kwargs["endpoint"] == "api/v2/tags"
    assert api_call.call_args.kwargs["query_params"]["asset_type"] == "devices"


def test_add_tags() -> None:
    """
    Given: a list of device IDs and a tag name
    When: running axonius-add-tag
    Then: the tag is added through API v2 and the count of updated assets is returned
    """
    args: dict = {"type": "devices", "ids": DUMMY_DEVICES_IDS, "tag_name": "test"}
    tags_response: dict = {"internal_axon_ids": DUMMY_DEVICES_IDS, "tags": ["test"], "success": True}
    result, api_call = _run(command="axonius-add-tag", args=args, responses=[tags_response])

    assert result.outputs == len(DUMMY_DEVICES_IDS)
    assert result.readable_output == "2 Devices(s) updated."
    assert api_call.call_args.kwargs["endpoint"] == "api/v2/assets/devices/add_tags"
    assert api_call.call_args.kwargs["payload"] == {
        "tags": ["test"],
        "entities": {"internal_axon_ids": DUMMY_DEVICES_IDS},
    }


def test_remove_tags() -> None:
    """
    Given: one user ID as a string and a tag name
    When: running axonius-remove-tag
    Then: the tag is removed through API v2 from that one asset
    """
    args: dict = {"type": "users", "ids": DUMMY_USER_IDS, "tag_name": "test"}
    tags_response: dict = {"internal_axon_ids": [DUMMY_USER_IDS], "tags": ["test"], "success": True}
    result, api_call = _run(command="axonius-remove-tag", args=args, responses=[tags_response])

    assert result.outputs == 1
    assert api_call.call_args.kwargs["endpoint"] == "api/v2/assets/users/remove_tags"
    assert api_call.call_args.kwargs["payload"]["entities"] == {"internal_axon_ids": [DUMMY_USER_IDS]}


def test_get_device() -> None:
    """
    Given: a hostname
    When: running axonius-get-devices-by-hostname
    Then: the request has the hostname AQL, the default device fields and no details, and the device is returned
    """
    args: dict = {"value": "DESKTOP-Gary-Gaither"}
    result, api_call = _run(command="axonius-get-devices-by-hostname", args=args, responses=[{"assets": DUMMY_DEVICES}])

    assert EXPECTED_DEVICE["internal_axon_id"] == result.outputs["internal_axon_id"]
    assert result.outputs["aggregated_hostname"] == EXPECTED_DEVICE["aggregated_hostname"]
    assert result.outputs_prefix == "Axonius.Devices"
    assert api_call.call_args.kwargs["endpoint"] == "api/v2/assets/devices"
    assert api_call.call_args.kwargs["payload"] == {
        "query": '(specific_data.data.hostname == "DESKTOP-Gary-Gaither")',
        "fields": DEFAULT_FIELDS["devices"],
        "include_details": False,
        "use_cache_entry": False,
        "page": {"limit": 50},
    }
    assert api_call.call_args.kwargs["timeout"] == 300


@pytest.mark.parametrize(
    "command, expected_query",
    [
        ("axonius-get-devices-by-hostname-regex", '(specific_data.data.hostname == regex("gary", "i"))'),
        ("axonius-get-devices-by-ip", '(specific_data.data.network_interfaces.ips == "gary")'),
        ("axonius-get-devices-by-ip-regex", '(specific_data.data.network_interfaces.ips == regex("gary", "i"))'),
        ("axonius-get-devices-by-mac", '(specific_data.data.network_interfaces.mac == "gary")'),
        ("axonius-get-devices-by-mac-regex", '(specific_data.data.network_interfaces.mac == regex("gary", "i"))'),
        ("axonius-get-users-by-mail", '(specific_data.data.mail == "gary")'),
        ("axonius-get-users-by-mail-regex", '(specific_data.data.mail == regex("gary", "i"))'),
        ("axonius-get-users-by-username", '(specific_data.data.username == "gary")'),
        ("axonius-get-users-by-username-regex", '(specific_data.data.username == regex("gary", "i"))'),
    ],
)
def test_get_by_value_query(
    command: str,
    expected_query: str,
) -> None:
    """
    Given: a value
    When: running a get-by-value command
    Then: the request has the AQL of that field, as an exact match or as a case-insensitive regex
    """
    _, api_call = _run(command=command, args={"value": "gary"}, responses=[{"assets": []}])

    asset_type: str = "devices" if "devices" in command else "users"
    assert api_call.call_args.kwargs["endpoint"] == f"api/v2/assets/{asset_type}"
    assert api_call.call_args.kwargs["payload"]["query"] == expected_query
    assert api_call.call_args.kwargs["payload"]["fields"] == DEFAULT_FIELDS[asset_type]


@pytest.mark.parametrize(
    "value, expected_value",
    [
        ('say "hi"', r"say \"hi\""),
        ('"', r"\""),
        (r"say \"hi\"", r"say \"hi\""),
        (r'back\\"slash', r"back\\\"slash"),
        (r"three\\\"slashes", r"three\\\"slashes"),
        ("O'Neil", "O'Neil"),
    ],
)
@pytest.mark.parametrize(
    "command, query_format",
    [
        ("axonius-get-users-by-username", '(specific_data.data.username == "{}")'),
        ("axonius-get-users-by-username-regex", '(specific_data.data.username == regex("{}", "i"))'),
    ],
)
def test_get_by_value_escapes_double_quotes(
    command: str,
    query_format: str,
    value: str,
    expected_value: str,
) -> None:
    """
    Given: a value with double quotes, escaped or not
    When: running a get-by-value command
    Then: each double quote that is not escaped gets a backslash, and the quotes of the AQL stay balanced
    """
    _, api_call = _run(command=command, args={"value": value}, responses=[{"assets": []}])

    query: str = api_call.call_args.kwargs["payload"]["query"]
    assert query == query_format.format(expected_value)
    ast.parse(query, mode="eval")


def test_get_by_aql() -> None:
    """
    Given: an AQL query and extra fields
    When: running axonius-get-devices-by-aql
    Then: the AQL is sent as is and the extra fields are added after the default fields, fully qualified
    """
    args: dict = {"query": '("specific_data.data.name" == regex("john", "i"))', "fields": "os.build,aws:aws_device_type"}
    result, api_call = _run(command="axonius-get-devices-by-aql", args=args, responses=[{"assets": DUMMY_DEVICES}])

    assert EXPECTED_DEVICE["internal_axon_id"] == result.outputs["internal_axon_id"]
    assert api_call.call_args.kwargs["payload"]["query"] == args["query"]
    assert api_call.call_args.kwargs["payload"]["fields"] == [
        *DEFAULT_FIELDS["devices"],
        "specific_data.data.os.build",
        "adapters_data.aws_adapter.aws_device_type",
    ]


def test_get_by_aql_no_assets() -> None:
    """
    Given: an AQL query that matches no asset
    When: running axonius-get-users-by-aql
    Then: the output is empty and the readable output names the AQL
    """
    result, _ = _run(command="axonius-get-users-by-aql", args={"query": "(x == 1)"}, responses=[{"assets": []}])

    assert result.outputs == []
    assert result.readable_output == "No Users assets found using AQL: (x == 1)"


def test_get_by_saved_query() -> None:
    """
    Given: the name of a saved query
    When: running axonius-get-devices-by-savedquery
    Then: the request names the saved query and sends no AQL and no default fields (the saved query has its own)
    """
    args: dict = {"saved_query_name": "My Query", "max_results": "10"}
    result, api_call = _run(command="axonius-get-devices-by-savedquery", args=args, responses=[{"assets": DUMMY_DEVICES}])

    assert EXPECTED_DEVICE["internal_axon_id"] == result.outputs["internal_axon_id"]
    assert api_call.call_args.kwargs["payload"] == {
        "saved_query_name": "My Query",
        "include_details": False,
        "use_cache_entry": False,
        "page": {"limit": 10},
    }


def test_get_by_saved_query_with_fields() -> None:
    """
    Given: the name of a saved query and extra fields
    When: running axonius-get-users-by-savedquery
    Then: only the extra fields are sent, fully qualified: the API adds them to the fields of the saved query
    """
    args: dict = {"saved_query_name": "My Query", "fields": "mail,labels"}
    _, api_call = _run(command="axonius-get-users-by-savedquery", args=args, responses=[{"assets": []}])

    assert api_call.call_args.kwargs["payload"]["fields"] == ["specific_data.data.mail", "labels"]


def test_get_all_items_reads_every_page() -> None:
    """
    Given: a list of three items and a page size of two
    When: getting all the items
    Then: the second request starts at offset two and the items of both pages are returned
    """
    pages: list[dict] = [{"tags": [{"name": "one"}, {"name": "two"}]}, {"tags": [{"name": "three"}]}]
    with (
        patch("Axonius.V2_PAGE_SIZE_MAX", 2),
        patch("Axonius.make_api_call", side_effect=[_make_ok_response(body) for body in pages]) as api_call,
    ):
        items = _get_all_items(endpoint="api/v2/tags", key="tags", query_params={"asset_type": "devices"})

    assert [item["name"] for item in items] == DUMMY_TAGS
    assert [call.kwargs["query_params"] for call in api_call.call_args_list] == [
        {"asset_type": "devices", "page[offset]": 0, "page[limit]": 2},
        {"asset_type": "devices", "page[offset]": 2, "page[limit]": 2},
    ]


@pytest.mark.parametrize(
    "ax_url, expected_url",
    [
        ("https://axonius.example.com", "https://axonius.example.com/api/v2/tags"),
        ("https://axonius.example.com/", "https://axonius.example.com/api/v2/tags"),
        ("http://axonius.example.com:8443/some/path", "http://axonius.example.com:8443/api/v2/tags"),
        ("axonius.example.com", "https://axonius.example.com/api/v2/tags"),
    ],
)
def test_make_api_call_url(
    ax_url: str,
    expected_url: str,
) -> None:
    """
    Given: a server URL with or without a scheme, a trailing slash or a path
    When: making an API call
    Then: the request goes to the endpoint on the host of the URL, over HTTPS when the URL has no scheme
    """
    params: dict = {"ax_url": ax_url, "credentials": {"identifier": "key", "password": "secret"}}
    with patch.object(demisto, "params", return_value=params), patch("Axonius.requests.get") as requests_get:
        make_api_call(endpoint="api/v2/tags", method="GET")

    assert requests_get.call_args.args[0] == expected_url
    assert requests_get.call_args.kwargs["timeout"] == 30


def test_get_by_aql_follows_next_page_up_to_max_results() -> None:
    """
    Given: max_results larger than the first page and an API that answers a next page token
    When: running axonius-get-devices-by-aql
    Then: the second request carries the token as next_page and the result stops at max_results
    """
    device_rows: list[dict] = [{"internal_axon_id": str(index)} for index in range(4)]
    pages: list[dict] = [
        {"assets": device_rows[:2], "meta": {"next_page": "token-2"}},
        {"assets": device_rows[2:], "meta": {"next_page": "token-3"}},
    ]
    args: dict = {"query": "(x == 1)", "max_results": "3"}
    result, api_call = _run(command="axonius-get-devices-by-aql", args=args, responses=pages)

    assert [row["internal_axon_id"] for row in result.outputs] == ["0", "1", "2"]
    assert api_call.call_count == 2
    assert "next_page" not in api_call.call_args_list[0].kwargs["payload"]
    assert api_call.call_args_list[1].kwargs["payload"] == {
        "query": "(x == 1)",
        "fields": DEFAULT_FIELDS["devices"],
        "include_details": False,
        "use_cache_entry": False,
        "page": {"limit": 3},
        "next_page": "token-2",
    }


@pytest.mark.parametrize(
    "field, expected",
    [
        ("specific_data.data.hostname", "specific_data.data.hostname"),
        ("adapters_data.aws_adapter.aws_device_type", "adapters_data.aws_adapter.aws_device_type"),
        ("specific_data.connection_label", "specific_data.connection_label"),
        ("meta_data.client_used", "meta_data.client_used"),
        ("labels", "labels"),
        ("internal_axon_id", "internal_axon_id"),
        ("unique_adapter_names", "unique_adapter_names"),
        ("hostname", "specific_data.data.hostname"),
        (" os.type ", "specific_data.data.os.type"),
        ("agg:hostname", "specific_data.data.hostname"),
        ("generic:hostname", "specific_data.data.hostname"),
        ("aws:aws_device_type", "adapters_data.aws_adapter.aws_device_type"),
        ("AWS_adapter:aws_device_type", "adapters_data.aws_adapter.aws_device_type"),
    ],
)
def test_qualify_field(
    field: str,
    expected: str,
) -> None:
    """
    Given: a field as a qualified name, an aggregated field name or an adapter:field name
    When: qualifying it
    Then: the fully qualified name of the Axonius API is returned
    """
    assert qualify_field(field) == expected


@pytest.mark.parametrize("field", ["Host Name", "aws:Device Type", "aws:"])
def test_qualify_field_refuses_a_name_that_is_not_a_field_name(
    field: str,
) -> None:
    """
    Given: a field title, or an adapter with no field name
    When: qualifying it
    Then: an error names the field and the accepted forms
    """
    with pytest.raises(ValueError, match="is not a field name"):
        qualify_field(field)


def test_default_fields() -> None:
    """
    Given: the devices and users commands
    When: reading their default fields
    Then: they are the default fields of the Axonius API client
    """
    assert DEFAULT_FIELDS == {
        "devices": [
            "adapters",
            "specific_data.data.name",
            "specific_data.data.hostname",
            "specific_data.data.last_seen",
            "specific_data.data.network_interfaces.ips",
            "specific_data.data.network_interfaces.mac",
            "specific_data.data.os.type",
            "labels",
        ],
        "users": [
            "adapters",
            "specific_data.data.username",
            "specific_data.data.domain",
            "specific_data.data.mail",
            "specific_data.data.is_admin",
            "specific_data.data.last_seen",
            "labels",
        ],
    }


@pytest.mark.parametrize(
    "key, value, expected",
    [
        ("specific_data.data.last_seen", "Tue, 05 Apr 2022 22:58:14 GMT", "2022-04-05T22:58:14+00:00"),
        ("specific_data.data.last_seen", "2022-04-05T22:58:14+02:00", "2022-04-05T20:58:14+00:00"),
        ("specific_data.data.last_seen", "not a date", "not a date"),
        ("specific_data.data.last_seen", ["2022-04-05T22:58:14+00:00"], ["2022-04-05T22:58:14+00:00"]),
        ("specific_data.data.fetch_time", None, None),
        ("specific_data.data.hostname", "2022-04-05T22:58:14+00:00", "2022-04-05T22:58:14+00:00"),
    ],
)
def test_parse_kv(
    key: str,
    value: object,
    expected: object,
) -> None:
    """
    Given: a field and its value
    When: parsing the value
    Then: only a string value of a time field is converted to ISO format in UTC
    """
    assert parse_kv(key=key, value=value) == expected


def test_add_note() -> None:
    """
    Given: two device IDs and a note
    When: running axonius-add-note
    Then: the note is added to each device through API v2 and the count of updated assets is returned
    """
    args: dict = {"type": "devices", "ids": DUMMY_DEVICES_IDS, "note": "note1"}
    result, api_call = _run(command="axonius-add-note", args=args, responses=[{"uuid": "1"}, {"uuid": "2"}])

    assert result.outputs == 2
    assert [call.kwargs["endpoint"] for call in api_call.call_args_list] == [
        "api/v2/assets/devices/123/notes",
        "api/v2/assets/devices/abc/notes",
    ]
    assert api_call.call_args.kwargs["payload"] == {"note": "note1"}


def test_add_note_counts_only_successes() -> None:
    """
    Given: an API that refuses the note
    When: running axonius-add-note
    Then: the asset is not counted as updated
    """
    mock_resp = MagicMock()
    mock_resp.ok = False
    mock_resp.status_code = 404
    with patch("Axonius.make_api_call", return_value=mock_resp):
        result = run_command(args={"type": "devices", "ids": "123", "note": "note1"}, command="axonius-add-note")

    assert result.outputs == 0


def test_get_assets_sends_next_token_as_next_page() -> None:
    """
    Given: a next_token from a previous axonius-get-assets call
    When: running axonius-get-assets with it
    Then: the token is sent as next_page, the parameter API v2 reads
    """
    with patch("Axonius.make_api_call", return_value=_make_ok_response(DUMMY_V2_ASSETS_RESPONSE)) as api_call:
        get_assets({"asset_type": "devices", "next_token": "cursor_token_xyz"})

    assert api_call.call_args.kwargs["payload"] == {"page": {"limit": 50}, "next_page": "cursor_token_xyz"}


# ---------------------------------------------------------------------------
# _handle_api_response tests
# ---------------------------------------------------------------------------


def test_handle_api_response_none_raises():
    with pytest.raises(DemistoException, match="No URL configured"):
        _handle_api_response(None, "api/v2/test")


def test_handle_api_response_non_ok_raises():
    mock_resp = MagicMock()
    mock_resp.ok = False
    mock_resp.status_code = 500
    mock_resp.text = "Internal Server Error"
    with pytest.raises(DemistoException, match="HTTP 500"):
        _handle_api_response(mock_resp, "api/v2/test")


def test_handle_api_response_empty_content_returns_empty_dict():
    mock_resp = MagicMock()
    mock_resp.ok = True
    mock_resp.content = b""
    result = _handle_api_response(mock_resp, "api/v2/test")
    assert result == {}


def test_handle_api_response_valid_json():
    mock_resp = MagicMock()
    mock_resp.ok = True
    mock_resp.content = b'{"data": [1, 2, 3]}'
    mock_resp.json.return_value = {"data": [1, 2, 3]}
    result = _handle_api_response(mock_resp, "api/v2/test")
    assert result == {"data": [1, 2, 3]}


# ---------------------------------------------------------------------------
# axonius-get-assets tests
# ---------------------------------------------------------------------------


def _make_ok_response(body: dict) -> MagicMock:
    mock_resp = MagicMock()
    mock_resp.ok = True
    mock_resp.status_code = 200
    mock_resp.content = json.dumps(body).encode()
    mock_resp.json.return_value = body
    return mock_resp


def test_get_assets_basic():
    with patch("Axonius.make_api_call", return_value=_make_ok_response(DUMMY_V2_ASSETS_RESPONSE)):
        result = get_assets({"asset_type": "vulnerability_instances", "page_size": "2"})
    assert result.outputs["asset_type"] == "vulnerability_instances"
    assert len(result.outputs["assets"]) == 2
    assert result.outputs["count"] == 2
    assert "next_token" not in result.outputs


def test_get_assets_with_cursor():
    with patch("Axonius.make_api_call", return_value=_make_ok_response(DUMMY_V2_ASSETS_RESPONSE_WITH_CURSOR)):
        result = get_assets({"asset_type": "devices"})
    assert result.outputs["next_token"] == "cursor_token_xyz"


def test_get_assets_no_results():
    empty_resp = {"assets": [], "meta": {"page": {}, "next_page": None}}
    with patch("Axonius.make_api_call", return_value=_make_ok_response(empty_resp)):
        result = get_assets({"asset_type": "security_findings"})
    assert result.outputs["assets"] == []
    assert "No" in result.readable_output


def test_get_assets_api_error_raises():
    mock_resp = MagicMock()
    mock_resp.ok = False
    mock_resp.status_code = 403
    mock_resp.text = "Forbidden"
    with patch("Axonius.make_api_call", return_value=mock_resp), pytest.raises(DemistoException, match="HTTP 403"):
        get_assets({"asset_type": "devices"})


# ---------------------------------------------------------------------------
# axonius-get-asset-types tests
# ---------------------------------------------------------------------------


def test_get_asset_types():
    body = {"asset_types": DUMMY_ASSET_TYPES}
    with patch("Axonius.make_api_call", return_value=_make_ok_response(body)):
        result = get_asset_types()
    assert any(entry["asset_type"] == "devices" for entry in result.outputs)


# ---------------------------------------------------------------------------
# Custom Data Management tests
# ---------------------------------------------------------------------------


def test_get_custom_data():
    body = {"custom_fields": DUMMY_CUSTOM_DATA}
    with patch("Axonius.make_api_call", return_value=_make_ok_response(body)):
        result = get_custom_data({})
    assert len(result.outputs) == 2


def test_create_custom_data_valid():
    payload = json.dumps({"name": "new_field", "value": "new_value"})
    body = {"id": "cd-003", "name": "new_field", "value": "new_value"}
    with patch("Axonius.make_api_call", return_value=_make_ok_response(body)):
        result = create_custom_data({"payload": payload})
    assert "created" in result.readable_output


def test_create_custom_data_no_payload_raises():
    with pytest.raises(DemistoException, match="'payload' argument is required"):
        create_custom_data({})


def test_create_custom_data_invalid_json_raises():
    with pytest.raises(DemistoException, match="Invalid JSON"):
        create_custom_data({"payload": "not-json"})


def test_delete_custom_data():
    mock_resp = MagicMock()
    mock_resp.ok = True
    mock_resp.content = b""
    with patch("Axonius.make_api_call", return_value=mock_resp):
        result = delete_custom_data({"id": "cd-001"})
    assert result.outputs["deleted"] is True
    assert result.outputs["id"] == "cd-001"


def test_delete_custom_data_no_id_raises():
    with pytest.raises(DemistoException, match="'id' argument is required"):
        delete_custom_data({})


# ---------------------------------------------------------------------------
# Enforcements tests
# ---------------------------------------------------------------------------


def test_get_enforcements():
    body = {"enforcements": DUMMY_ENFORCEMENTS}
    with patch("Axonius.make_api_call", return_value=_make_ok_response(body)):
        result = get_enforcements({})
    assert len(result.outputs) == 2


def test_run_enforcement():
    body = {"status": "triggered"}
    with patch("Axonius.make_api_call", return_value=_make_ok_response(body)):
        result = run_enforcement({"enforcement_id": "enf-001"})
    assert result.outputs["triggered"] is True
    assert result.outputs["enforcement_id"] == "enf-001"


def test_run_enforcement_no_id_raises():
    with pytest.raises(DemistoException, match="'enforcement_id' argument is required"):
        run_enforcement({})


# ---------------------------------------------------------------------------
# Queries tests
# ---------------------------------------------------------------------------


def test_get_queries():
    body = {"queries": DUMMY_QUERIES}
    with patch("Axonius.make_api_call", return_value=_make_ok_response(body)):
        result = get_queries({})
    assert len(result.outputs) == 2


def test_create_query():
    body = {"uuid": "q-new", "name": "My Query", "asset_type": "devices"}
    with patch("Axonius.make_api_call", return_value=_make_ok_response(body)):
        result = create_query({"name": "My Query", "query": '("specific_data.data.name" == "test")', "asset_type": "devices"})
    assert "created" in result.readable_output


def test_create_query_missing_name_raises():
    with pytest.raises(DemistoException, match="'name' argument is required"):
        create_query({"query": "some query"})


def test_create_query_missing_query_raises():
    with pytest.raises(DemistoException, match="'query' argument is required"):
        create_query({"name": "my query"})


def test_delete_query():
    mock_resp = MagicMock()
    mock_resp.ok = True
    mock_resp.content = b""
    with patch("Axonius.make_api_call", return_value=mock_resp):
        result = delete_query({"query_id": "q-001"})
    assert result.outputs["deleted"] is True


def test_delete_query_no_id_raises():
    with pytest.raises(DemistoException, match="'query_id' argument is required"):
        delete_query({})


# ---------------------------------------------------------------------------
# _flatten_instance tests
# ---------------------------------------------------------------------------


def test_flatten_instance_single_element_list():
    inst = {"hostname": ["my-host"], "cvss_score": 9.8}
    flat = _flatten_instance(inst)
    assert flat["hostname"] == "my-host"
    assert flat["cvss_score"] == 9.8


def test_flatten_instance_multi_element_list_unchanged():
    inst = {"ips": ["1.1.1.1", "2.2.2.2"]}
    flat = _flatten_instance(inst)
    assert flat["ips"] == ["1.1.1.1", "2.2.2.2"]


# ---------------------------------------------------------------------------
# axonius-get-grouped-vulnerabilities tests
# ---------------------------------------------------------------------------


def _make_vi_page(assets: list, cursor: str = None) -> dict:
    return {
        "assets": assets,
        "meta": {"page": {"totalResources": len(assets)}, "next_page": cursor},
    }


def test_get_grouped_vulnerabilities_groups_correctly():
    page = _make_vi_page(DUMMY_VULNERABILITY_INSTANCES)
    with patch("Axonius.make_api_call", return_value=_make_ok_response(page)):
        result = get_grouped_vulnerabilities({"top_n": "10"})

    outputs = result.outputs
    cve_map = {r["cve_id"]: r for r in outputs}

    # CVE-2023-1111 has 3 instances, CVE-2023-2222 has 2
    assert cve_map["CVE-2023-1111"]["affected_hosts_count"] == 3
    assert cve_map["CVE-2023-2222"]["affected_hosts_count"] == 2

    # Sorted descending by affected_hosts_count
    assert outputs[0]["cve_id"] == "CVE-2023-1111"


def test_get_grouped_vulnerabilities_average_cvss():
    page = _make_vi_page(DUMMY_VULNERABILITY_INSTANCES)
    with patch("Axonius.make_api_call", return_value=_make_ok_response(page)):
        result = get_grouped_vulnerabilities({"top_n": "10"})

    cve_map = {r["cve_id"]: r for r in result.outputs}
    # CVE-2023-1111: scores [9.8, 9.8, 9.5] → avg = 9.7
    assert abs(cve_map["CVE-2023-1111"]["average_cvss_score"] - 9.7) < 0.01


def test_get_grouped_vulnerabilities_top_n():
    """Verify top_n slicing — pass top_n=1 directly in args."""
    page = _make_vi_page(DUMMY_VULNERABILITY_INSTANCES)
    with patch("Axonius.make_api_call", return_value=_make_ok_response(page)):
        result = get_grouped_vulnerabilities({"top_n": "1"})
    assert len(result.outputs) == 1


def test_get_grouped_vulnerabilities_no_instances():
    page = _make_vi_page([])
    with patch("Axonius.make_api_call", return_value=_make_ok_response(page)):
        result = get_grouped_vulnerabilities({})
    assert result.outputs == []
    assert "No vulnerability" in result.readable_output


def test_fetch_all_pages_pagination():
    """Verify _fetch_all_pages follows cursors until exhausted."""
    page1 = _make_vi_page(DUMMY_VULNERABILITY_INSTANCES[:2], cursor="page2")
    page2 = _make_vi_page(DUMMY_VULNERABILITY_INSTANCES[2:], cursor=None)

    with patch(
        "Axonius.make_api_call",
        side_effect=[
            _make_ok_response(page1),
            _make_ok_response(page2),
        ],
    ) as api_call:
        all_assets = _fetch_all_pages("vulnerability_instances")

    assert len(all_assets) == len(DUMMY_VULNERABILITY_INSTANCES)
    assert api_call.call_args_list[0].kwargs["payload"] == {"page": {"limit": 100}}
    assert api_call.call_args_list[1].kwargs["payload"] == {"page": {"limit": 100}, "next_page": "page2"}


def test_fetch_all_pages_warns_at_the_page_limit() -> None:
    """
    Given: an API that always answers a next page token
    When: fetching all the pages
    Then: the read stops at the page limit and a warning tells that the result is not complete
    """
    page: dict = _make_vi_page(DUMMY_VULNERABILITY_INSTANCES[:1], cursor="more")
    with (
        patch("Axonius.MAX_PAGES", 2),
        patch("Axonius.make_api_call", return_value=_make_ok_response(page)) as api_call,
        patch("Axonius.return_warning") as return_warning,
    ):
        all_assets = _fetch_all_pages("vulnerability_instances")

    assert api_call.call_count == 2
    assert len(all_assets) == 2
    assert "first 2 vulnerability_instances only" in return_warning.call_args.args[0]
