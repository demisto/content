from CommonServerPython import *

import SekoiaXDR  # type: ignore
from freezegun import freeze_time


from datetime import datetime
import copy
import pytest
import json


MOCK_URL = "https://api.sekoia.io"


def util_load_json(path) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.loads(f.read())


@pytest.fixture(scope="session")
def client():
    api_key = "test_api_key"
    headers = {"Authorization": f"Bearer {api_key}"}
    client = SekoiaXDR.Client(
        base_url=MOCK_URL,
        headers=headers,
    )
    return client


@pytest.fixture()
def context_cache_with_mirroring():
    alert = util_load_json("test_data/SekoiaXDR_get_alert.json")
    return {"mirroring_cache": [{"alert": alert, "entries": {}}]}


@pytest.fixture()
def context_cache_without_mirroring():
    return {}


class VersionedContextStore:
    """In-memory integration context with the server's optimistic locking semantics."""

    def __init__(self) -> None:
        self.context: dict = {}
        self.version = 0

    def get(self, *args, **kwargs) -> dict:
        return copy.deepcopy(self.context)

    def get_with_version(self, *args, **kwargs) -> tuple[dict, int]:
        return copy.deepcopy(self.context), self.version

    def set(self, context: dict, sync: bool = True, version: int = -1) -> None:
        if version != -1 and version != self.version:
            raise ValueError(f"DB version {self.version} does not match {version}")
        self.context = copy.deepcopy(context)
        self.version += 1


@pytest.fixture()
def context_store(mocker) -> VersionedContextStore:
    store = VersionedContextStore()
    mocker.patch.object(SekoiaXDR, "get_integration_context", side_effect=store.get)
    mocker.patch.object(SekoiaXDR, "get_integration_context_with_version", side_effect=store.get_with_version)
    mocker.patch.object(SekoiaXDR, "set_integration_context", side_effect=store.set)
    mocker.patch.object(SekoiaXDR.time, "sleep")
    return store


""" TEST HELPER FUNCTIONS """


@freeze_time("2024-09-24 11:25:31 UTC")
def test_arg_to_timestamp():
    assert SekoiaXDR.arg_to_timestamp("2024-04-25T09:20:55", "lastupdate", True) == 1714036855
    assert SekoiaXDR.arg_to_timestamp(1714036855.55, "lastupdate", True) == 1714036855

    three_days_ago = datetime.now() - timedelta(days=3)
    assert SekoiaXDR.arg_to_timestamp("3 days", "lastupdate", True) == int(three_days_ago.timestamp())

    with pytest.raises(ValueError):
        assert SekoiaXDR.arg_to_timestamp(None, "lastupdate", True) == 1714036855


def test_timezone_format():
    assert SekoiaXDR.timezone_format(1714036855) == "2024-04-25T09:20:55"
    assert SekoiaXDR.timezone_format(1710494455) == "2024-03-15T09:20:55"
    assert SekoiaXDR.timezone_format(1678872055) == "2023-03-15T09:20:55"


def test_time_converter():
    assert SekoiaXDR.time_converter("2024-04-20T15:30:00+00:00") == "2024-04-20T15:30:00"
    assert SekoiaXDR.time_converter("1678872055") == "2023-03-15T09:20:55"
    with pytest.raises(ValueError):
        assert SekoiaXDR.time_converter("2024-04-20T15:30:00") == "2024-04-20T15:30:00"


def test_convert_to_demisto_severity():
    assert SekoiaXDR.convert_to_demisto_severity("Low") == 1
    assert SekoiaXDR.convert_to_demisto_severity("Moderate") == 2
    assert SekoiaXDR.convert_to_demisto_severity("High") == 3
    assert SekoiaXDR.convert_to_demisto_severity("Major") == 3
    assert SekoiaXDR.convert_to_demisto_severity("Urgent") == 4


def test_exclude_info_events():
    upload_test_data = util_load_json("test_data/SekoiaXDR_retrieve_events.json")

    result = SekoiaXDR.exclude_info_events(upload_test_data, "sekoiaio.any_asset.name")
    assert "sekoiaio.any_asset.name" not in result

    second_result = SekoiaXDR.exclude_info_events(upload_test_data, "sekoiaio.tags.related.ip,sekoiaio.tags.host.ip")
    assert "sekoiaio.tags.related.ip" not in second_result
    assert "sekoiaio.tags.host.ip" not in second_result


def test_undot():
    upload_test_data = util_load_json("test_data/SekoiaXDR_retrieve_events.json")
    result = SekoiaXDR.undot(upload_test_data)

    assert type(result) is dict
    assert result["items"][0]["agent_id"]


def test_filter_list_by_keys():
    dicts_list = [
        {"key1": "value1", "key2": "value2", "key3": "value3"},
        {"key1": "value4", "key2": "value5", "key3": "value6"},
        {"key1": "value7", "key2": "value8", "key3": "value9"},
    ]
    keys_to_keep = ["key1", "key3"]
    expected_result = [
        {"key1": "value1", "key3": "value3"},
        {"key1": "value4", "key3": "value6"},
        {"key1": "value7", "key3": "value9"},
    ]
    assert SekoiaXDR.filter_list_by_keys(dicts_list, keys_to_keep) == expected_result


def test_filter_list_by_keys_with_empty_list():
    dicts_list = []
    keys_to_keep = ["key1", "key3"]
    expected_result = []
    assert SekoiaXDR.filter_list_by_keys(dicts_list, keys_to_keep) == expected_result


def test_filter_dict_by_keys():
    dict = {
        "key1": "value1",
        "key2": "value2",
        "key3": "value3",
    }
    keys_to_keep = ["key1", "key3"]
    expected_result = {
        "key1": "value1",
        "key3": "value3",
    }
    assert SekoiaXDR.filter_dict_by_keys(dict, keys_to_keep) == expected_result


def test_filter_dict_by_keys_with_empty_dict():
    dict = {}
    keys_to_keep = ["key1", "key3"]
    expected_result = {}
    assert SekoiaXDR.filter_dict_by_keys(dict, keys_to_keep) == expected_result


def test_check_id_in_context_with_mirroring(context_cache_with_mirroring):
    assert SekoiaXDR.check_id_in_context("ALL1A4SKUiU2", context_cache_with_mirroring) == (
        context_cache_with_mirroring["mirroring_cache"][0],
        0,
    )


def test_fetch_alerts_asc_mode(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_get_alerts.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=mock_response)

    args = {
        "client": client,
        "alert_status": None,
        "alert_urgency": None,
        "alert_type": None,
        "max_results": 100,
        "alerts_created_at": None,
        "alerts_updated_at": None,
        "sort_by": None,
    }

    result = SekoiaXDR.fetch_alerts_asc_mode(**args)
    assert len(result) == 2
    assert result[0]["created_at"] < result[1]["created_at"]


def test_handle_alert_events_query_finished_status(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_query_events.json")
    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=mock_response)

    mock_response_query_events_status = util_load_json("test_data/SekoiaXDR_query_events_status.json")
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=mock_response_query_events_status,
    )

    mock_response_retrieve_events = util_load_json("test_data/SekoiaXDR_retrieve_events.json")
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f/events",
        json=mock_response_retrieve_events,
    )

    alert = util_load_json("test_data/SekoiaXDR_get_alert.json")
    args = {
        "client": client,
        "alert": alert,
        "earliest_time": "2024-04-25T10:00:23",
        "latest_time": "2024-04-25T15:00:23",
        "events_term": "sekoiaio.intake.uuid:834a2d7f-3623-4b26",
    }

    result_alert, is_ready = SekoiaXDR.handle_alert_events_query(**args)

    assert "events" in result_alert
    assert is_ready is True


def test_handle_alert_events_query_ready_removes_stale_job_uuid(client, requests_mock):
    """When events are ready, a stale job_uuid from a previous (expired) job must be removed from the alert."""
    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=util_load_json("test_data/SekoiaXDR_query_events.json"))
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=util_load_json("test_data/SekoiaXDR_query_events_status.json"),
    )
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f/events",
        json=util_load_json("test_data/SekoiaXDR_retrieve_events.json"),
    )
    alert = util_load_json("test_data/SekoiaXDR_get_alert.json")
    alert["job_uuid"] = "expired-job"

    result_alert, is_ready = SekoiaXDR.handle_alert_events_query(
        client, alert, "2024-04-25T10:00:23Z", "now", "alert_short_ids:ALL1A4SKUiU2"
    )

    assert is_ready is True
    assert "job_uuid" not in result_alert


def test_handle_alert_events_query_in_progress_status(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_query_events.json")
    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=mock_response)

    mock_response_query_events_status = util_load_json("test_data/SekoiaXDR_query_events_status_in_progress.json")
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=mock_response_query_events_status,
    )

    alert = util_load_json("test_data/SekoiaXDR_get_alert.json")
    args = {
        "client": client,
        "alert": alert,
        "earliest_time": "2024-04-25T10:00:23",
        "latest_time": "2024-04-25T15:00:23",
        "events_term": "sekoiaio.intake.uuid:834a2d7f-3623-4b26",
    }

    result_alert, is_ready = SekoiaXDR.handle_alert_events_query(**args)

    assert is_ready is False
    assert "job_uuid" in result_alert
    assert result_alert["job_uuid"] == "df904d2e-2c57-488f"
    assert "events" not in result_alert


def test_check_id_in_context_without_mirroring(context_cache_without_mirroring):
    assert not SekoiaXDR.check_id_in_context("ALL1A4SKUiU2", context_cache_without_mirroring)


""" TEST COMMANDS FUNCTIONS """


def test_test_module_ok(client, requests_mock):
    response = {
        "csrf": "aaa",
        "fresh": False,
        "iat": 123456,
        "identity": "apikey:123456",
        "jti": "123456",
        "nbf": 123456,
        "type": "access",
        "user_claims": None,
    }

    requests_mock.get(MOCK_URL + "/v1/auth/validate", json=response)
    assert SekoiaXDR.test_module(client) == "ok"


@pytest.mark.parametrize(
    "api_response, expected",
    [
        ({"message": "The token is invalid", "code": "T300"}, "The token is invalid."),
        (
            {"message": "The token has expired", "code": "T301"},
            "The token has expired.",
        ),
        ({"message": "Token revoked", "code": "T302"}, "The token has been revoked."),
    ],
)
def test_test_module_nok(client, requests_mock, api_response, expected):
    requests_mock.get(MOCK_URL + "/v1/auth/validate", json=api_response, status_code=401)

    assert expected in SekoiaXDR.test_module(client)


@pytest.mark.parametrize(
    "method, url_suffix, params, json_test_file",
    [
        ("GET", "/v1/sic/alerts", {}, "test_data/SekoiaXDR_get_alerts.json"),
        (
            "GET",
            "/v1/asset-management/assets",
            {},
            "test_data/SekoiaXDR_get_assets.json",
        ),
    ],
)
def test_http_request_list(client, requests_mock, method, url_suffix, params, json_test_file):
    mock_response = util_load_json(json_test_file)
    requests_mock.get(MOCK_URL + url_suffix, json=mock_response)

    args = {"url_suffix": url_suffix, "method": method, "params": params}
    result = SekoiaXDR.http_request_command(client=client, args=args)

    assert result.outputs == mock_response["items"]


def test_list_alerts(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_get_alerts.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=mock_response)

    args = {}
    result = SekoiaXDR.list_alerts_command(client=client, args=args)

    assert result.outputs == mock_response["items"]


def test_get_alert(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_get_alert.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts/ALL1A4SKUiU2", json=mock_response)

    args = {"id": "ALL1A4SKUiU2"}
    result = SekoiaXDR.get_alert_command(client=client, args=args)

    assert result.outputs == mock_response


def test_get_workflow_alert(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_get_alert_workflow.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts/ALWVYiP2Msz4/workflow", json=mock_response)

    args = {"id": "ALWVYiP2Msz4"}
    result = SekoiaXDR.get_workflow_alert_command(client=client, args=args)

    assert len(result.outputs) == len(mock_response["actions"])


def test_get_cases_alert(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_get_alert_cases.json")
    requests_mock.get(
        MOCK_URL + "/v1/sic/cases?match[alert_uuid]=4fb686e0-ab0c-479c-9afe-856beef9d592&match[short_id]=CAs3AT1XeGCp",
        json=mock_response,
    )

    args = {
        "alert_id": "4fb686e0-ab0c-479c-9afe-856beef9d592",
        "case_id": "CAs3AT1XeGCp",
    }
    result = SekoiaXDR.get_cases_alert_command(client=client, args=args)

    assert len(result.outputs) > 0


def test_update_status_alert(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_get_alert_workflow.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts/ALWVYiP2Msz4/workflow", json=mock_response)
    requests_mock.patch(MOCK_URL + "/v1/sic/alerts/ALWVYiP2Msz4/workflow", json={})

    args = {"id": "ALWVYiP2Msz4", "status": "Acknowledged", "comment": "test cortex"}
    result = SekoiaXDR.update_status_alert_command(client=client, args=args)

    assert result.outputs == {}


def test_comments_alert_command(client, requests_mock):
    mock_response_alert_comments = util_load_json("test_data/SekoiaXDR_get_alert_comments.json")
    requests_mock.get(
        MOCK_URL + "/v1/sic/alerts/ALL1A4SKUiU2/comments",
        json=mock_response_alert_comments,
    )

    args = {"id": "ALL1A4SKUiU2"}
    result = SekoiaXDR.get_comments_alert_command(client=client, args=args)

    for item in result.outputs:
        if item["author"].startswith("user"):
            assert item["user"] == "User with id 7114c307-d86c-4c55"
        if item["author"].startswith("apikey"):
            assert item["user"] == "Commented via API"
        if item["author"].startswith("application"):
            assert item["user"] == "Sekoia.io"


def test_post_comment_alert(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_post_alert_comment.json")
    requests_mock.post(MOCK_URL + "/v1/sic/alerts/ALU9FpFZoApW/comments", json=mock_response)

    args = {
        "id": "ALU9FpFZoApW",
        "comment": "This alert is always on ongoing status",
        "author": "Joe",
    }
    result = SekoiaXDR.post_comment_alert_command(client=client, args=args)
    assert result.outputs["author"] == args["author"]
    assert result.outputs["content"] == args["comment"]


def kill_chain_command(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_get_killchain.json")
    requests_mock.get(MOCK_URL + "/v1/sic/kill-chains/73708d4f-419f-44aa", json=mock_response)

    args = {"kill_chain_uuid": "73708d4f-419f-44aa"}
    result = SekoiaXDR.get_kill_chain_command(client=client, args=args)
    assert result.outputs["uuid"] == args["73708d4f-419f-44aa"]


def test_query_events(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_query_events.json")
    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=mock_response)

    args = {
        "query": "sekoiaio.intake.uuid:834a2d7f-3623-4b26",
        "earliest_time": "2024-04-25T10:00:23",
        "lastest_time": "2024-04-25T15:00:23",
    }
    result = SekoiaXDR.query_events_command(client=client, args=args)

    assert result.outputs == mock_response


def test_query_events_status(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_query_events_status.json")
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=mock_response,
    )

    args = {"uuid": "df904d2e-2c57-488f"}
    result = SekoiaXDR.query_events_status_command(client=client, args=args)

    assert result.outputs == mock_response


def test_retrieve_events(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_retrieve_events.json")
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f/events",
        json=mock_response,
    )

    args = {"uuid": "df904d2e-2c57-488f"}
    result = SekoiaXDR.retrieve_events_command(client=client, args=args)

    assert result.outputs == mock_response


def test_search_events(client, requests_mock, mocker):
    mock_response_query_events = util_load_json("test_data/SekoiaXDR_query_events.json")
    mock_response_query_events_status = util_load_json("test_data/SekoiaXDR_query_events_status.json")
    mock_response_retrieve_events = util_load_json("test_data/SekoiaXDR_retrieve_events.json")
    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=mock_response_query_events)
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=mock_response_query_events_status,
    )
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f/events",
        json=mock_response_retrieve_events,
    )

    params = {"exclude_info_events": "False", "replace_dots_event": "_"}
    mocker.patch.object(demisto, "params", return_value=params)
    args = {
        "earliest_time": "2024-04-25T10:00:23",
        "lastest_time": "2024-04-25T15:00:23",
        "query": "sekoiaio.intake.uuid:834a2d7f-3623-4b26",
        "max_last_events": "100",
        "timeout_in_seconds": "5",
        "exclude_info": "False",
        "interval_in_seconds": "3",
    }
    result: PollResult = SekoiaXDR.search_events_command(client=client, args=args)

    assert result.outputs[0]["action_id"]
    assert result.outputs[0]["action_outcome"]
    assert result.outputs[0]["action_name"]


def test_list_assets(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_list_assets.json")
    requests_mock.get(
        MOCK_URL + "/v1/asset-management/assets?limit=5&match[type_name]=computer",
        json=mock_response,
    )

    args = {"limit": "5", "assets_type": "computer"}
    result = SekoiaXDR.list_asset_command(client=client, args=args)

    assert len(result.outputs) == 2


def test_get_asset(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_get_asset.json")
    requests_mock.get(MOCK_URL + "/v1/asset-management/assets/015ea33b-a7a2-4e34", json=mock_response)

    args = {"asset_uuid": "015ea33b-a7a2-4e34"}
    result = SekoiaXDR.get_asset_command(client=client, args=args)

    assert result.outputs["uuid"] == args["asset_uuid"]


def test_add_keys_asset(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_post_asset_key.json")
    requests_mock.post(
        MOCK_URL + "/v1/asset-management/assets/015ea33b-a7a2-4e34-8beb-0197a93a1011/keys?name=host&value=computer1",
        json=mock_response,
    )

    args = {
        "asset_uuid": "015ea33b-a7a2-4e34-8beb-0197a93a1011",
        "name": "host",
        "value": "computer1",
    }
    result = SekoiaXDR.add_keys_asset_command(client=client, args=args)

    assert result.outputs["name"] == args["name"]
    assert result.outputs["value"] == args["value"]


def test_remove_keys_asset(client, requests_mock):
    requests_mock.delete(
        MOCK_URL + "/v1/asset-management/assets/015ea33b-a7a2-4e34-8beb-0197a93a1011/keys/8007222c-f135-4f5f",
        json={},
    )

    args = {
        "asset_uuid": "015ea33b-a7a2-4e34-8beb-0197a93a1011",
        "key_uuid": "8007222c-f135-4f5f",
    }
    result = SekoiaXDR.remove_key_asset_command(client=client, args=args)

    assert not result.outputs


def test_add_attr_asset(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_post_asset_attr.json")
    requests_mock.post(
        MOCK_URL + "/v1/asset-management/assets/015ea33b-a7a2-4e34-8beb-0197a93a1011/attr?name=attr_test_4&value=value4",
        json=mock_response,
    )

    args = {
        "asset_uuid": "015ea33b-a7a2-4e34-8beb-0197a93a1011",
        "name": "attr_test_4",
        "value": "value4",
    }
    result = SekoiaXDR.add_attributes_asset_command(client=client, args=args)

    assert result.outputs["name"] == args["name"]
    assert result.outputs["value"] == args["value"]


def test_remove_attr_asset(client, requests_mock):
    requests_mock.delete(
        MOCK_URL + "/v1/asset-management/assets/015ea33b-a7a2-4e34-8beb-0197a93a1011/attr/8007222c-f135-4f5f",
        json={},
    )

    args = {
        "asset_uuid": "015ea33b-a7a2-4e34-8beb-0197a93a1011",
        "attribute_uuid": "8007222c-f135-4f5f",
    }
    result = SekoiaXDR.remove_attribute_asset_command(client=client, args=args)

    assert not result.outputs


def test_get_user(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_get_user.json")
    requests_mock.get(MOCK_URL + "/v1/users/7114c307-d86c-4c55", json=mock_response)

    args = {"user_uuid": "7114c307-d86c-4c55"}
    result = SekoiaXDR.get_user_command(client=client, args=args)

    assert result.outputs["firstname"] == "Joe"
    assert result.outputs["lastname"] == "done"


def test_modified_remote_data(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_get_alerts.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=mock_response)

    args = {"lastUpdate": "2023-06-28T13:21:45"}
    results = SekoiaXDR.get_modified_remote_data_command(client, args)

    assert len(results.modified_incident_ids) == 2


@pytest.mark.parametrize(
    "close_incident, close_note, mirror_events, mirror_kill_chain, reopen_incident",
    [
        (False, "Closed by Sekoia.", True, True, False),
        (False, "Closed by Sekoia.", False, False, False),
    ],
)
def test_get_remote_data(
    client,
    mocker,
    requests_mock,
    close_incident,
    close_note,
    mirror_events,
    mirror_kill_chain,
    reopen_incident,
):
    mock_response = util_load_json("test_data/SekoiaXDR_get_alert.json")
    mock_response_query_events = util_load_json("test_data/SekoiaXDR_query_events.json")
    mock_response_query_events_status = util_load_json("test_data/SekoiaXDR_query_events_status.json")
    mock_response_retrieve_events = util_load_json("test_data/SekoiaXDR_retrieve_events.json")
    mock_response_killchain = util_load_json("test_data/SekoiaXDR_get_killchain_mirroring.json")
    requests_mock.get(MOCK_URL + "/v1/sic/kill-chains/KCXKNfnJuUUU", json=mock_response_killchain)
    requests_mock.get(MOCK_URL + "/v1/sic/alerts/ALL1A4SKUiU2", json=mock_response)
    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=mock_response_query_events)
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=mock_response_query_events_status,
    )
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f/events",
        json=mock_response_retrieve_events,
    )

    params = {"exclude_info_events": "False", "replace_dots_event": "_"}
    mocker.patch.object(demisto, "params", return_value=params)

    invistagation = {
        "cacheVersn": 0,
        "category": "",
        "closed": "0001-01-01T00:00:00Z",
        "created": "2024-04-09T15:58:41.908148032Z",
        "creatingUserId": "admin",
        "details": "",
        "entryUsers": ["admin"],
        "highPriority": False,
        "id": "5721bf3c-f9ef-4b9e-8942-712ac829e0b7",
        "isDebug": False,
        "lastOpen": "0001-01-01T00:00:00Z",
        "mirrorAutoClose": None,
        "mirrorTypes": None,
        "modified": "2024-04-10T09:10:14.357270528Z",
        "name": "Playground",
        "rawCategory": "",
        "reason": None,
        "runStatus": "",
        "sizeInBytes": 0,
        "slackMirrorAutoClose": False,
        "slackMirrorType": "",
        "status": 0,
        "systems": None,
        "tags": None,
        "type": 9,
        "users": ["admin"],
        "version": 2,
    }
    mocker.patch.object(demisto, "investigation", return_value=invistagation)

    args = {"lastUpdate": "2023-06-28T13:21:45", "id": "ALL1A4SKUiU2"}
    results = SekoiaXDR.get_remote_data_command(
        client,
        args,
        close_incident,
        close_note,
        mirror_events,
        mirror_kill_chain,
        reopen_incident,
    )

    assert len(results.mirrored_object) > 0
    if mirror_kill_chain:
        assert results.mirrored_object.get("kill_chain")
    if mirror_events:
        assert results.mirrored_object.get("events")


@pytest.mark.parametrize(
    "max_results, last_run, first_fetch_time, alert_status, alert_urgency, alert_type, fetch_mode, \
    mirror_direction, fetch_with_assets, fetch_with_kill_chain",
    [
        (
            100,
            {"last_fetch": 1574065501},
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        ),
        (
            100,
            {"last_fetch": None},
            1574065501,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        ),
    ],
)
def test_fetch_incidents(
    client,
    requests_mock,
    max_results,
    last_run,
    first_fetch_time,
    alert_status,
    alert_urgency,
    alert_type,
    fetch_mode,
    mirror_direction,
    fetch_with_assets,
    fetch_with_kill_chain,
):
    mock_response = util_load_json("test_data/SekoiaXDR_get_alerts.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=mock_response)

    results = SekoiaXDR.fetch_incidents(
        client,
        max_results,
        last_run,
        first_fetch_time,
        alert_status,
        alert_urgency,
        alert_type,
        fetch_mode,
        mirror_direction,
        fetch_with_assets,
        fetch_with_kill_chain,
    )

    assert results[0]["last_fetch"]
    assert len(results[1]) == 2


def test_fetch_incidents_with_same_time(client, requests_mock):
    mock_response = util_load_json("test_data/SekoiaXDR_get_alerts_same_time.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=mock_response)

    last_run = {"last_fetch": 1714036855}
    results = SekoiaXDR.fetch_incidents(client, 100, last_run, None, None, None, None, None, None, None, None)

    assert results[0]["last_fetch"] == 1747057948
    assert len(results[1]) == 2


def _mock_fetch_with_events(requests_mock, mocker, alerts: dict, search_status_code: int = 200):
    # Isolate the integration context so the cached (pending) incidents do not leak to other tests
    mocker.patch.object(SekoiaXDR, "get_integration_context", return_value={})
    mocker.patch.object(SekoiaXDR, "set_integration_context")

    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=alerts)

    query_job = util_load_json("test_data/SekoiaXDR_query_events.json")
    post_mock = requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=query_job, status_code=search_status_code)

    # Keep the search job pending so the alerts are cached (no event retrieval needed for these tests)
    status_pending = util_load_json("test_data/SekoiaXDR_query_events_status_in_progress.json")
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=status_pending,
    )
    return post_mock


@freeze_time("2026-10-19 09:26:28 UTC")
def test_fetch_incidents_with_all_events_uses_current_time_as_latest_time(client, requests_mock, mocker):
    """When fetching with all events, the event search upper bound must be the current time (+ buffer).

    Regression test: a window capped at the alert's last_seen_at could miss events whose
    timestamp is slightly later (or indexed with a small delay), producing alerts without events.
    """
    post_mock = _mock_fetch_with_events(requests_mock, mocker, util_load_json("test_data/SekoiaXDR_get_alerts.json"))

    last_run = {"last_fetch": 1574065501}
    SekoiaXDR.fetch_incidents(client, 100, last_run, None, None, None, None, "Fetch With All Events", None, None, None)

    assert post_mock.called
    assert post_mock.last_request.json()["latest_time"] == "2026-10-19T09:27:28Z"


@freeze_time("2026-10-19 09:26:28 UTC")
def test_fetch_incidents_with_all_events_alert_in_the_future(client, requests_mock, mocker):
    """An alert whose first_seen_at is later than the current time must still produce a valid search window.

    Regression test: sending latest_time="now" made the Sekoia API fail with
    "Earliest time must be anterior to latest time" (ES104), breaking the whole fetch.
    """
    alerts = util_load_json("test_data/SekoiaXDR_get_alerts.json")
    for alert in alerts["items"]:
        alert["first_seen_at"] = "2026-10-19T10:21:36.564Z"
        alert["last_seen_at"] = "2026-10-19T10:25:00.000Z"
    post_mock = _mock_fetch_with_events(requests_mock, mocker, alerts)

    last_run = {"last_fetch": 1574065501}
    SekoiaXDR.fetch_incidents(client, 100, last_run, None, None, None, None, "Fetch With All Events", None, None, None)

    search_body = post_mock.last_request.json()
    assert search_body["earliest_time"] == "2026-10-19T10:20:36.564Z"
    assert search_body["latest_time"] == "2026-10-19T10:26:00Z"


def test_fetch_incidents_with_all_events_search_failure_does_not_block_fetch(client, requests_mock, mocker):
    """If the events search fails for an alert, the incident is still created (without events)."""
    mocker.patch.object(SekoiaXDR.demisto, "error")
    alerts = util_load_json("test_data/SekoiaXDR_get_alerts.json")
    _mock_fetch_with_events(requests_mock, mocker, alerts, search_status_code=400)

    last_run = {"last_fetch": 1574065501}
    _, incidents = SekoiaXDR.fetch_incidents(
        client, 100, last_run, None, None, None, None, "Fetch With All Events", None, None, None
    )

    assert len(incidents) == len(alerts["items"])
    assert all("events" not in json.loads(incident["rawJSON"]) for incident in incidents)


""" TEST GET_EVENTS_LATEST_TIME FUNCTION """


@freeze_time("2026-10-19 09:26:28 UTC")
def test_get_events_latest_time_uses_current_time():
    alert = {"first_seen_at": "2026-10-19T08:00:00Z", "last_seen_at": "2026-10-19T09:00:00.123456Z"}
    assert SekoiaXDR.get_events_latest_time(alert) == "2026-10-19T09:26:28.000Z"


@freeze_time("2026-10-19 09:26:28 UTC")
def test_get_events_latest_time_alert_in_the_future():
    alert = {"first_seen_at": "2026-10-19T10:21:36.564Z", "last_seen_at": "2026-10-19T10:25:00+00:00"}
    assert SekoiaXDR.get_events_latest_time(alert) == "2026-10-19T10:25:00.000Z"


@freeze_time("2026-10-19 09:26:28 UTC")
def test_get_events_latest_time_missing_or_invalid_dates():
    assert SekoiaXDR.get_events_latest_time({}) == "2026-10-19T09:26:28.000Z"
    assert SekoiaXDR.get_events_latest_time({"first_seen_at": "invalid", "last_seen_at": None}) == "2026-10-19T09:26:28.000Z"


""" TEST BACKWARD COMPATIBILITY - url_sufix vs url_suffix """


def test_http_request_with_url_suffix_new_param(client, requests_mock):
    """Test http_request_command with the NEW corrected parameter 'url_suffix'"""
    mock_response = util_load_json("test_data/SekoiaXDR_get_alerts.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=mock_response)

    args = {
        "method": "GET",
        "url_suffix": "/v1/sic/alerts",  # ← NEW parameter (correct spelling)
        "parameters": {},
    }
    result = SekoiaXDR.http_request_command(client=client, args=args)

    assert result.outputs == mock_response["items"]
    assert result.readable_output is not None


def test_http_request_with_url_sufix_old_param(client, requests_mock):
    """Test http_request_command with the OLD deprecated parameter 'url_sufix' (typo)"""
    mock_response = util_load_json("test_data/SekoiaXDR_get_alerts.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=mock_response)

    args = {
        "method": "GET",
        "url_sufix": "/v1/sic/alerts",  # ← OLD parameter (with typo - backward compatibility)
        "parameters": {},
    }
    result = SekoiaXDR.http_request_command(client=client, args=args)

    assert result.outputs == mock_response["items"]
    assert result.readable_output is not None


def test_http_request_missing_both_params():
    """Test http_request_command with BOTH parameters missing - should raise error"""
    client = SekoiaXDR.Client(base_url=MOCK_URL, headers={})

    args = {
        "method": "GET",
        # Neither url_suffix nor url_sufix provided
        "parameters": {},
    }

    with pytest.raises(DemistoException, match="Either 'url_suffix' or 'url_sufix' parameter must be provided"):
        SekoiaXDR.http_request_command(client=client, args=args)


def test_http_request_with_post_and_json_data(client, requests_mock):
    """Test http_request_command with POST method and JSON data"""
    mock_response = {"status": "created", "id": "12345"}
    requests_mock.post(MOCK_URL + "/v1/sic/alerts/test/comments", json=mock_response)

    args = {
        "method": "POST",
        "url_suffix": "/v1/sic/alerts/test/comments",
        "parameters": {},
        "data": '{"content": "Test comment", "author": "TestUser"}',
    }
    result = SekoiaXDR.http_request_command(client=client, args=args)

    assert result.outputs == mock_response


def test_http_request_with_invalid_json_data(client):
    """Test http_request_command with invalid JSON data - should raise error"""
    client = SekoiaXDR.Client(base_url=MOCK_URL, headers={})

    args = {
        "method": "POST",
        "url_suffix": "/v1/sic/alerts/test/comments",
        "parameters": {},
        "data": "{'invalid': json}",  # ← Invalid JSON format
    }

    with pytest.raises(DemistoException, match="Data argument is not a valid JSON"):
        SekoiaXDR.http_request_command(client=client, args=args)


""" TEST DUPLICATE HANDLING WITH processed_ids """


def test_fetch_incidents_duplicate_same_timestamp(client, requests_mock):
    """Test fetch_incidents correctly handles duplicate alerts with same created_at timestamp"""
    # Load alerts that have the SAME created_at timestamp
    mock_response = util_load_json("test_data/SekoiaXDR_get_alerts_same_time.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=mock_response)

    # First fetch - should process all alerts with the same timestamp
    last_run = {"last_fetch": 1747057948, "processed_ids": []}
    next_run, incidents = SekoiaXDR.fetch_incidents(
        client=client,
        max_results=100,
        last_run=last_run,
        first_fetch_time=None,
        alert_status=None,
        alert_urgency=None,
        alert_type=None,
        fetch_mode=None,
        mirror_direction=None,
        fetch_with_assets=None,
        fetch_with_kill_chain=None,
    )

    # Verify processed_ids are tracked
    assert "processed_ids" in next_run

    processed_ids = next_run.get("processed_ids", [])
    assert isinstance(processed_ids, list), f"processed_ids should be a list, got {type(processed_ids)}"
    assert len(processed_ids) > 0, "processed_ids should not be empty"

    # Verify incidents
    assert len(incidents) == 2


def test_fetch_incidents_skip_already_processed(client, requests_mock):
    """Test fetch_incidents skips alerts that were already processed"""
    mock_response = util_load_json("test_data/SekoiaXDR_get_alerts_same_time.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=mock_response)

    # Use actual alert ID from test data
    alert_to_skip = "ALL1A4SKUUUU"  # ✅ Correspond au fichier JSON

    last_run = {
        "last_fetch": 1747057948,
        "processed_ids": [alert_to_skip],
    }

    next_run, incidents = SekoiaXDR.fetch_incidents(
        client=client,
        max_results=100,
        last_run=last_run,
        first_fetch_time=None,
        alert_status=None,
        alert_urgency=None,
        alert_type=None,
        fetch_mode=None,
        mirror_direction=None,
        fetch_with_assets=None,
        fetch_with_kill_chain=None,
    )

    # Verify that the skipped alert is not in the results
    incident_ids = [json.loads(inc["rawJSON"]).get("short_id") for inc in incidents]
    assert alert_to_skip not in incident_ids, f"Alert '{alert_to_skip}' should have been skipped but was included"

    # Verify that the other alert is still processed
    assert len(incidents) == 1
    assert json.loads(incidents[0]["rawJSON"]).get("short_id") == "ALN1JwGVLxxx"


def test_fetch_incidents_reset_processed_ids_for_new_timestamp(client, requests_mock):
    """Test that processed_ids list is reset when timestamp changes to a newer one"""
    # Create two different mock responses for sequential calls
    old_alerts = util_load_json("test_data/SekoiaXDR_get_alerts_old_time.json")
    new_alerts = util_load_json("test_data/SekoiaXDR_get_alerts_new_time.json")

    requests_mock.get(
        MOCK_URL + "/v1/sic/alerts",
        [
            {"json": old_alerts},
            {"json": new_alerts},
        ],
    )

    # First fetch
    last_run_1 = {"last_fetch": 1714036855, "processed_ids": []}
    next_run_1, _ = SekoiaXDR.fetch_incidents(
        client=client,
        max_results=100,
        last_run=last_run_1,
        first_fetch_time=None,
        alert_status=None,
        alert_urgency=None,
        alert_type=None,
        fetch_mode=None,
        mirror_direction=None,
        fetch_with_assets=None,
        fetch_with_kill_chain=None,
    )

    # Second fetch with new timestamp
    last_run_2 = {
        "last_fetch": next_run_1["last_fetch"],
        "processed_ids": next_run_1.get("processed_ids", []),
    }
    next_run_2, _ = SekoiaXDR.fetch_incidents(
        client=client,
        max_results=100,
        last_run=last_run_2,
        first_fetch_time=None,
        alert_status=None,
        alert_urgency=None,
        alert_type=None,
        fetch_mode=None,
        mirror_direction=None,
        fetch_with_assets=None,
        fetch_with_kill_chain=None,
    )

    processed_ids_1 = next_run_1.get("processed_ids", [])
    processed_ids_2 = next_run_2.get("processed_ids", [])
    assert isinstance(processed_ids_1, list)
    assert isinstance(processed_ids_2, list)
    assert processed_ids_2 != processed_ids_1


def test_fetch_incidents_accumulate_processed_ids_same_timestamp(client, requests_mock):
    """Test that processed_ids accumulates for alerts with the same timestamp"""
    mock_response = util_load_json("test_data/SekoiaXDR_get_alerts_same_time.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=mock_response)

    last_run = {"last_fetch": 1714036855, "processed_ids": []}
    next_run, incidents = SekoiaXDR.fetch_incidents(
        client=client,
        max_results=100,
        last_run=last_run,
        first_fetch_time=None,
        alert_status=None,
        alert_urgency=None,
        alert_type=None,
        fetch_mode=None,
        mirror_direction=None,
        fetch_with_assets=None,
        fetch_with_kill_chain=None,
    )

    # Both alerts have the same timestamp, so both should be in processed_ids
    processed_ids = next_run.get("processed_ids", [])
    assert isinstance(processed_ids, list), f"Expected list, got {type(processed_ids)}"
    assert len(processed_ids) == 2, f"Expected 2 processed IDs, got {len(processed_ids)}"
    assert len(incidents) == 2


""" TEST APPLY_TIME_BUFFER FUNCTION """


def test_apply_time_buffer_positive_delta():
    """Test apply_time_buffer with positive delta (future)"""
    iso_time = "2024-04-25T10:00:00Z"
    result = SekoiaXDR.apply_time_buffer(iso_time, 5)  # Add 5 minutes

    # Result should be 5 minutes later
    assert "10:05:00" in result


def test_apply_time_buffer_negative_delta():
    """Test apply_time_buffer with negative delta (past)"""
    iso_time = "2024-04-25T10:00:00Z"
    result = SekoiaXDR.apply_time_buffer(iso_time, -5)  # Subtract 5 minutes

    # Result should be 5 minutes earlier
    assert "09:55:00" in result


def test_apply_time_buffer_with_offset():
    """Test apply_time_buffer with timezone offset"""
    iso_time = "2024-04-25T10:00:00+02:00"
    result = SekoiaXDR.apply_time_buffer(iso_time, 1)

    # Should handle offset correctly
    assert "10:01:00" in result


def test_apply_time_buffer_preserves_format():
    """Test apply_time_buffer preserves ISO format"""
    iso_time = "2024-04-25T10:00:00Z"
    result = SekoiaXDR.apply_time_buffer(iso_time, 30)

    # Should return valid ISO format ending with Z
    assert result.endswith("Z")
    assert "T" in result


def test_apply_time_buffer_invalid_format():
    """Test apply_time_buffer with invalid format - should return original"""
    invalid_time = "invalid-time-format"
    result = SekoiaXDR.apply_time_buffer(invalid_time, 5)

    # Should return the original string if parsing fails
    assert result == invalid_time


""" TEST HANDLE_ALERT_EVENTS_QUERY WITH BUFFERING """


def test_handle_alert_events_query_with_buffer(client, requests_mock):
    """Test handle_alert_events_query applies time buffer correctly"""
    mock_response_query = util_load_json("test_data/SekoiaXDR_query_events.json")
    mock_response_status = util_load_json("test_data/SekoiaXDR_query_events_status.json")
    mock_response_retrieve = util_load_json("test_data/SekoiaXDR_retrieve_events.json")

    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=mock_response_query)
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=mock_response_status,
    )
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f/events",
        json=mock_response_retrieve,
    )

    alert = util_load_json("test_data/SekoiaXDR_get_alert.json")

    result_alert, is_ready = SekoiaXDR.handle_alert_events_query(
        client=client,
        alert=alert,
        earliest_time="2024-04-25T10:00:00Z",
        latest_time="2024-04-25T15:00:00Z",
        events_term="test_term",
    )

    # Should have successfully retrieved events
    assert "events" in result_alert
    assert is_ready is True


def test_handle_alert_events_query_pending_status(client, requests_mock):
    """Test handle_alert_events_query when job is still pending"""
    mock_response_query = util_load_json("test_data/SekoiaXDR_query_events.json")
    mock_response_status_pending = util_load_json("test_data/SekoiaXDR_query_events_status_in_progress.json")

    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=mock_response_query)
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=mock_response_status_pending,
    )

    alert = util_load_json("test_data/SekoiaXDR_get_alert.json")

    result_alert, is_ready = SekoiaXDR.handle_alert_events_query(
        client=client,
        alert=alert,
        earliest_time="2024-04-25T10:00:00Z",
        latest_time="2024-04-25T15:00:00Z",
        events_term="test_term",
    )

    assert "job_uuid" in result_alert
    assert result_alert["job_uuid"] == "df904d2e-2c57-488f"
    assert "events" not in result_alert
    assert is_ready is False


""" TEST MIRRORING WITH CACHE """


def test_get_remote_data_with_cached_alert(client, requests_mock, context_store):
    """Test get_remote_data when alert is in cache waiting for events"""
    alert_cached = util_load_json("test_data/SekoiaXDR_get_alert.json")
    alert_cached["job_uuid"] = "df904d2e-2c57-488f"

    mock_response_status = util_load_json("test_data/SekoiaXDR_query_events_status.json")
    mock_response_retrieve = util_load_json("test_data/SekoiaXDR_retrieve_events.json")

    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=mock_response_status,
    )
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f/events",
        json=mock_response_retrieve,
    )

    # The alert is in the cache, waiting for its events
    context_store.context = {"mirroring_cache": [{"alert": alert_cached, "entries": []}]}

    args = {"lastUpdate": "2023-06-28T13:21:45", "id": "ALL1A4SKUiU2"}

    result = SekoiaXDR.get_remote_data_command(
        client=client,
        args=args,
        close_incident=False,
        close_note="Closed by Sekoia",
        mirror_events=True,
        mirror_kill_chain=False,
        reopen_incident=False,
    )

    # Should return the alert with events and remove it from the cache
    assert result is not None
    assert "events" in result.mirrored_object
    assert context_store.context["mirroring_cache"] == []


def test_get_remote_data_cached_alert_job_gone_persists_new_job(client, requests_mock, context_store):
    """A 410 Gone on a cached events job must recreate the job and persist it, so the expired job is not polled forever."""
    alert_cached = util_load_json("test_data/SekoiaXDR_get_alert.json")
    alert_cached["job_uuid"] = "expired-job"
    context_store.context = {"mirroring_cache": [{"alert": alert_cached, "entries": []}]}

    requests_mock.get(MOCK_URL + "/v1/sic/conf/events/search/jobs/expired-job", status_code=410, json={})
    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=util_load_json("test_data/SekoiaXDR_query_events.json"))
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=util_load_json("test_data/SekoiaXDR_query_events_status_in_progress.json"),
    )

    result = SekoiaXDR.get_remote_data_command(
        client=client,
        args={"lastUpdate": "2023-06-28T13:21:45", "id": "ALL1A4SKUiU2"},
        close_incident=False,
        close_note="",
        mirror_events=True,
        mirror_kill_chain=False,
        reopen_incident=False,
    )

    assert result is None
    assert context_store.version == 1
    assert len(context_store.context["mirroring_cache"]) == 1
    persisted_alert = context_store.context["mirroring_cache"][0]["alert"]
    assert persisted_alert["job_uuid"] == "df904d2e-2c57-488f"
    assert persisted_alert["events_job_attempts"] == 1


def test_is_events_job_done(client, requests_mock):
    """Status 2 is done, 0/1 are still running and 3 (canceled) raises."""
    url = MOCK_URL + "/v1/sic/conf/events/search/jobs/job"
    for job_status, expected in ((0, False), (1, False), (2, True)):
        requests_mock.get(url, json={"status": job_status})
        assert SekoiaXDR.is_events_job_done(client, "job") is expected

    requests_mock.get(url, json={"status": 3})
    with pytest.raises(DemistoException, match="canceled"):
        SekoiaXDR.is_events_job_done(client, "job")


def test_get_remote_data_cached_alert_job_canceled_recreates_job(client, requests_mock, context_store):
    """A canceled cached events job must be recreated instead of being polled forever."""
    alert_cached = util_load_json("test_data/SekoiaXDR_get_alert.json")
    alert_cached["job_uuid"] = "canceled-job"
    context_store.context = {"mirroring_cache": [{"alert": alert_cached, "entries": []}]}

    requests_mock.get(MOCK_URL + "/v1/sic/conf/events/search/jobs/canceled-job", json={"status": 3})
    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=util_load_json("test_data/SekoiaXDR_query_events.json"))
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=util_load_json("test_data/SekoiaXDR_query_events_status_in_progress.json"),
    )

    result = SekoiaXDR.get_remote_data_command(
        client=client,
        args={"lastUpdate": "2023-06-28T13:21:45", "id": "ALL1A4SKUiU2"},
        close_incident=False,
        close_note="",
        mirror_events=True,
        mirror_kill_chain=False,
        reopen_incident=False,
    )

    assert result is None
    persisted_alert = context_store.context["mirroring_cache"][0]["alert"]
    assert persisted_alert["job_uuid"] == "df904d2e-2c57-488f"
    assert persisted_alert["events_job_attempts"] == 1


def test_get_remote_data_cached_alert_job_gone_max_attempts(client, requests_mock, context_store):
    """After MAX_EVENTS_JOB_ATTEMPTS, the alert is mirrored without events and removed from the cache."""
    alert_cached = util_load_json("test_data/SekoiaXDR_get_alert.json")
    alert_cached["job_uuid"] = "expired-job"
    alert_cached["events_job_attempts"] = SekoiaXDR.MAX_EVENTS_JOB_ATTEMPTS
    context_store.context = {"mirroring_cache": [{"alert": alert_cached, "entries": []}]}
    create_job = requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json={})
    requests_mock.get(MOCK_URL + "/v1/sic/conf/events/search/jobs/expired-job", status_code=410, json={})

    result = SekoiaXDR.get_remote_data_command(
        client=client,
        args={"lastUpdate": "2023-06-28T13:21:45", "id": "ALL1A4SKUiU2"},
        close_incident=False,
        close_note="",
        mirror_events=True,
        mirror_kill_chain=False,
        reopen_incident=False,
    )

    assert result is not None
    assert "job_uuid" not in result.mirrored_object
    assert "events_job_attempts" not in result.mirrored_object
    assert context_store.context["mirroring_cache"] == []
    assert not create_job.called


def test_fetch_incidents_cached_job_gone_ready_on_recreate(client, requests_mock, context_store):
    """A cached fetch incident whose job is gone is emitted once a recreated job returns its events."""
    alert_cached = util_load_json("test_data/SekoiaXDR_get_alert.json")
    alert_cached["job_uuid"] = "expired-job"

    requests_mock.get(MOCK_URL + "/v1/sic/conf/events/search/jobs/expired-job", status_code=410, json={})
    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=util_load_json("test_data/SekoiaXDR_query_events.json"))
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f",
        json=util_load_json("test_data/SekoiaXDR_query_events_status.json"),
    )
    requests_mock.get(
        MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f/events",
        json=util_load_json("test_data/SekoiaXDR_retrieve_events.json"),
    )
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json={"items": [], "total": 0})

    next_run, incidents = SekoiaXDR.fetch_incidents(
        client=client,
        max_results=10,
        last_run={"last_fetch": 1714036855, "fetch_cache": [{"name": "cached", "rawJSON": alert_cached}]},
        first_fetch_time=None,
        alert_status=None,
        alert_urgency=None,
        alert_type=None,
        fetch_mode="Fetch With All Events",
        mirror_direction="None",
        fetch_with_assets=False,
        fetch_with_kill_chain=False,
    )

    assert len(incidents) == 1
    raw_json = json.loads(incidents[0]["rawJSON"])
    assert "events" in raw_json
    assert "job_uuid" not in raw_json
    assert "events_job_attempts" not in raw_json
    assert next_run["fetch_cache"] == []
    assert context_store.version == 0


def test_get_remote_data_close_incident_when_closed(client, requests_mock, mocker):
    """Test get_remote_data closes XSOAR incident when Sekoia alert is closed"""
    alert = util_load_json("test_data/SekoiaXDR_get_alert.json")
    alert["status"]["name"] = "Closed"  # Set status to Closed

    requests_mock.get(MOCK_URL + "/v1/sic/alerts/ALL1A4SKUiU2", json=alert)

    # Mock investigation as OPEN
    investigation = {
        "id": "5721bf3c-f9ef-4b9e-8942-712ac829e0b7",
        "status": 0,  # 0 = Open, 1 = Closed
    }
    mocker.patch.object(demisto, "investigation", return_value=investigation)

    args = {"lastUpdate": "2023-06-28T13:21:45", "id": "ALL1A4SKUiU2"}

    result = SekoiaXDR.get_remote_data_command(
        client=client,
        args=args,
        close_incident=True,  # ← Should close the incident
        close_note="Closed by Sekoia",
        mirror_events=False,
        mirror_kill_chain=False,
        reopen_incident=False,
    )

    # Should have entries requesting to close the incident
    assert len(result.entries) > 0
    assert result.entries[0]["Contents"]["dbotIncidentClose"] is True


def test_get_remote_data_reopen_incident_when_reopened(client, requests_mock, mocker):
    """Test get_remote_data reopens XSOAR incident when Sekoia alert is reopened"""
    alert = util_load_json("test_data/SekoiaXDR_get_alert.json")
    alert["status"]["name"] = "Ongoing"  # Set status to Ongoing (reopened)

    requests_mock.get(MOCK_URL + "/v1/sic/alerts/ALL1A4SKUiU2", json=alert)

    # Mock investigation as CLOSED
    investigation = {
        "id": "5721bf3c-f9ef-4b9e-8942-712ac829e0b7",
        "status": 1,  # 1 = Closed
    }
    mocker.patch.object(demisto, "investigation", return_value=investigation)

    args = {"lastUpdate": "2023-06-28T13:21:45", "id": "ALL1A4SKUiU2"}

    result = SekoiaXDR.get_remote_data_command(
        client=client,
        args=args,
        close_incident=False,
        close_note="",
        mirror_events=False,
        mirror_kill_chain=False,
        reopen_incident=True,  # ← Should reopen the incident
    )

    # Should have entries requesting to reopen the incident
    assert len(result.entries) > 0
    assert result.entries[0]["Contents"]["dbotIncidentReopen"] is True


def test_get_modified_remote_data_includes_cached(client, requests_mock, mocker):
    """Test get_modified_remote_data includes cached mirroring alerts"""
    mock_response = util_load_json("test_data/SekoiaXDR_get_alerts.json")
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=mock_response)

    # Mock cache with a mirroring alert
    cached_alert_id = "CACHED_ALERT_ID"
    cache = {
        "mirroring_cache": [
            {
                "alert": {"short_id": cached_alert_id},
                "entries": [],
            }
        ]
    }
    mocker.patch.object(SekoiaXDR, "get_integration_context", return_value=cache)

    args = {"lastUpdate": "2023-06-28T13:21:45"}

    result = SekoiaXDR.get_modified_remote_data_command(client, args)

    # Should include the cached alert ID
    assert cached_alert_id in result.modified_incident_ids
    # Should also include the ones from API response
    assert len(result.modified_incident_ids) >= 3  # 1 cached + 2 from API


def test_http_request_applies_retry_defaults(client, mocker):
    """The Client should inject retry defaults into every _http_request call."""
    super_request = mocker.patch.object(SekoiaXDR.BaseClient, "_http_request", return_value={})

    client.get_alert(alert_uuid="ALERT-ID")

    _, kwargs = super_request.call_args
    assert kwargs["retries"] == SekoiaXDR.API_RETRIES
    assert kwargs["status_list_to_retry"] == SekoiaXDR.API_STATUS_LIST_TO_RETRY
    assert kwargs["backoff_factor"] == SekoiaXDR.API_BACKOFF_FACTOR


def test_http_request_preserves_explicit_retry_args(client, mocker):
    """Explicit retry arguments passed by a caller must take precedence over defaults."""
    super_request = mocker.patch.object(SekoiaXDR.BaseClient, "_http_request", return_value="ok")

    client._http_request(method="GET", url_suffix="/v1/auth/validate", retries=0)

    _, kwargs = super_request.call_args
    assert kwargs["retries"] == 0
    assert kwargs["status_list_to_retry"] == SekoiaXDR.API_STATUS_LIST_TO_RETRY
    assert kwargs["backoff_factor"] == SekoiaXDR.API_BACKOFF_FACTOR


def test_trigger_query_execution_command(client, requests_mock):
    mock_response = {"task_id": "11111111-1111-1111-1111-111111111111", "uuid": "22222222-2222-2222-2222-222222222222"}
    requests_mock.post(MOCK_URL + "/v1/notebooks/queries/runs", json=mock_response)

    args = {"query_definition": json.dumps({"ql_query": "events\n| limit 10"})}
    result = SekoiaXDR.trigger_query_execution_command(client=client, args=args)

    assert result.outputs == mock_response


def test_get_query_run_command(client, requests_mock):
    query_run_uuid = "22222222-2222-2222-2222-222222222222"

    requests_mock.get(MOCK_URL + f"/v1/notebooks/queries/runs/{query_run_uuid}", json={"status": "finished"})

    args = {"query_run_uuid": query_run_uuid}
    result = SekoiaXDR.get_query_run_command(client=client, args=args)

    assert result.outputs["status"] == "finished"


def test_download_query_result_command(client, requests_mock):
    query_run_uuid = "22222222-2222-2222-2222-222222222222"

    mock_response = "Header\nresult"
    requests_mock.get(MOCK_URL + f"/v1/notebooks/queries/runs/{query_run_uuid}/download", text=mock_response)

    args = {"query_run_uuid": query_run_uuid, "result_format": "csv"}
    result = SekoiaXDR.download_query_result_command(client=client, args=args)

    assert result["File"] == "result.csv"


def test_run_query_command(client, requests_mock):
    args = {"query_definition": json.dumps({"ql_query": "events\n| limit 10"}), "result_format": "csv"}
    query_run_uuid = "22222222-2222-2222-2222-222222222222"
    mock_response_1 = {"task_id": "11111111-1111-1111-1111-111111111111", "uuid": query_run_uuid}
    requests_mock.post(MOCK_URL + "/v1/notebooks/queries/runs", json=mock_response_1)
    requests_mock.get(MOCK_URL + f"/v1/notebooks/queries/runs/{query_run_uuid}", json={"status": "finished"})
    requests_mock.get(MOCK_URL + f"/v1/notebooks/queries/runs/{query_run_uuid}/download", text="Header\nresult")

    result = SekoiaXDR.run_query_command(args=args, client=client)
    assert result["File"] == "result.csv"


""" TEST FETCH CACHE IN LAST_RUN AND VERSIONED INTEGRATION CONTEXT """

EVENTS_JOB_URL = MOCK_URL + "/v1/sic/conf/events/search/jobs/df904d2e-2c57-488f"


def _fetch_with_all_events(client, last_run: dict) -> tuple[dict, list]:
    return SekoiaXDR.fetch_incidents(client, 100, last_run, None, None, None, None, "Fetch With All Events", None, None, None)


def _mock_events_job(requests_mock, done: bool) -> None:
    requests_mock.post(MOCK_URL + "/v1/sic/conf/events/search/jobs", json=util_load_json("test_data/SekoiaXDR_query_events.json"))
    status_file = "SekoiaXDR_query_events_status.json" if done else "SekoiaXDR_query_events_status_in_progress.json"
    requests_mock.get(EVENTS_JOB_URL, json=util_load_json(f"test_data/{status_file}"))
    requests_mock.get(EVENTS_JOB_URL + "/events", json=util_load_json("test_data/SekoiaXDR_retrieve_events.json"))


def test_fetch_incidents_pending_events_kept_in_last_run(client, requests_mock, context_store):
    """Alerts whose events are not ready are kept in last_run, not in the (shared) integration context."""
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=util_load_json("test_data/SekoiaXDR_get_alerts.json"))
    _mock_events_job(requests_mock, done=False)

    next_run, incidents = _fetch_with_all_events(client, {"last_fetch": 1574065501})

    assert incidents == []
    assert next_run["last_fetch"] == 1574343161
    assert [incident["rawJSON"]["short_id"] for incident in next_run["fetch_cache"]] == ["ALL1A4SKUUUU", "ALN1JwGVLxxx"]
    assert context_store.version == 0  # the integration context is not written by fetch-incidents anymore


def test_fetch_incidents_pending_survives_concurrent_mirroring_write(client, requests_mock, context_store):
    """Regression (SekoiaLab/integration#2368): pending alerts must not be lost when a concurrent mirroring
    execution rewrites the integration context while the fetch cursor already moved past them."""
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json=util_load_json("test_data/SekoiaXDR_get_alerts.json"))
    _mock_events_job(requests_mock, done=False)
    stale_context_read_by_mirroring = context_store.get()

    next_run, incidents = _fetch_with_all_events(client, {"last_fetch": 1574065501})
    assert incidents == []

    # A get-remote-data execution that read the context before the fetch writes it back afterwards
    context_store.set(stale_context_read_by_mirroring)

    # Next fetch: the events jobs are done and the alerts are not listed anymore (cursor already past them)
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json={"items": [], "total": 0})
    _mock_events_job(requests_mock, done=True)
    next_run, incidents = _fetch_with_all_events(client, next_run)

    assert sorted(json.loads(incident["rawJSON"])["short_id"] for incident in incidents) == ["ALL1A4SKUUUU", "ALN1JwGVLxxx"]
    assert all("events" in json.loads(incident["rawJSON"]) for incident in incidents)
    assert next_run["fetch_cache"] == []
    assert next_run["last_fetch"] == 1574343161


def test_fetch_incidents_failure_keeps_ready_pending_incidents_retryable(client, requests_mock, context_store):
    """If the fetch fails after a pending incident became ready, last_run is not saved and the incident is
    emitted exactly once by the next successful fetch."""
    alert = util_load_json("test_data/SekoiaXDR_get_alert.json")
    alert["job_uuid"] = "df904d2e-2c57-488f"
    last_run = {"last_fetch": 1714036855, "processed_ids": [], "fetch_cache": [{"name": "cached", "rawJSON": alert}]}
    _mock_events_job(requests_mock, done=True)

    requests_mock.get(MOCK_URL + "/v1/sic/alerts", status_code=400, json={"message": "boom"})
    with pytest.raises(Exception):
        _fetch_with_all_events(client, copy.deepcopy(last_run))

    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json={"items": [], "total": 0})
    next_run, incidents = _fetch_with_all_events(client, copy.deepcopy(last_run))

    assert [json.loads(incident["rawJSON"])["short_id"] for incident in incidents] == ["ALL1A4SKUiU2"]
    assert next_run["fetch_cache"] == []


def test_fetch_incidents_migrates_legacy_integration_context_cache(client, requests_mock, context_store):
    """Pending incidents stored in the integration context by versions <= 1.2.2 are moved to last_run once,
    deduplicated on the alert short ID, without touching the mirroring cache."""
    legacy_alert = util_load_json("test_data/SekoiaXDR_get_alert.json")
    legacy_alert["job_uuid"] = "df904d2e-2c57-488f"
    duplicated_alert = {"short_id": "ALDUPLICATE", "job_uuid": "df904d2e-2c57-488f"}
    mirroring_cache = [{"alert": {"short_id": "ALMIRROR"}, "entries": []}]
    context_store.context = {
        "fetch_cache": [{"name": "legacy", "rawJSON": legacy_alert}, {"name": "dup", "rawJSON": dict(duplicated_alert)}],
        "mirroring_cache": mirroring_cache,
    }
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json={"items": [], "total": 0})
    _mock_events_job(requests_mock, done=False)

    last_run = {"last_fetch": 1714036855, "fetch_cache": [{"name": "dup", "rawJSON": dict(duplicated_alert)}]}
    next_run, incidents = _fetch_with_all_events(client, last_run)

    assert incidents == []
    assert [incident["rawJSON"]["short_id"] for incident in next_run["fetch_cache"]] == ["ALDUPLICATE", "ALL1A4SKUiU2"]
    assert context_store.context == {"mirroring_cache": mirroring_cache}


def test_update_integration_context_key_retries_on_concurrent_write(context_store):
    """A write rejected because another execution updated the context is retried on fresh data,
    so the other execution's keys are preserved."""
    context_store.context = {"mirroring_cache": [], "other": "initial"}
    original_get = context_store.get_with_version
    calls = {"count": 0}

    def get_then_concurrent_write(*args, **kwargs):
        result = original_get()
        calls["count"] += 1
        if calls["count"] == 1:
            context_store.set({**context_store.context, "other": "written concurrently"})
        return result

    SekoiaXDR.get_integration_context_with_version.side_effect = get_then_concurrent_write

    SekoiaXDR.update_integration_context_key("mirroring_cache", lambda cache: (cache or []) + [{"alert": {"short_id": "A"}}])

    assert calls["count"] == 2
    assert context_store.context == {"mirroring_cache": [{"alert": {"short_id": "A"}}], "other": "written concurrently"}


def test_update_integration_context_key_gives_up_after_max_attempts(context_store):
    context_store.get_with_version = lambda *args, **kwargs: (context_store.get(), -42)  # always stale
    SekoiaXDR.get_integration_context_with_version.side_effect = context_store.get_with_version

    with pytest.raises(DemistoException, match="after"):
        SekoiaXDR.update_integration_context_key("mirroring_cache", lambda cache: [])


def test_upsert_mirroring_cache_replaces_same_alert(context_store):
    """Caching an alert already in the mirroring cache replaces it instead of adding a duplicate."""
    context_store.context = {
        "mirroring_cache": [
            {"alert": {"short_id": "A", "job_uuid": "old"}, "entries": []},
            {"alert": {"short_id": "B", "job_uuid": "b"}, "entries": []},
        ]
    }

    SekoiaXDR.upsert_mirroring_cache({"alert": {"short_id": "A", "job_uuid": "new"}, "entries": []})

    assert context_store.context["mirroring_cache"] == [
        {"alert": {"short_id": "B", "job_uuid": "b"}, "entries": []},
        {"alert": {"short_id": "A", "job_uuid": "new"}, "entries": []},
    ]


SOL_RESULTS_URL = MOCK_URL + "/v1/notebooks/sol_detection/ALL1A4SKUiU2/results"
NO_SOL_RESULTS = {"total": 0, "fields": [], "items": [], "all_results_deleted": False}
EXPIRED_SOL_RESULTS = {**NO_SOL_RESULTS, "all_results_deleted": True}


def get_sol_alert() -> dict:
    alert = util_load_json("test_data/SekoiaXDR_get_alert.json")
    return {**alert, "detection_type": "SOL"}


def mock_events_search(requests_mock) -> None:
    job_url = MOCK_URL + "/v1/sic/conf/events/search/jobs"
    requests_mock.post(job_url, json=util_load_json("test_data/SekoiaXDR_query_events.json"))
    requests_mock.get(f"{job_url}/df904d2e-2c57-488f", json=util_load_json("test_data/SekoiaXDR_query_events_status.json"))
    requests_mock.get(f"{job_url}/df904d2e-2c57-488f/events", json=util_load_json("test_data/SekoiaXDR_retrieve_events.json"))


def fetch_sol_alerts(client, last_run: dict, fetch_mode: str = "Fetch With All Events") -> tuple[dict, list]:
    return SekoiaXDR.fetch_incidents(
        client=client,
        max_results=10,
        last_run=last_run,
        first_fetch_time=None,
        alert_status=None,
        alert_urgency=None,
        alert_type=None,
        fetch_mode=fetch_mode,
        mirror_direction="Incoming",
        fetch_with_assets=False,
        fetch_with_kill_chain=False,
        sol_results_limit=50,
    )


def mirror_sol_alert(client, mocker, mirror_events: bool = True):
    mocker.patch.object(demisto, "investigation", return_value={"id": "1", "status": 0})
    return SekoiaXDR.get_remote_data_command(
        client=client,
        args={"lastUpdate": "2023-06-28T13:21:45", "id": "ALL1A4SKUiU2"},
        close_incident=False,
        close_note="",
        mirror_events=mirror_events,
        mirror_kill_chain=False,
        reopen_incident=False,
        sol_results_limit=50,
    )


@pytest.mark.parametrize(
    "alert, expected",
    [
        ({"detection_type": "SOL"}, True),
        ({"detection_type": "sol", "rule": None}, True),
        ({"detection_type": None, "rule": {"type": "SOL"}}, True),
        ({"detection_type": "Sigma", "rule": {"type": "correlation"}}, False),
        ({}, False),
    ],
)
def test_is_sol_alert(alert, expected):
    assert SekoiaXDR.is_sol_alert(alert) is expected


@pytest.mark.parametrize("limit, expected", [(None, 100), ("", 100), ("0", 1), ("250", 250), ("5000", 1000)])
def test_get_sol_results_limit(limit, expected):
    assert SekoiaXDR.get_sol_results_limit(limit) == expected


def test_fetch_incidents_with_sol_results(client, requests_mock, context_store):
    """The results of a SOL alert are added to the incident next to its events."""
    alert = get_sol_alert()
    mock_events_search(requests_mock)
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json={"items": [alert], "total": 1})
    results = requests_mock.get(SOL_RESULTS_URL, json=util_load_json("test_data/SekoiaXDR_get_alert_sol_results.json"))

    next_run, incidents = fetch_sol_alerts(client, {"last_fetch": alert["created_at"] - 1})

    raw_alert = json.loads(incidents[0]["rawJSON"])
    assert raw_alert["sol_results"]["total"] == 250
    assert raw_alert["sol_results"]["items"][0] == {"event_action": "login", "source_ip": "192.0.2.1"}
    assert "events" in raw_alert
    assert next_run["fetch_cache"] == []
    assert results.last_request.qs == {"limit": ["50"], "offset": ["0"]}


@pytest.mark.parametrize("detection_type, fetch_mode", [("Sigma", "Fetch With All Events"), ("SOL", "Fetch Without Events")])
def test_fetch_incidents_sol_results_not_requested(client, requests_mock, context_store, detection_type, fetch_mode):
    """Other alerts, and fetches without events, never call the SOL results endpoint."""
    alert = {**get_sol_alert(), "detection_type": detection_type}
    mock_events_search(requests_mock)
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json={"items": [alert], "total": 1})
    results = requests_mock.get(SOL_RESULTS_URL, json=NO_SOL_RESULTS)

    _, incidents = fetch_sol_alerts(client, {"last_fetch": alert["created_at"] - 1}, fetch_mode)

    assert len(incidents) == 1
    assert not results.called


def test_fetch_incidents_waits_for_sol_results(client, requests_mock, context_store):
    """An alert whose results are not linked yet is created, once, by the first fetch that finds them."""
    alert = get_sol_alert()
    mock_events_search(requests_mock)
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json={"items": [alert], "total": 1})
    requests_mock.get(
        SOL_RESULTS_URL, [{"json": NO_SOL_RESULTS}, {"json": util_load_json("test_data/SekoiaXDR_get_alert_sol_results.json")}]
    )

    next_run, incidents = fetch_sol_alerts(client, {"last_fetch": alert["created_at"] - 1})
    assert incidents == []
    assert len(next_run["fetch_cache"]) == 1

    next_run, incidents = fetch_sol_alerts(client, json.loads(json.dumps(next_run)))
    raw_alert = json.loads(incidents[0]["rawJSON"])
    assert len(incidents) == 1
    assert len(raw_alert["sol_results"]["items"]) == 2
    assert "events" in raw_alert
    assert SekoiaXDR.SOL_RESULTS_ATTEMPTS_KEY not in raw_alert
    assert next_run["fetch_cache"] == []


def test_fetch_incidents_gives_up_waiting_for_sol_results(client, requests_mock, context_store):
    """The incident is created without its results after MAX_SOL_RESULTS_ATTEMPTS fetches."""
    alert = get_sol_alert()
    mock_events_search(requests_mock)
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json={"items": [alert], "total": 1})
    results = requests_mock.get(SOL_RESULTS_URL, json=NO_SOL_RESULTS)

    run = {"last_fetch": alert["created_at"] - 1}
    for _ in range(SekoiaXDR.MAX_SOL_RESULTS_ATTEMPTS - 1):
        run, incidents = fetch_sol_alerts(client, run)
        assert incidents == []

    run, incidents = fetch_sol_alerts(client, run)
    assert len(incidents) == 1
    assert "sol_results" not in json.loads(incidents[0]["rawJSON"])
    assert run["fetch_cache"] == []
    assert results.call_count == SekoiaXDR.MAX_SOL_RESULTS_ATTEMPTS


@pytest.mark.parametrize("response", [{"status_code": 403, "json": {}}, {"json": EXPIRED_SOL_RESULTS}])
def test_fetch_incidents_sol_results_unavailable(client, requests_mock, mocker, context_store, response):
    """An API error or expired results do not delay the incident."""
    mocker.patch.object(demisto, "error")
    alert = get_sol_alert()
    mock_events_search(requests_mock)
    requests_mock.get(MOCK_URL + "/v1/sic/alerts", json={"items": [alert], "total": 1})
    requests_mock.get(SOL_RESULTS_URL, **response)

    next_run, incidents = fetch_sol_alerts(client, {"last_fetch": alert["created_at"] - 1})

    assert len(incidents) == 1
    assert next_run["fetch_cache"] == []


def test_get_remote_data_with_sol_results(client, requests_mock, mocker, context_store):
    """The latest SOL results are mirrored."""
    mock_events_search(requests_mock)
    requests_mock.get(MOCK_URL + "/v1/sic/alerts/ALL1A4SKUiU2", json=get_sol_alert())
    requests_mock.get(SOL_RESULTS_URL, json=util_load_json("test_data/SekoiaXDR_get_alert_sol_results.json"))

    assert len(mirror_sol_alert(client, mocker).mirrored_object["sol_results"]["items"]) == 2


@pytest.mark.parametrize("response", [{"status_code": 403, "json": {}}, {"json": EXPIRED_SOL_RESULTS}, {"json": NO_SOL_RESULTS}])
def test_get_remote_data_without_sol_results_keeps_stored_ones(client, requests_mock, mocker, context_store, response):
    """Without rows to mirror, the alert is mirrored without "sol_results", to keep those stored in the incident."""
    mocker.patch.object(demisto, "error")
    mock_events_search(requests_mock)
    requests_mock.get(MOCK_URL + "/v1/sic/alerts/ALL1A4SKUiU2", json=get_sol_alert())
    requests_mock.get(SOL_RESULTS_URL, **response)

    mirrored_alert = mirror_sol_alert(client, mocker).mirrored_object

    assert mirrored_alert["short_id"] == "ALL1A4SKUiU2"
    assert "sol_results" not in mirrored_alert


def test_get_remote_data_events_not_mirrored_skips_sol_results(client, requests_mock, mocker, context_store):
    requests_mock.get(MOCK_URL + "/v1/sic/alerts/ALL1A4SKUiU2", json=get_sol_alert())
    results = requests_mock.get(SOL_RESULTS_URL, json=NO_SOL_RESULTS)

    mirror_sol_alert(client, mocker, mirror_events=False)

    assert not results.called


def test_get_remote_data_cached_alert_with_sol_results(client, requests_mock, mocker, context_store):
    """A SOL alert that was waiting for its events is mirrored with its SOL results."""
    mock_events_search(requests_mock)
    alert = {**get_sol_alert(), "job_uuid": "df904d2e-2c57-488f"}
    context_store.context = {"mirroring_cache": [{"alert": alert, "entries": []}]}
    requests_mock.get(SOL_RESULTS_URL, json=util_load_json("test_data/SekoiaXDR_get_alert_sol_results.json"))

    mirrored_alert = mirror_sol_alert(client, mocker).mirrored_object

    assert "events" in mirrored_alert
    assert len(mirrored_alert["sol_results"]["items"]) == 2
    assert context_store.context["mirroring_cache"] == []


def test_get_alert_sol_results_command(client, requests_mock):
    results = requests_mock.get(SOL_RESULTS_URL, json=util_load_json("test_data/SekoiaXDR_get_alert_sol_results.json"))

    command_results = SekoiaXDR.get_alert_sol_results_command(client, {"id": "ALL1A4SKUiU2", "limit": "2", "offset": "10"})

    assert results.last_request.qs == {"limit": ["2"], "offset": ["10"]}
    assert command_results.outputs["alert_short_id"] == "ALL1A4SKUiU2"
    assert command_results.outputs["items"][1] == {"event_action": "logout", "source_ip": "192.0.2.2"}
    assert "rows 11 to 12 of 250" in command_results.readable_output


@pytest.mark.parametrize(
    "response, expected",
    [
        (NO_SOL_RESULTS, "No SOL results"),
        (EXPIRED_SOL_RESULTS, "have expired"),
        ({**NO_SOL_RESULTS, "total": 3}, "No more SOL results"),
    ],
)
def test_get_alert_sol_results_command_no_rows(client, requests_mock, response, expected):
    requests_mock.get(SOL_RESULTS_URL, json=response)
    assert expected in SekoiaXDR.get_alert_sol_results_command(client, {"id": "ALL1A4SKUiU2"}).readable_output


@pytest.mark.parametrize("args", [{"limit": "0"}, {"limit": "1001"}, {"offset": "-1"}])
def test_get_alert_sol_results_command_invalid_pagination(client, args):
    with pytest.raises(DemistoException, match="should be"):
        SekoiaXDR.get_alert_sol_results_command(client, {"id": "ALL1A4SKUiU2", **args})


ASSET_UUID = "015ea33b-a7a2-4e34-8d5c-3f1b7c2a9e10"
ASSETS_V2_URL = MOCK_URL + "/v2/asset-management/assets"
ASSET_V2_URL = f"{ASSETS_V2_URL}/{ASSET_UUID}"


def test_get_asset_v2(client, requests_mock):
    asset = util_load_json("test_data/SekoiaXDR_get_asset_v2.json")
    requests_mock.get(ASSET_V2_URL, json=asset)

    result = SekoiaXDR.get_asset_v2_command(client, {"asset_uuid": ASSET_UUID})

    assert result.outputs_prefix == "SekoiaXDR.AssetV2"
    assert result.outputs == asset
    assert "cortex_asset_test" in result.readable_output


def test_list_assets_v2_paginates(client, requests_mock):
    """More than 100 assets are requested page by page, up to the limit."""

    def answer(request, _):
        offset, limit = int(request.qs["offset"][0]), int(request.qs["limit"][0])
        return {"total": 300, "items": [{"uuid": str(n), "name": f"asset{n}"} for n in range(offset, offset + limit)]}

    assets = requests_mock.get(ASSETS_V2_URL, json=answer)

    result = SekoiaXDR.list_assets_v2_command(client, {"limit": "150", "type": "computer,person", "search": "asset"})

    assert [asset["uuid"] for asset in result.outputs] == [str(n) for n in range(150)]
    assert "150 of 300 assets found" in result.readable_output
    assert [(r.qs["limit"], r.qs["offset"]) for r in assets.request_history] == [(["100"], ["0"]), (["50"], ["100"])]
    assert assets.last_request.qs["type"] == ["host,account"]
    assert assets.last_request.qs["search"] == ["asset"]


def test_list_assets_v2_stops_on_last_page(client, requests_mock):
    assets = requests_mock.get(ASSETS_V2_URL, json={"total": 1, "items": [{"uuid": "1", "name": "asset"}]})
    result = SekoiaXDR.list_assets_v2_command(client, {})
    assert len(result.outputs) == 1
    assert assets.call_count == 1
    assert "type" not in assets.last_request.qs


def test_list_assets_v2_invalid_limit(client):
    with pytest.raises(DemistoException, match="limit should be"):
        SekoiaXDR.list_assets_v2_command(client, {"limit": "0"})


def test_add_attributes_asset_v2(client, requests_mock):
    """The value is sent as a JSON string, and the name is encoded in the URL."""
    request = requests_mock.post(f"{ASSET_V2_URL}/prop/site%2Froom%201", json=False)
    result = SekoiaXDR.add_attributes_asset_v2_command(
        client, {"asset_uuid": ASSET_UUID, "name": "site/room 1", "value": "Paris"}
    )
    assert request.last_request.json() == "Paris"
    assert "was set to: Paris" in result.readable_output


@pytest.mark.parametrize("removed, expected", [(True, "was removed"), (False, "nothing was removed")])
def test_remove_attribute_asset_v2(client, requests_mock, removed, expected):
    requests_mock.delete(f"{ASSET_V2_URL}/prop/location", json=removed)
    result = SekoiaXDR.remove_attribute_asset_v2_command(client, {"asset_uuid": ASSET_UUID, "name": "location"})
    assert expected in result.readable_output


@pytest.mark.parametrize("name, sent_name", [("ipv4", "ipv4"), ("ip-v4", "ipv4"), ("host", "hostname"), ("custom", "custom")])
@pytest.mark.parametrize(
    "command, action, changed, expected",
    [
        (SekoiaXDR.add_keys_asset_v2_command, "attach", True, "was added"),
        (SekoiaXDR.add_keys_asset_v2_command, "attach", False, "already has"),
        (SekoiaXDR.remove_key_asset_v2_command, "detach", True, "was removed"),
        (SekoiaXDR.remove_key_asset_v2_command, "detach", False, "nothing was removed"),
    ],
)
def test_change_key_asset_v2(client, requests_mock, name, sent_name, command, action, changed, expected):
    """The names of the keys in the API v1 are converted to the API v2."""
    request = requests_mock.post(f"{ASSET_V2_URL}/{action}", json=changed)
    result = command(client, {"asset_uuid": ASSET_UUID, "name": name, "value": "value1"})
    assert request.last_request.json() == {"atom_type": sent_name, "atom": "value1"}
    assert expected in result.readable_output
