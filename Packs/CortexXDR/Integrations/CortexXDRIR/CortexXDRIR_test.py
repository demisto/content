import copy
import json
from unittest.mock import MagicMock, patch

import demistomock as demisto
import pytest
from CommonServerPython import CommandResults, DemistoException, urljoin
from CoreIRApiModule import XDR_RESOLVED_STATUS_TO_XSOAR, XSOAR_RESOLVED_STATUS_TO_XDR
from CortexXDRIR import XDR_OPEN_STATUS_TO_XSOAR, XDR_TO_XSOAR, XSOAR_TO_XDR, get_xsoar_close_reasons
from freezegun import freeze_time

XDR_URL = "https://api.xdrurl.com"

""" HELPER FUNCTIONS """


def load_test_data(json_path):
    with open(json_path) as f:
        return json.load(f)


def get_incident_by_status(
    incident_id_list=None,
    lte_modification_time=None,
    gte_modification_time=None,
    lte_creation_time=None,
    gte_creation_time=None,
    starred=None,
    starred_incidents_fetch_window=None,
    statuses=None,
    sort_by_modification_time=None,
    sort_by_creation_time=None,
    page_number=0,
    limit=100,
    gte_creation_time_milliseconds=0,
):
    """
    The function simulate the client.get_incidents method for the test_fetch_incidents_filtered_by_status
    and for the test_get_incident_list_by_status.
    The function got the status as a string, and return from the json file only the incidents
    that are in the given status.
    """
    incidents_list = load_test_data("./test_data/get_incidents_list.json")["reply"]["incidents"]
    return [incident for incident in incidents_list if incident["status"] in statuses]


def get_incident_extra_data_by_status(incident_id, alerts_limit):
    """
    The function simulate the client.get_incident_extra_data method for the test_fetch_incidents_filtered_by_status.
    The function got the incident_id, and return the json file by the incident id.
    """
    if incident_id == "1":
        incident_extra_data = load_test_data("./test_data/get_incident_extra_data.json")
    else:
        incident_extra_data = load_test_data("./test_data/get_incident_extra_data_new_status.json")
    return incident_extra_data["reply"]


""" TESTS FUNCTIONS """


@freeze_time("1993-06-17 11:00:00 GMT")
def test_fetch_incidents(requests_mock, mocker):
    from CortexXDRIR import Client, fetch_incidents, sort_all_list_incident_fields

    raw_incident = load_test_data("./test_data/get_multiple_incidents_extra_data.json").get("reply", {}).get("incidents")[0]
    modified_raw_incident = raw_incident["incident"]
    modified_raw_incident["alerts"] = raw_incident.get("alerts").get("data")
    modified_raw_incident["file_artifacts"] = raw_incident.get("file_artifacts").get("data")
    modified_raw_incident["network_artifacts"] = raw_incident.get("network_artifacts").get("data")
    modified_raw_incident["mirror_direction"] = "In"
    modified_raw_incident["mirror_instance"] = "MyInstance"
    modified_raw_incident["last_mirrored_in"] = 740314800000

    mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=[raw_incident])
    mocker.patch.object(demisto, "params", return_value={"exclude_fields": False, "mirror_direction": "Incoming"})

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)

    modified_raw_incident.get("alerts")[0]["host_ip_list"] = modified_raw_incident.get("alerts")[0].get("host_ip").split(",")
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    next_run, incidents = fetch_incidents(client, "3 month", "MyInstance", exclude_artifacts=False, last_run={})
    sort_all_list_incident_fields(modified_raw_incident)
    assert len(incidents) == 1
    assert incidents[0]["name"] == "XDR Incident 1 - desc1"
    assert "network_artifacts" in json.loads(incidents[0]["rawJSON"])
    assert json.loads(incidents[0]["rawJSON"]).pop("last_mirrored_in")
    assert incidents[0]["rawJSON"] == json.dumps(modified_raw_incident)


@freeze_time("1993-06-17 11:00:00 GMT")
def test_fetch_incidents_filtered_by_status(requests_mock, mocker):
    """
    Given:
        - List of fetched incidents
    When
        - Running fetch_incident with a given list of statuses to fetch
    Then
        - Verify the returned result is as we expected
    """
    from CortexXDRIR import Client, fetch_incidents

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    incident_extra_data_under_investigation = load_test_data("./test_data/get_incident_extra_data_host_id_array.json")["reply"][
        "incidents"
    ]
    incident_extra_data_new = load_test_data("./test_data/get_incident_extra_data_new_status.json")["reply"]["incidents"]
    mocker.patch.object(
        Client,
        "get_multiple_incidents_extra_data",
        return_value=(incident_extra_data_under_investigation + incident_extra_data_new),
    )
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    statuses_to_fetch = ["under_investigation", "new"]

    next_run, incidents = fetch_incidents(
        client, "3 month", "MyInstance", exclude_artifacts=False, statuses=statuses_to_fetch, last_run={}
    )

    assert len(incidents) == 2
    assert (
        incidents[0]["name"] == "XDR Incident 1 - 'Local Analysis Malware' generated by XDR Agent detected on host AAAAAA "
        "involving user Administrator"
    )
    assert (
        incidents[1]["name"] == "XDR Incident 2 - 'Local Analysis Malware' generated by XDR Agent detected on host "
        "BBBBB involving user Administrator"
    )

    raw_json = json.loads(incidents[0]["rawJSON"])
    assert raw_json["status"] == "under_investigation"

    raw_json = json.loads(incidents[1]["rawJSON"])
    assert raw_json["status"] == "new"


@freeze_time("1993-06-17 11:00:00 GMT")
def test_fetch_incidents_passes_alert_sources(mocker):
    """
    Given:
        - A list of alert sources to fetch
    When:
        - Running fetch_incidents
    Then:
        - Verify the alert sources are passed to get_multiple_incidents_extra_data
    """
    from CortexXDRIR import Client, fetch_incidents

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    get_incidents_mock = mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=[])
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    alert_sources = ["XDR Agent", "Correlation"]

    fetch_incidents(client, "3 month", "MyInstance", exclude_artifacts=False, last_run={}, alert_sources=alert_sources)

    assert get_incidents_mock.call_args.kwargs["alert_sources"] == alert_sources


@pytest.mark.parametrize(
    "alert_sources, expected_filters",
    [
        (
            ["XDR Agent", "Correlation"],
            [
                {"field": "alert_sources", "operator": "in", "value": ["XDR Agent", "Correlation"]},
                {"field": "creation_time", "operator": "gte", "value": 1000},
            ],
        ),
        ([], [{"field": "creation_time", "operator": "gte", "value": 1000}]),
    ],
)
def test_get_multiple_incidents_extra_data_alert_sources_filter(mocker, alert_sources, expected_filters):
    """
    Given:
        - A list of alert sources (or an empty list)
    When:
        - Calling Client.get_multiple_incidents_extra_data
    Then:
        - Verify the alert_sources filter is added with the "in" operator only when alert sources are provided
    """
    from CortexXDRIR import Client

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)
    http_request_mock = mocker.patch.object(client, "_http_request", return_value={"reply": {"incidents": []}})

    client.get_multiple_incidents_extra_data(
        exclude_artifacts=False, gte_creation_time_milliseconds=1000, alert_sources=alert_sources
    )

    assert http_request_mock.call_args.kwargs["json_data"]["request_data"]["filters"] == expected_filters


def return_extra_data_result(*args, **kwargs):
    raise Exception("Rate limit exceeded")


@freeze_time("1993-06-17 11:00:00 GMT")
def test_fetch_incidents_with_rate_limit_error(requests_mock, mocker):
    """
    Given:
        - a Rate limit error occurs in the second call for 'get_extra_data_command'
    When
        - running fetch_incidents command
    Then
        - the first successful incident is being created
        - the second incident is saved for the next run
    """
    from CortexXDRIR import Client, fetch_incidents

    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    mocker.patch.object(Client, "get_multiple_incidents_extra_data", side_effect=return_extra_data_result)
    mocker.patch.object(demisto, "params", return_value={"extra_data": True, "mirror_direction": "Incoming"})

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    with pytest.raises(Exception) as e:
        next_run, incidents = fetch_incidents(client, "3 month", "MyInstance", exclude_artifacts=False, last_run={})
    assert str(e.value) == "Rate limit exceeded"


class TestFetchStarredIncident:
    def test_get_starred_incident_list_with_limit(self, mocker):
        """
        Given:
            - List of two starred incidents to fetch
        When
            - Running starred fetch_incident with limit of 1
        Then
            - Verify the returned result is as we expected and the fetch incident is getting new incident in each call.
        """
        from CortexXDRIR import Client, get_incidents_command

        get_incidents_list_response = load_test_data("./test_data/get_starred_incidents_list.json")
        request_side_effect = [
            {"reply": {"incidents": [get_incidents_list_response["reply"]["incidents"][0]]}},
            {
                "reply": {
                    "incidents": [
                        get_incidents_list_response["reply"]["incidents"][0],
                        get_incidents_list_response["reply"]["incidents"][1],
                    ]
                }
            },
        ]
        mocker.patch.object(Client, "_http_request", side_effect=request_side_effect)
        mocker.patch.object(demisto, "command", return_value="fetch-incidents")
        getLastRun_side_effect = [{"fetched_starred_incidents": {}}, {"fetched_starred_incidents": {"3": True}}]
        mocker.patch.object(demisto, "getLastRun", side_effect=getLastRun_side_effect)
        mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)
        mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
        client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
        args = {
            "incident_id_list": "1 day",
            "starred": True,
            "limit": 1,
            "starred_incidents_fetch_window": "3 days",
            "integration_context_brand": "PaloAltoNetworksXDR",
        }
        _, outputs, _ = get_incidents_command(client, args)
        res = outputs["PaloAltoNetworksXDR.Incident(val.incident_id==obj.incident_id)"]
        assert len(res) == 1
        assert res[0]["incident_id"] == "3"

        _, outputs, _ = get_incidents_command(client, args)
        res = outputs["PaloAltoNetworksXDR.Incident(val.incident_id==obj.incident_id)"]
        assert len(res) == 1
        assert res[0]["incident_id"] == "4"

    def test_fetch_only_starred_incidents(self, mocker):
        """
        Given:
            - List of fetched incidents
        When
            - Running fetch_incident with "only fetch starred incidents" flag
        Then
            - Verify the returned result is as we expected. First fetch two starred incidents are fetched and on second fetch,
            (same fetch window) incidents are filtered out since they have been fetched already.
        """
        from CortexXDRIR import Client, fetch_incidents

        get_incidents_list_response = load_test_data("./test_data/get_starred_incidents_list.json")["reply"]["incidents"]
        last_run_obj = {}
        mocker.patch.object(demisto, "params", return_value={"extra_data": True, "mirror_direction": "Incoming"})
        mocker.patch.object(demisto, "command", return_value="fetch-incidents")
        mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
        mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
        mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)
        mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
        mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=get_incidents_list_response)
        client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
        next_run, incidents = fetch_incidents(
            client,
            "3 month",
            "MyInstance",
            exclude_artifacts=False,
            last_run=last_run_obj.get("next_run", {}),
            starred=True,
            starred_incidents_fetch_window="3 days",
        )
        assert len(incidents) == 2
        assert (
            incidents[0]["name"] == "XDR Incident 3 - 'Local Analysis Malware' generated by XDR Agent detected"
            " on host AAAAA involving user Administrator"
        )

        last_run_obj = {"next_run": next_run, "fetched_starred_incidents": {"3": True, "4": True}}
        mocker.patch.object(demisto, "getLastRun", return_value=last_run_obj)


def test_get_tenant_info(requests_mock):
    from CortexXDRIR import Client, get_tenant_info_command

    tenant_info_response = load_test_data("./test_data/get_tenant_info.json")
    requests_mock.post(f"{XDR_URL}/public_api/v1/system/get_tenant_info/", json=tenant_info_response)

    client = Client(base_url=f"{XDR_URL}/public_api/v1/", verify=False, timeout=120, proxy=False)
    expected_output = tenant_info_response.get("reply")
    response = get_tenant_info_command(client)
    assert response.outputs == expected_output


def test_insert_parsed_alert(requests_mock):
    from CortexXDRIR import Client, insert_parsed_alert_command

    insert_alerts_response = load_test_data("./test_data/create_alerts.json")
    requests_mock.post(f"{XDR_URL}/public_api/v1/alerts/insert_parsed_alerts/", json=insert_alerts_response)

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {
        "product": "VPN & Firewall-1",
        "vendor": "Check Point",
        "local_ip": "192.168.1.254",
        "local_port": "35398",
        "remote_ip": "0.0.0.0",
        "remote_port": "0",
        "event_timestamp": "1543270652000",
        "severity": "Low",
        "alert_name": "Alert Name Example",
        "alert_description": "Alert Description",
    }

    readable_output, outputs, _ = insert_parsed_alert_command(client, args)
    assert outputs is None
    assert readable_output == "Alert inserted successfully"


def test_insert_cef_alerts(requests_mock):
    from CortexXDRIR import Client, insert_cef_alerts_command

    insert_cef_alerts_response = load_test_data("./test_data/insert_cef_alerts.json")
    requests_mock.post(f"{XDR_URL}/public_api/v1/alerts/insert_cef_alerts/", json=insert_cef_alerts_response)

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)

    args = {
        "cef_alerts": [
            "CEF:0|Check Point|VPN-1 & FireWall-1|Check Point|Log|microsoft-ds|Unknown|act=AcceptdeviceDirection=0 "
            "rt=1569477512000 spt=56957 dpt=445 cs2Label=Rule Name cs2=ADPrimery "
            "layer_name=FW_Device_blackened Securitylayer_uuid=07693fc7-1a5c-4f31-8afe-77ae96c71b8c match_id=1806 "
            "parent_rule=0rule_action=Accept rule_uid=8e45f36b-d106-4d81-a1f0-9d1ed9a6be5c ifname=bond2logid=0 "
            "loguid={0x5d8c5388,0x61,0x29321fac,0xc0000022} origin=1.1.1.1originsicname=CN=DWdeviceBlackend,"
            "O=Blackend sequencenum=363 version=5dst=1.1.1.1 inzone=External outzone=Internal product=VPN-1 & "
            "FireWall-1 proto=6service_id=microsoft-ds src=1.1.1.1",
            "CEF:0|Check Point|VPN-1 & FireWall-1|Check Point|Log|Log|Unknown|act=AcceptdeviceDirection=0 "
            "rt=1569477501000 spt=63088 dpt=5985 cs2Label=Rule Namelayer_name=FW_Device_blackened Securitylayer_"
            "uuid=07693fc7-1a5c-4f31-8afe-77ae96c71b8c match_id=8899 parent_rule=0rule_action=Accept rule_"
            "uid=ae987933-82c0-470f-ab1c-1ad552c82369conn_direction=Internal ifname=bond1.12 "
            "logid=0loguid={0x5d8c537d,0xbb,0x29321fac,0xc0000014} origin=1.1.1.1originsicname=CN=DWdeviceBlackend,"
            "O=Blackend sequencenum=899 version=5dst=1.1.1.1 product=VPN-1 & FireWall-1 proto=6 src=1.1.1.1",
        ]
    }

    readable_output, _, _ = insert_cef_alerts_command(client, args)

    assert readable_output == "Alerts inserted successfully"


def test_sort_all_list_incident_fields():
    """
    Given:
        -  A raw incident
    When
        - running sort_all_list_incident_fields on it
    Then
        - the list fields (alerts for example) are sorted
    """
    from CortexXDRIR import sort_all_list_incident_fields

    raw_incident = load_test_data("test_data/raw_fetched_incident.json")
    sort_all_list_incident_fields(raw_incident)
    assert raw_incident.get("alerts")[0].get("alertid") == "42"
    assert raw_incident.get("alerts")[1].get("alertid") == "55"
    assert raw_incident.get("alerts")[2].get("alertid") == "60"

    assert raw_incident.get("hosts")[0] == "HOST1"
    assert raw_incident.get("hosts")[1] == "HOST2"

    assert raw_incident.get("file_artifacts")[0].get("filename") == "file.exe"
    assert raw_incident.get("file_artifacts")[1].get("filename") == "file2.exe"


@pytest.mark.parametrize("dont_format_sublists", [False, True])
def test_format_sublists_param(dont_format_sublists, mocker):
    """
    Given:
        -  A raw incident
    When
        - running sort_all_list_incident_fields on it with dont_format_sublists
    Then
        - if dont_format_sublists is False, should be formatted, so should have underscore
        - if dont_format_sublists is True, should not be formatted, so should not have underscore
        - Underscre value should always be present
    """
    from CortexXDRIR import sort_all_list_incident_fields

    raw_incident = load_test_data("test_data/raw_fetched_incident.json")
    mocker.patch.object(demisto, "params", return_value={"dont_format_sublists": dont_format_sublists})

    sort_all_list_incident_fields(raw_incident)
    assert bool(raw_incident.get("alerts")[0].get("alertid")) == (not dont_format_sublists)
    assert raw_incident.get("alerts")[0].get("alert_id")


def test_get_mapping_fields_command():
    """
    Given:
        -  nothing
    When
        - running get_mapping_fields_command
    Then
        - the result fits the expected mapping.
    """
    from CortexXDRIR import get_mapping_fields_command

    expected_mapping = {
        "Cortex XDR Incident Schema": {
            "status": 'Current status of the incident: "new","under_'
            'investigation","resolved_known_issue",'
            '"resolved_duplicate","resolved_false_positive",'
            '"resolved_true_positive","resolved_security_testing","resolved_other"',
            "assigned_user_mail": "Email address of the assigned user.",
            "assigned_user_pretty_name": "Full name of the user assigned to the incident.",
            "resolve_comment": "Comments entered by the user when the incident was resolved.",
            "manual_severity": "Incident severity assigned by the user. This does not "
            "affect the calculated severity low medium high",
            "close_reason": "The close reason of the XSOAR incident",
        }
    }
    res = get_mapping_fields_command()
    assert expected_mapping == res.extract_mapping()


def test_get_remote_data_command_should_update(requests_mock, mocker):
    """
    Given:
        -  an XDR client
        - arguments (id and lastUpdate time set to a lower than incident modification time)
        - a raw incident (get-extra-data results)
    When
        - running get_remote_data_command
    Then
        - the mirrored_object in the GetRemoteDataResponse is the same as the modified raw incident
        - the entries in the GetRemoteDataResponse in empty
    """
    from CortexXDRIR import Client, get_remote_data_command, sort_all_list_incident_fields

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"id": 1, "lastUpdate": 0}
    raw_incident = load_test_data("./test_data/get_incident_extra_data.json")
    expected_modified_incident = raw_incident["reply"]["incident"].copy()
    expected_modified_incident["alerts"] = copy.deepcopy(raw_incident["reply"].get("alerts").get("data"))
    expected_modified_incident["network_artifacts"] = raw_incident["reply"].get("network_artifacts").get("data")
    expected_modified_incident["file_artifacts"] = raw_incident["reply"].get("file_artifacts").get("data")
    expected_modified_incident["id"] = expected_modified_incident.get("incident_id")
    expected_modified_incident["assigned_user_mail"] = ""
    expected_modified_incident["assigned_user_pretty_name"] = ""
    expected_modified_incident["in_mirror_error"] = ""
    del expected_modified_incident["creation_time"]

    expected_modified_incident.get("alerts")[0]["host_ip_list"] = (
        expected_modified_incident.get("alerts")[0].get("host_ip").split(",")
    )

    # make sure get-extra-data is returning an incident
    mocker.patch("CortexXDRIR.get_last_mirrored_in_time", return_value=0)
    mocker.patch("CortexXDRIR.check_if_incident_was_modified_in_xdr", return_value=True)
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=raw_incident["reply"])
    response = get_remote_data_command(client, args)
    sort_all_list_incident_fields(expected_modified_incident)

    assert response.mirrored_object == expected_modified_incident
    assert response.entries[0].get("Contents") == {"dbotIncidentReopen": True}


def test_get_remote_data_command_with_rate_limit_exception(mocker):
    """
    Given:
        - an XDR client
        - arguments (id and lastUpdate time set to a lower than incident modification time)
        - a Rate limit exception is raises from get_extra_data_command method
    When
        - running get_remote_data_command
    Then
        - an "API rate limit" error is thrown so that the server will stop the sync loop and will resume from the last
        incident.
    """
    import sys

    from CortexXDRIR import Client, get_remote_data_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"id": 1, "lastUpdate": 0}

    mocker.patch("CortexXDRIR.return_error", side_effect=sys.exit)
    mocker.patch("CortexXDRIR.get_incident_extra_data_command", side_effect=Exception("Rate limit exceeded"))
    with pytest.raises(SystemExit):
        _ = get_remote_data_command(client, args)


def test_get_remote_data_command_should_not_update(requests_mock, mocker):
    """
    Given:
        -  an XDR client
        - arguments (id and lastUpdate time set to a higher than incident modification time)
        - a raw incident (get-extra-data results)
    When
        - running get_remote_data_command
    Then
        - returns an empty dict
    """
    from CortexXDRIR import Client, get_remote_data_command, sort_all_list_incident_fields

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"id": 1, "lastUpdate": "2020-07-31T00:00:00Z"}
    raw_incident = load_test_data("./test_data/get_incident_extra_data.json")
    expected_modified_incident = {"id": 1, "in_mirror_error": ""}
    sort_all_list_incident_fields(expected_modified_incident)

    # make sure get-extra-data is returning an incident
    mocker.patch("CortexXDRIR.get_last_mirrored_in_time", return_value=0)
    mocker.patch("CortexXDRIR.check_if_incident_was_modified_in_xdr", return_value=False)
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    requests_mock.post(f"{XDR_URL}/public_api/v1/incidents/get_incident_extra_data/", json=raw_incident)

    response = get_remote_data_command(client, args)
    assert response.mirrored_object == expected_modified_incident
    assert response.entries == []


@pytest.mark.parametrize(
    argnames="incident_status, close_xsoar_incident",
    argvalues=[(status, close_flag) for status in XDR_RESOLVED_STATUS_TO_XSOAR for close_flag in [True, False]],
)
def test_get_remote_data_command_should_close_issue(capfd, requests_mock, mocker, incident_status, close_xsoar_incident):
    """
    Given:
        - an XDR client
        - arguments (id and lastUpdate time set to a lower than incident modification time)
        - a raw incident (get-extra-data results) indicating the incident was closed on XDR side
    When
        - running get_remote_data_command
    Then
        - If close_xsoar_incident is True, the mirrored_object in the GetRemoteDataResponse holds the closing entry.
        - If close_xsoar_incident is False, the mirrored_object in the GetRemoteDataResponse does not hold the closing entry.
    """
    import copy

    from CortexXDRIR import Client, get_remote_data_command, sort_all_list_incident_fields

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    client._params["close_xsoar_incident"] = close_xsoar_incident
    args = {"id": 1, "lastUpdate": 0}
    raw_incident = load_test_data("./test_data/get_incident_extra_data.json")
    raw_incident["reply"]["incident"]["status"] = incident_status
    raw_incident["reply"]["incident"]["resolve_comment"] = "Handled"

    close_notes_prefix = "Known Issue.\n" if incident_status == "resolved_known_issue" else ""
    close_notes = f"{close_notes_prefix}Handled"

    expected_modified_incident = raw_incident["reply"]["incident"].copy()
    expected_modified_incident["alerts"] = copy.deepcopy(raw_incident["reply"].get("alerts").get("data"))
    expected_modified_incident["network_artifacts"] = raw_incident["reply"].get("network_artifacts").get("data")
    expected_modified_incident["file_artifacts"] = raw_incident["reply"].get("file_artifacts").get("data")
    expected_modified_incident["id"] = expected_modified_incident.get("incident_id")
    expected_modified_incident["assigned_user_mail"] = ""
    expected_modified_incident["assigned_user_pretty_name"] = ""
    expected_modified_incident["in_mirror_error"] = ""
    del expected_modified_incident["creation_time"]
    expected_modified_incident.get("alerts")[0]["host_ip_list"] = (
        expected_modified_incident.get("alerts")[0].get("host_ip").split(",")
    )

    expected_closing_entry = {}
    if close_xsoar_incident:
        expected_modified_incident["closeReason"] = XDR_RESOLVED_STATUS_TO_XSOAR[incident_status]
        expected_modified_incident["closeNotes"] = close_notes

        expected_closing_entry = {
            "Type": 1,
            "Contents": {
                "dbotIncidentClose": True,
                "closeReason": XDR_RESOLVED_STATUS_TO_XSOAR[incident_status],
                "closeNotes": close_notes,
            },
            "ContentsFormat": "json",
        }

    mocker.patch("CortexXDRIR.get_last_mirrored_in_time", return_value=0)
    mocker.patch("CortexXDRIR.check_if_incident_was_modified_in_xdr", return_value=True)
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=raw_incident["reply"])
    with capfd.disabled():
        response = get_remote_data_command(client, args)
    sort_all_list_incident_fields(expected_modified_incident)

    assert response.mirrored_object == expected_modified_incident

    if close_xsoar_incident:
        assert expected_closing_entry in response.entries
    else:
        assert expected_closing_entry not in response.entries


def test_get_remote_data_command_sync_owners(requests_mock, mocker):
    """
    Given:
        -  an XDR client
        - arguments (id and lastUpdate time set to a lower than incident modification time)
        - a raw incident (get-extra-data results) with assigned mail moo@demisto.com
    When
        - running get_remote_data_command
    Then
        - the mirrored_object in the GetRemoteDataResponse is the same as the modified raw incident with the equivalent
        owner of the assigned mail
        - the entries in the GetRemoteDataResponse in empty
    """
    import copy

    from CortexXDRIR import Client, get_remote_data_command, sort_all_list_incident_fields

    mocker.patch.object(demisto, "params", return_value={"sync_owners": True})
    mocker.patch.object(demisto, "findUser", return_value={"email": "moo@demisto.com", "username": "username"})
    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"id": 1, "lastUpdate": 0}
    raw_incident = load_test_data("./test_data/get_incident_extra_data.json")
    raw_incident["reply"]["incident"]["assigned_user_mail"] = "moo@demisto.com"

    expected_modified_incident = raw_incident["reply"]["incident"].copy()
    expected_modified_incident["alerts"] = copy.deepcopy(raw_incident["reply"].get("alerts").get("data"))
    expected_modified_incident["network_artifacts"] = raw_incident["reply"].get("network_artifacts").get("data")
    expected_modified_incident["file_artifacts"] = raw_incident["reply"].get("file_artifacts").get("data")
    expected_modified_incident["id"] = expected_modified_incident.get("incident_id")
    expected_modified_incident["assigned_user_mail"] = "moo@demisto.com"
    expected_modified_incident["assigned_user_pretty_name"] = None
    expected_modified_incident["owner"] = "username"
    expected_modified_incident["in_mirror_error"] = ""
    del expected_modified_incident["creation_time"]
    expected_modified_incident.get("alerts")[0]["host_ip_list"] = (
        expected_modified_incident.get("alerts")[0].get("host_ip").split(",")
    )

    # make sure get-extra-data is returning an incident
    mocker.patch("CortexXDRIR.get_last_mirrored_in_time", return_value=0)
    mocker.patch("CortexXDRIR.check_if_incident_was_modified_in_xdr", return_value=True)
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=raw_incident["reply"])
    response = get_remote_data_command(client, args)
    sort_all_list_incident_fields(expected_modified_incident)

    assert response.mirrored_object == expected_modified_incident
    assert response.entries[0].get("Contents") == {"dbotIncidentReopen": True}


@pytest.mark.parametrize("last_update", ["2020-11-18T13:16:52.005381+02:00", "2024-03-21T17:02:02.000000645Z"])
def test_get_modified_remote_data_command(requests_mock, last_update):
    """
    Given:
        - an XDR client
        - arguments - lastUpdate time
        - raw incidents (result of client.get_incidents)
    When
        - running get_modified_remote_data_command
    Then
        - the method is returning a list of incidents IDs that were modified
    """
    from CortexXDRIR import Client, get_modified_remote_data_command

    get_incidents_list_response = load_test_data("./test_data/get_incidents_list.json")
    requests_mock.post(f"{XDR_URL}/public_api/v1/incidents/get_incidents/", json=get_incidents_list_response)

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"lastUpdate": last_update}

    response, _ = get_modified_remote_data_command(client, args)

    assert response.modified_incident_ids == ["1", "2"]


def test_get_contributing_event_command(requests_mock):
    from CortexXDRIR import Client, get_contributing_event_command

    contributing_events = load_test_data("./test_data/contributing_events.json")
    requests_mock.post(f"{XDR_URL}/public_api/v1/alerts/get_correlation_alert_data/", json=contributing_events)

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {
        "alert_ids": "[1111]",
    }

    response = get_contributing_event_command(client, args)

    assert response.outputs[0].get("alertID") == args.get("alert_ids").strip("[]")
    assert len(response.outputs[0].get("events")) == 1


def test_replace_featured_field_command(requests_mock):
    from CortexXDRIR import Client, replace_featured_field_command

    replace_featured_field = load_test_data("./test_data/replace_featured_field.json")
    requests_mock.post(f"{XDR_URL}/public_api/v1/featured_fields/replace_ad_groups", json=replace_featured_field)
    expected_response = {
        "fieldType": "ad_groups",
        "fields": [
            {"value": "new value", "comment": "this is a comment", "type": "ou"},
            {"value": "one new value", "comment": "", "type": ""},
        ],
    }

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {
        "ad_type": '["ou"]',
        "comments": '["this is a comment"]',
        "field_type": "ad_groups",
        "values": '["new value", "one new value"]',
    }

    response = replace_featured_field_command(client, args)

    assert response.outputs == expected_response
    assert len(response.outputs.get("fields")) == 2


def test_failure_to_update_incident():
    from CortexXDRIR import Client, update_incident_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)

    with pytest.raises(ValueError, match="Can't provide both assignee_email/assignee_name and unassign_user"):
        update_incident_command(client=client, args={"unassign_user": "true", "assigned_user_mail": "user", "status": "new"})


def test_update_incident(requests_mock):
    from CortexXDRIR import Client, update_incident_command

    update_incident_response = load_test_data("./test_data/update_incident.json")
    requests_mock.post(f"{XDR_URL}/public_api/v1/incidents/update_incident/", json=update_incident_response)

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {
        "incident_id": "1",
        "status": "new",
        "add_comment": "new comment",
    }
    readable_output, outputs, _ = update_incident_command(client, args)

    assert outputs is None
    assert readable_output == "Incident 1 has been updated"


@pytest.mark.parametrize("incident_changed, delta", [(True, {"CortexXDRIRstatus": "investigating"}), (False, {})])
def test_update_remote_system_command(incident_changed, delta):
    from CortexXDRIR import Client, update_remote_system_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    data = {"CortexXDRIRstatus": "uninvestigated"}
    expected_remote_id = "remote_id"
    args = {
        "remoteId": expected_remote_id,
        "data": data,
        "entries": [],
        "incidentChanged": incident_changed,
        "delta": delta,
        "status": 2,
    }
    actual_remote_id = update_remote_system_command(client, args)
    assert actual_remote_id == expected_remote_id


@pytest.mark.parametrize(
    "data",
    [
        {"close_reason": "Resolved", "status": "Other"},
        {"CortexXDRIRstatus": "resolved", "close_reason": "Resolved", "status": "False Positive"},
        {"status": "under_investigation"},
        {"status": "Resolved", "resolve_comment": "comment"},
        {"status": "False Positive", "resolve_comment": "comment"},
    ],
)
def test_update_remote_system_command_should_not_close_xdr_incident(mocker, data):
    """
    Given:
        - an XDR client with 'close_xdr_incident' set to False.
        - arguments indicating the incident was closed in XSOAR.
    When:
        - running update_remote_system_command with 'close_xdr_incident' set to False.
    Then:
        - the incident in XDR should not be closed.
        - other updates to the incident should still be applied.
    """
    from CortexXDRIR import Client, update_remote_system_command

    client = Client(
        base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False, params={"close_xdr_incident": False}
    )

    delta = copy.deepcopy(data)
    expected_remote_id = "remote_id"

    args = {
        "remoteId": expected_remote_id,
        "data": data,
        "incidentChanged": True,
        "delta": delta,
        "status": 2,
    }

    mock_update_incident_command = mocker.patch("CortexXDRIR.update_incident_command")
    update_remote_system_command(client, args)
    update_args = mock_update_incident_command.call_args[0][1]
    if data.get("status") in XSOAR_RESOLVED_STATUS_TO_XDR:
        assert "status" not in update_args
        assert "resolve_comment" not in update_args
    else:
        assert "status" in update_args
        if data.get("resolve_comment"):
            assert "resolve_comment" in update_args

    # checks when close_all_alerts is true -> should update only the alerts status
    client._params["close_alerts_in_xdr"] = True
    mock_update_related_alerts = mocker.patch("CortexXDRIR.update_related_alerts")
    update_remote_system_command(client, args)

    if mock_update_related_alerts.called:
        update_args = mock_update_related_alerts.call_args[0][1]
        assert "status" in update_args


def test_update_remote_system_command_incident_changed_but_no_delta(mocker):
    """
    Given:
        - an XDR client
        - arguments indicating the incident was changed in XSOAR but no delta found
    When:
        - running update_remote_system_command
    Then:
        - no update will happen when incident was changed in XSOAR but no delta found
    """
    from CortexXDRIR import Client, update_remote_system_command

    client = Client(
        base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False, params={"close_xdr_incident": False}
    )

    expected_remote_id = "remote_id"
    args = {
        "remoteId": expected_remote_id,
        "data": {},
        "entries": [],
        "incidentChanged": True,
        "delta": {},
        "status": 2,
    }

    mock_get_update_args = mocker.patch("CoreIRApiModule.get_update_args")
    incident_id = update_remote_system_command(client, args)
    assert mock_get_update_args.call_count == 0
    assert incident_id == expected_remote_id


def test_update_remote_system_command_closing_alerts_and_including_resolve_comment(mocker):
    """
    Given:
        - An XDR client configured with parameters for closing alerts in XDR.
        - Expected remote incident ID and arguments representing a resolved XSOAR incident with a delta
         containing close reason and resolve comment.

    When:
        - Calling update_remote_system_command with the provided client and arguments.

    Then:
        - The get_update_args function should be called once to prepare the update arguments.
        - The update_related_alerts function should be called once to handle the closure of related alerts.
        - The returned incident ID should match the expected remote incident ID.
    """
    from CortexXDRIR import Client, update_remote_system_command

    client = Client(
        base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False, params={"close_alerts_in_xdr": True}
    )

    expected_remote_id = "remote_id"
    args = {
        "remoteId": expected_remote_id,
        "data": {"CortexXDRIRstatus": "resolved", "close_reason": "Resolved", "status": "test"},
        "entries": [],
        "incidentChanged": True,
        "delta": {"close_reason": "resolved", "resolve_comment": "", "status": "resolved_true_positive"},
        "status": 2,
    }

    mocker.patch("CortexXDRIR.update_incident_command")
    mock_get_update_args = mocker.patch("CortexXDRIR.get_update_args", return_value=args.get("delta"))
    mock_update_related_alerts = mocker.patch("CortexXDRIR.update_related_alerts")
    incident_id = update_remote_system_command(client, args)
    assert mock_get_update_args.call_count == 1
    assert mock_update_related_alerts.call_count == 1
    assert incident_id == expected_remote_id


def test_get_update_args_close_incident_without_status_handler(mocker):
    """
      Given:
          - Arguments indicating that the incident was changed in XSOAR but closed without providing a reason.
      When:
          - Running the 'get_update_args.handle_outgoing_issue_closure' function with the provided arguments.
      Then:
          - The 'get_update_args.handle_outgoing_issue_closure' function should append the 'status' field in the delta
    with the value 'resolved_other'.
    """
    from CommonServerPython import UpdateRemoteSystemArgs
    from CoreIRApiModule import get_update_args

    args = {
        "remoteId": "remote_id",
        "data": {"closeNotes": "ancd", "status": "test"},
        "entries": [],
        "incidentChanged": True,
        "delta": {"runStatus": "1", "incident_id": "remote_id"},
        "status": 2,
    }

    parsed_args = UpdateRemoteSystemArgs(args)
    mocker.patch("CoreIRApiModule.handle_outgoing_incident_owner_sync")
    mocker.patch("CoreIRApiModule.handle_user_unassignment")
    parsed_args_delta = get_update_args(parsed_args)
    assert parsed_args_delta.get("status") == "resolved_other"


@freeze_time("1997-10-05 15:00:00 GMT")
def test_fetch_incidents_extra_data(requests_mock, mocker):
    """
    Given:
        - List of fetched incidents.
        - List of multiple extra of incidents data response
    When
        - Running fetch_incident
    Then
        - Verify the returned result is as we expected
    """
    from CortexXDRIR import Client, fetch_incidents

    raw_multiple_extra_data = load_test_data("./test_data/get_multiple_incidents_extra_data.json")
    raw_all_alerts_incident_2 = load_test_data("./test_data/get_extra_data_all_alerts.json").get("reply", {})

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=10, proxy=False)
    mocker.patch.object(demisto, "params", return_value={"extra_data": True, "mirror_direction": "Incoming"})
    mocker.patch.object(Client, "get_incident_extra_data", return_value=raw_all_alerts_incident_2)
    mocker.patch.object(
        Client, "get_multiple_incidents_extra_data", return_value=raw_multiple_extra_data.get("reply", {}).get("incidents", [])
    )
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=2)
    next_run, incidents = fetch_incidents(client, "3 month", "MyInstance", exclude_artifacts=False, last_run={})
    assert len(incidents) == 2
    assert incidents[0]["name"] == "XDR Incident 1 - desc1"
    assert json.loads(incidents[0]["rawJSON"]).get("incident_id") == "1"
    assert json.loads(incidents[1]["rawJSON"]).get("incident_id") == "2"


def test_get_incident_extra_data(mocker):
    """
    Given:
        -  an XDR client
        - arguments (id)
    When
        - Running get_incident_extra_data_command
    Then
        - Verify the returned result is as we expected
    """
    from CortexXDRIR import Client, get_incident_extra_data_command

    get_incident_extra_data_response = (
        load_test_data("./test_data/get_incident_extra_data_host_id_array.json").get("reply", {}).get("incidents", [])
    )
    mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=get_incident_extra_data_response)
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=2)

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"incident_id": "1"}
    _, outputs, raw_incident = get_incident_extra_data_command(client, args)

    expected_output = {
        "Process(val.Name && val.Name == obj.Name)": [
            {
                "Name": "wildfire-test-pe-file.exe",
                "CommandLine": '"C:\\Users\\Administrator\\Downloads\\wildfire-test-pe-file.exe"',
                "Hostname": "AAAAAA",
            }
        ],
        "Endpoint(val.Hostname==obj.Hostname)": [{"Hostname": "AAAAAA", "ID": "1234"}],
    }
    assert raw_incident == get_incident_extra_data_response[0]
    assert expected_output["Process(val.Name && val.Name == obj.Name)"] == outputs["Process(val.Name && val.Name == obj.Name)"]
    assert expected_output["Endpoint(val.Hostname==obj.Hostname)"] == outputs["Endpoint(val.Hostname==obj.Hostname)"]


@pytest.mark.parametrize(
    "custom_mapping, expected_resolved_status",
    [
        (
            "Known Issue=Other,Duplicate Incident=Duplicate,False Positive=False Positive,"
            "True Positive=Resolved,Security Testing=Other,Other=Other",
            ["Other", "Duplicate", "Duplicate", "False Positive", "Resolved", "Other", "Other", "Resolved", "Resolved"],
        ),
        (
            "Known Issue=Other,Duplicate Incident=Other,False Positive=False Positive,"
            "True Positive=Resolved,Security Testing=Other,Other=Other",
            ["Other", "Other", "Duplicate", "False Positive", "Resolved", "Other", "Other", "Resolved", "Resolved"],
        ),
        (
            "Duplicate Incident=Other,Security Testing=Other,Other=Other",
            ["Other", "Other", "Duplicate", "False Positive", "Resolved", "Other", "Other", "Resolved", "Resolved"],
        ),
        # Expecting default mapping to be used when no mapping provided.
        ("", list(XDR_RESOLVED_STATUS_TO_XSOAR.values())),
        # Expecting default mapping to be used when improper mapping is provided.
        ("Duplicate=RANDOM1, Other=Random2", list(XDR_RESOLVED_STATUS_TO_XSOAR.values())),
        ("Duplicate Incident=Random3", list(XDR_RESOLVED_STATUS_TO_XSOAR.values())),
        # Expecting default mapping to be used when improper mapping *format* is provided.
        ("Duplicate Incident=Other False Positive=Other", list(XDR_RESOLVED_STATUS_TO_XSOAR.values())),
        # Expecting default mapping to be used for when improper key-value pair *format* is provided.
        (
            "Duplicate Incident=Other, False Positive=Other True Positive=Other",
            ["Other", "Other", "Duplicate", "False Positive", "Resolved", "Security Testing", "Other", "Resolved", "Resolved"],
        ),
    ],
    ids=[
        "case-1",
        "case-2",
        "case-3",
        "empty-case",
        "improper-input-case-1",
        "improper-input-case-2",
        "improper-input-case-3",
        "improper-input-case-4",
    ],
)
def test_xdr_to_xsoar_flexible_close_reason_mapping(capfd, mocker, custom_mapping, expected_resolved_status):
    """
    Given:
        - A custom XDR->XSOAR close-reason mapping
        - Expected resolved XSOAR status according to the custom mapping.
    When
        - Handling incoming closing-incident (handle_incoming_closing_incident(...) executed).
    Then
        - The resolved XSOAR statuses match the expected statuses for all possible XDR close-reasons.
    """
    from CortexXDRIR import handle_incoming_incident

    mocker.patch.object(
        demisto, "params", return_value={"mirror_direction": "Both", "custom_xdr_to_xsoar_close_reason_mapping": custom_mapping}
    )

    all_xdr_close_reasons = XDR_RESOLVED_STATUS_TO_XSOAR.keys()

    for i, xdr_close_reason in enumerate(all_xdr_close_reasons):
        # Mock an xdr incident with "resolved" status.
        incident_data = load_test_data("./test_data/resolved_incident_data.json")
        # Set incident status to be tested close-reason.
        incident_data["status"] = xdr_close_reason

        # Overcoming expected non-empty stderr test failures (Errors are submitted to stderr when improper mapping is provided).
        with capfd.disabled():
            close_entry = handle_incoming_incident(incident_data)
        assert close_entry["Contents"]["closeReason"] == expected_resolved_status[i]


@pytest.mark.parametrize(
    "custom_mapping, direction, should_raise_error",
    [
        ("Other=Other,Duplicate=Other,False Positive=False Positive,Resolved=True Positive", XSOAR_TO_XDR, False),
        ("Known Issue=Other,Duplicate Incident=Duplicate,False Positive=False Positive", XDR_TO_XSOAR, False),
        ("Duplicate Incident=Random", XSOAR_TO_XDR, True),
        ("Duplicate=RANDOM1, Other=Random2", XDR_TO_XSOAR, True),
        # Inverted map provided
        ("Duplicate=Duplicate Incident", XDR_TO_XSOAR, True),
        ("Duplicate Incident=Duplicate", XSOAR_TO_XDR, True),
        # Improper mapping
        ("Random1, Random2", XDR_TO_XSOAR, True),
        ("Random1, Random2", XSOAR_TO_XDR, True),
    ],
    ids=["case-1", "case-2", "case-3", "case-4", "case-5", "case-6", "case-7", "case-8"],
)
def test_test_module(capfd, custom_mapping, direction, should_raise_error):
    """
    Given:
        - mock client with username and api_key (basic auth)
    When:
        - run `test_module` function
    Then:
        - Ensure no error is raised, and return `ok`
    """
    from CortexXDRIR import Client, validate_custom_close_reasons_mapping

    # using two different credentials object as they both fields need to be encrypted
    base_url = urljoin("dummy_url", "/public_api/v1")
    proxy = demisto.params().get("proxy")
    verify_cert = not demisto.params().get("insecure", False)

    Client(base_url=base_url, proxy=proxy, verify=verify_cert, timeout=120, params=demisto.params())
    # Overcoming expected non-empty stderr test failures (Errors are submitted to stderr when improper mapping is provided).
    with capfd.disabled():
        if should_raise_error:
            with pytest.raises(DemistoException):
                validate_custom_close_reasons_mapping(mapping=custom_mapping, direction=direction)
        else:
            try:
                validate_custom_close_reasons_mapping(mapping=custom_mapping, direction=direction)
            except DemistoException as e:
                pytest.fail(f"Unexpected exception raised for input {input}: {e}")


@pytest.mark.parametrize(
    "configured_url, local_server_url",
    [
        ("https://tenant.xdr.pan.local", "https://tenant.xdr.pan.local"),
        # Scheme and trailing slash differences.
        ("http://tenant.xdr.pan.local/", "https://tenant.xdr.pan.local"),
        # Path suffix differences (e.g. the integration appends /public_api/v1).
        ("https://tenant.xdr.pan.local/public_api/v1", "https://tenant.xdr.pan.local"),
        # Port differences.
        ("https://tenant.xdr.pan.local:443", "https://tenant.xdr.pan.local:8443"),
        # api- prefix differences (API host vs. UI host of the same tenant).
        ("https://api-tenant.xdr.pan.local", "https://tenant.xdr.pan.local"),
        # api. prefix differences.
        ("https://api.tenant.xdr.pan.local", "https://tenant.xdr.pan.local"),
        # Case sensitivity.
        ("https://TENANT.xdr.pan.local", "https://tenant.xdr.pan.local"),
    ],
    ids=["identical", "scheme-and-slash", "path-suffix", "port", "api-dash-prefix", "api-dot-prefix", "case-insensitive"],
)
def test_check_self_pointing_url_raises_on_platform(mocker, configured_url, local_server_url):
    """
    Given:
        - Running on the Cortex Platform.
        - A configured Cortex XDR server URL that resolves to the same host as the local tenant,
          possibly differing only by scheme, trailing slash, path, port, api- prefix, or casing.
    When:
        - check_self_pointing_url is called.
    Then:
        - A DemistoException is raised.
    """
    from CortexXDRIR import check_self_pointing_url

    mocker.patch("CortexXDRIR.is_platform", return_value=True)

    with pytest.raises(DemistoException, match="points to the tenant this integration instance is running on"):
        check_self_pointing_url(configured_url, local_server_url)


@pytest.mark.parametrize(
    "configured_url, local_server_url",
    [
        ("https://tenant-a.xdr.pan.local", "https://tenant-b.xdr.pan.local"),
        ("", "https://tenant.xdr.pan.local"),
        ("https://tenant.xdr.pan.local", ""),
        ("", ""),
    ],
    ids=["different-hosts", "empty-configured-url", "empty-local-url", "both-empty"],
)
def test_check_self_pointing_url_passes_on_platform(mocker, configured_url, local_server_url):
    """
    Given:
        - Running on the Cortex Platform.
        - A configured Cortex XDR server URL that resolves to a different host than the local tenant,
          or either URL is missing/empty (e.g. running on an engine).
    When:
        - check_self_pointing_url is called.
    Then:
        - No exception is raised.
    """
    from CortexXDRIR import check_self_pointing_url

    mocker.patch("CortexXDRIR.is_platform", return_value=True)

    check_self_pointing_url(configured_url, local_server_url)


def test_check_self_pointing_url_not_enforced_outside_platform(mocker):
    """
    Given:
        - Not running on the Cortex Platform (e.g. Cortex XSOAR).
        - A configured Cortex XDR server URL that resolves to the same host as the local tenant.
    When:
        - check_self_pointing_url is called.
    Then:
        - No exception is raised, since this check is only relevant on the Cortex Platform.
    """
    from CortexXDRIR import check_self_pointing_url

    mocker.patch("CortexXDRIR.is_platform", return_value=False)

    check_self_pointing_url("https://tenant.xdr.pan.local", "https://tenant.xdr.pan.local")


def test_client_init_blocks_self_pointing_url_on_platform(mocker):
    """
    Given:
        - Running on the Cortex Platform.
        - A Client configured with a url that points back to the local tenant.
    When:
        - The Client is instantiated (as done once in main(), before any command is dispatched).
    Then:
        - A DemistoException is raised, so every command (not only test-module) is blocked.
    """
    from CortexXDRIR import Client

    mocker.patch("CortexXDRIR.is_platform", return_value=True)
    mocker.patch.object(demisto, "demistoUrls", return_value={"server": "https://tenant.xdr.pan.local"})

    with pytest.raises(DemistoException, match="points to the tenant this integration instance is running on"):
        Client(
            base_url="https://tenant.xdr.pan.local/public_api/v1",
            proxy=False,
            verify=False,
            timeout=120,
            params={"url": "https://tenant.xdr.pan.local"},
        )


def test_client_init_allows_self_pointing_url_outside_platform(mocker):
    """
    Given:
        - Not running on the Cortex Platform (e.g. Cortex XSOAR).
        - A Client configured with a url that happens to match the local tenant's URL.
    When:
        - The Client is instantiated.
    Then:
        - No exception is raised, since this check is only relevant on the Cortex Platform.
    """
    from CortexXDRIR import Client

    mocker.patch("CortexXDRIR.is_platform", return_value=False)
    mocker.patch.object(demisto, "demistoUrls", return_value={"server": "https://tenant.xdr.pan.local"})

    Client(
        base_url="https://tenant.xdr.pan.local/public_api/v1",
        proxy=False,
        verify=False,
        timeout=120,
        params={"url": "https://tenant.xdr.pan.local"},
    )


@freeze_time("1997-10-05 15:00:00 GMT")
def test_convert_datetime_to_epoch():
    """
    Given:
      - Datetime object

    When:
      - Calling convert_datetime_to_epoch()

    Then:
      - Returned epoch int matches expected
    """
    from datetime import datetime

    from CortexXDRIR import convert_datetime_to_epoch

    input_datetime = datetime.now()
    assert convert_datetime_to_epoch(input_datetime) == 876063600


@freeze_time("1997-10-05 15:00:00 GMT")
def test_convert_epoch_to_milli():
    """
    Given:
      - Epoch timestamp

    When:
      - Calling convert_epoch_to_milli()

    Then:
      - Returned timestamp matches expected milliseconds
    """
    from CortexXDRIR import convert_epoch_to_milli

    input_epoch = 1577836800
    assert convert_epoch_to_milli(input_epoch) == 1577836800000


@freeze_time("1997-10-05 15:00:00 GMT")
def test_convert_datetime_to_epoch_millis():
    """
    Given:
      - Datetime object

    When:
      - Calling convert_datetime_to_epoch_millis()

    Then:
      - Returned epoch timestamp matches expected milliseconds
    """
    from datetime import datetime

    from CortexXDRIR import convert_datetime_to_epoch_millis

    input_datetime = datetime.now()
    assert convert_datetime_to_epoch_millis(input_datetime) == 876063600


@freeze_time("1997-10-05 15:00:00 GMT")
def test_generate_current_epoch_utc():
    """
    Given: Nothing

    When:
      - Calling generate_current_epoch_utc()

    Then:
      - Returned value is integer epoch timestamp
    """
    from CortexXDRIR import generate_current_epoch_utc

    epoch = generate_current_epoch_utc()
    assert isinstance(epoch, int)
    assert epoch > 876000


def test_generate_key():
    """
    Given: None

    When: Calling generate_key()

    Then: Verify the returned result is as we expected
    """
    from CortexXDRIR import generate_key

    key = generate_key()
    assert len(key) == 128


def test_create_auth():
    """
    Given: Client ID and client secret

    When: Calling create_auth()

    Then: Verify the returned result is as we expected
    """
    from CortexXDRIR import create_auth

    auth = create_auth("client_id")
    assert len(auth) == 3


def test_clear_trailing_whitespace():
    """
    Given:
      - list of dictionary containing a value of String with trailing whitespace

    When:
      - Calling clear_trailing_whitespace()

    Then:
      - Trailing whitespace should be removed
    """
    from CortexXDRIR import clear_trailing_whitespace

    alerts = [{"example": "value  "}]
    actual = clear_trailing_whitespace(alerts)
    assert actual == [{"example": "value"}]


def test_filter_and_save_unseen_incident_limit_test():
    """
    Given:
      - List of incidents with creation times
      - Last fetch time

    When:
      - Calling filter_and_save_unseen_incident multiple times

    Then:
      - Returns maximum number of incidents per run
    """
    from CortexXDRIR import filter_and_save_unseen_incident

    incident = [{"id": "1", "creation_time": 1577836800000}, {"id": "2", "creation_time": 1577836800001}]
    assert filter_and_save_unseen_incident(incident, 1, 1) == [{"id": "1", "creation_time": 1577836800000}]


@freeze_time("1997-10-05 15:00:00 GMT")
def test_get_headers(mocker):
    """
    Given:
    - A dictionary of parameters including 'apikey', 'apikey_id', and 'prevent_only'

    When:
    - Calling get_headers with the given parameters

    Then:
    - Returns a dictionary containing the expected headers
    """
    from CortexXDRIR import get_headers

    mocker.patch("secrets.choice", return_value="test")
    # Define the parameters
    params = {"apikey": "test_api_key", "apikey_id": "test_api_key_id", "prevent_only": False}

    headers = get_headers(params)

    assert len(headers) == 4
    assert headers["x-xdr-nonce"] == "test" * 64


@freeze_time("1997-10-05 15:00:00 GMT")
def test_get_last_mirrored_in_time_old_incident(mocker):
    """
    Given:
        - An old incident with a lastmirroredintime set

    When:
        - Calling get_last_mirrored_in_time

    Then:
        - Return the timestamp converted from the lastmirroredintime
    """
    from CortexXDRIR import get_last_mirrored_in_time

    demisto_incidents = [{"CustomFields": {"lastmirroredintime": "2020-01-01"}}]
    mocker.patch.object(demisto, "get_incidents", return_value=demisto_incidents)

    args = {}

    assert get_last_mirrored_in_time(args) == 1577836800000


def test_get_last_mirrored_in_time_new_incident_6_0(mocker):
    """
    Given:
        - A new 6.0 incident with a last_update set

    When:
        - Calling get_last_mirrored_in_time

    Then:
        - Return the timestamp converted from the last_update minus 120 seconds
    """
    from CortexXDRIR import get_last_mirrored_in_time

    mocker.patch.object(demisto, "get_incidents", return_value=[])
    args = {"last_update": "2020-01-01T00:02:00Z"}

    assert get_last_mirrored_in_time(args) == 1577836800000


def test_incident_modified():
    """
    Given:
        - incident_id
        - last_mirrored_time
        - last_modified_incidents
    When:
        - Calling check_if_incident_was_modified_in_xdr

    Then:
        - Verify the returned result is as we expected
    """
    from CortexXDRIR import check_if_incident_was_modified_in_xdr

    incident_id = "2"
    last_mirrored_time = 1578901000
    last_modified_incidents = {"1": 1578900000, "2": 1578905000}
    assert check_if_incident_was_modified_in_xdr(incident_id, last_mirrored_time, last_modified_incidents)


def test_create_parsed_alert(mocker):
    """
    Given:
            - product
            - vendor
            - local_ip
            - local_port
            - remote_ip
            - remote_port
            - event_timestamp
            - severity
            - alert_name
            - alert_description
    When:
        - Calling create_parsed_alert().

    Then:
        - Verify the returned result is as we expected
    """
    from CortexXDRIR import create_parsed_alert

    parsed_alert = create_parsed_alert(
        product="product",
        vendor="vendor",
        local_ip="1.1.1.1",
        local_port="1",
        remote_ip="2.2.2.2",
        remote_port="2",
        event_timestamp="",
        severity="high",
        alert_name="example",
        alert_description="Malicious File",
    )

    assert parsed_alert.get("alert_description") == "Malicious File"
    assert parsed_alert.get("severity") == "high"


def test_sync_incoming_incident_owners(mocker):
    """
    Given:
        - incident_data dict with assigned_user_mail

    When:
        - Calling sync_incoming_incident_owners().

    Then:
        - Verify the incident_data result is as we expected.
    """
    from CortexXDRIR import sync_incoming_incident_owners

    incident_data = {"assigned_user_mail": "www.example@test.com"}
    mocker.patch.object(demisto, "params", return_value={"sync_owners": True})
    mocker.patch.object(demisto, "findUser", return_value={"username": "tester"})
    sync_incoming_incident_owners(incident_data)
    assert incident_data.get("owner") == "tester"


def test_handle_incoming_user_unassignment(mocker):
    """
    Given:
        - incident_data dict with incident_id, owner.

    When:
        - Calling handle_incoming_user_unassignment().

    Then:
        - Verify the returned result is as we expected.
    """
    from CortexXDRIR import handle_incoming_user_unassignment

    incident_data = {"incident_id": "1", "owner": "tester"}
    mocker.patch.object(demisto, "params", return_value={"sync_owners": True})
    handle_incoming_user_unassignment(incident_data)
    assert not incident_data.get("owner")


def test_get_endpoints_by_status_command(mocker):
    """
    Given:
        - incident_data dict with incident_id, owner.

    When:
        - Calling get_endpoints_by_status_command().

    Then:
        - Verify the returned result is as we expected.
    """
    from CortexXDRIR import Client, get_endpoints_by_status_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"status": ["new", "in_progress"], "last_seen_gte": "11", "last_seen_lte": "1"}
    mocker.patch.object(Client, "get_endpoints_by_status", return_value=["1", {"endpoint_count": 2}])
    res = get_endpoints_by_status_command(client, args)
    assert res.readable_output == "['new', 'in_progress'] endpoints count: 1"


class TestGetIncidents:
    def test_get_multiple_incidents_extra_data(self, requests_mock, mocker):
        """
        Given: Incidents returned from client.
        When: Running get_multiple_incidents_extra_data.
        Then: Ensure the outputs contain the incidents from the client.
        """
        from CortexXDRIR import Client

        multiple_extra_data = load_test_data("./test_data/get_multiple_incidents_extra_data.json")
        alert_limit = multiple_extra_data["reply"]["alerts_limit_per_incident"]
        requests_mock.post(f"{XDR_URL}/incidents/get_multiple_incidents_extra_data/", json=multiple_extra_data)
        mocker.patch.object(demisto, "command", return_value="xdr-get-incident-extra-data")
        mocker.patch.object(Client, "_http_request", return_value=multiple_extra_data)
        client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=10, proxy=False)
        len_incidents = len(multiple_extra_data["reply"]["incidents"])
        outputs = Client.get_multiple_incidents_extra_data(
            client,
            statuses=["new"],
            starred=True,
            starred_incidents_fetch_window=1575806909185,
            incident_id_list=["1", "2"],
            exclude_artifacts=True,
        )
        assert len(outputs) == len_incidents
        assert outputs[0]["alerts"]["total_count"] <= alert_limit
        assert outputs[1]["alerts"]["total_count"] <= alert_limit


def test_get_incident_extra_data_incident_not_exist(mocker):
    """
    Given:
        -  an XDR client
        - arguments (id)
    When
        - Running get_incident_extra_data_command
    Then
        - Verify that if the incident id is not found, it returns an error.
    """
    from CortexXDRIR import Client, get_incident_extra_data_command

    mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=[])
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=2)

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"incident_id": "1"}
    with pytest.raises(DemistoException) as e:
        _, outputs, raw_incident = get_incident_extra_data_command(client, args)
    assert str(e.value) == "Incident 1 is not found"


def test_sort_all_incident_data_fields_fetch_case_get_multiple_incidents_extra_data_format(mocker):
    """
    Given:
        -  raw incident in get_incident_extra_data format- alerts and artifacts not in
        incident data information
    When
        - Running sort_all_list_incident_fields
    Then
        - Verify that alerts and artifacts are found.
    """
    from CortexXDRIR import sort_all_list_incident_fields, sort_incident_data

    incident_case_get_multiple_incidents_extra_data = (
        load_test_data("./test_data/get_multiple_incidents_extra_data.json").get("reply").get("incidents")[0]
    )
    incident_data = sort_incident_data(incident_case_get_multiple_incidents_extra_data)
    sort_all_list_incident_fields(incident_data)
    assert incident_data.get("alerts")
    assert incident_data.get("incident_sources") == ["XDR Agent"]
    assert incident_data.get("status") == "new"
    assert len(incident_data.get("file_artifacts")) == 1


def test_update_alerts_in_xdr_command_expected_result(mocker):
    """
    Given:
        -  an XDR client
        - arguments (incident_id)
    When
        - Running update_alerts_in_xdr_command
    Then
        - Verify update alerts
    """
    from CortexXDRIR import Client, update_alerts_in_xdr_command

    xdrIr_client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=10, proxy=False)
    http_request = mocker.patch.object(xdrIr_client, "_http_request")
    http_request.return_value = {"reply": {"alerts_ids": ["1", "2", "3"]}}
    args = {"alert_ids": "1,2,3", "severity": "high", "status": "resolved_threat_handled", "comment": "fixed from test"}
    res = update_alerts_in_xdr_command(xdrIr_client, args)
    assert res.readable_output == "Alerts with IDs 1,2,3 have been updated successfully."


def test_update_alerts_in_xdr_command_fail_to_update(mocker):
    """
    Given:
        -  an XDR client
        - arguments (incident_id)
    When
        - Running update_alerts_in_xdr_command
    Then
        - Did not find alerts to update - raise an error
    """
    from CortexXDRIR import Client, update_alerts_in_xdr_command

    xdrIr_client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=10, proxy=False)
    http_request = mocker.patch.object(xdrIr_client, "_http_request")
    http_request.return_value = {"reply": {"alerts_ids": []}}
    args = {"alert_ids": "1,2,3", "severity": "high", "status": "resolved_threat_handled", "comment": "fixed from test"}
    with pytest.raises(DemistoException) as e:
        update_alerts_in_xdr_command(xdrIr_client, args)
    assert e.value.message == "Could not find alerts to update, please make sure you used valid alert IDs."


def test_update_alerts_in_xdr_command_invalid_response_no_reply(mocker):
    """
    Given:
        -  an XDR client
        - arguments (incident_id)
    When
        - Running update_alerts_in_xdr_command
    Then
        - Verify that if the incident id is not found, it returns an error.
    """
    from CortexXDRIR import Client, update_alerts_in_xdr_command

    xdrIr_client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=10, proxy=False)
    http_request = mocker.patch.object(xdrIr_client, "_http_request")
    http_request.return_value = {"alerts_ids": ["1", "2", "3"]}
    args = {"alert_ids": "1,2,3", "severity": "high", "status": "resolved_threat_handled", "comment": "fixed from test"}
    with pytest.raises(DemistoException) as e:
        update_alerts_in_xdr_command(xdrIr_client, args)
    assert e.value.message == (
        "Parse Error. Response not in format, can't find reply key. The response {'alerts_ids': ['1', '2', '3']}."
    )


def test_update_alerts_in_xdr_command_invalid_response_no_alerts_ids(mocker):
    """
    Given:
        -  an XDR client
        - arguments (incident_id)
    When
        - Running update_alerts_in_xdr_command
    Then
        - Verify that if the incident id is not found, it returns an error.
    """
    from CortexXDRIR import Client, update_alerts_in_xdr_command

    xdrIr_client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=10, proxy=False)
    http_request = mocker.patch.object(xdrIr_client, "_http_request")
    http_request.return_value = {"reply": {"alerts_ids": []}}
    args = {"alert_ids": "1,2,3", "severity": "high", "status": "resolved_threat_handled", "comment": "fixed from test"}
    with pytest.raises(DemistoException) as e:
        update_alerts_in_xdr_command(xdrIr_client, args)
    assert e.value.message == "Could not find alerts to update, please make sure you used valid alert IDs."


@pytest.mark.parametrize(
    "incident_changed, delta", [(True, {"CortexXDRIRstatus": "resolved", "close_reason": "False Positive"}), (False, {})]
)
def test_update_remote_system_command_update_alerts(mocker, incident_changed, delta):
    """
    Given:
        - an XDR client
        - arguments (incident fields)
    When
        - update_remote_system_command which triggers Running update_alerts_in_xdr_command
    Then
        - Verify alerts related to incident have been changed when closing the incident
    """
    from CortexXDRIR import Client, update_remote_system_command

    client = Client(
        base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False, params={"close_alerts_in_xdr": True}
    )
    data = {"CortexXDRIRstatus": "resolved", "status": "test"}
    expected_remote_id = "remote_id"
    args = {
        "remoteId": expected_remote_id,
        "data": data,
        "entries": [],
        "incidentChanged": incident_changed,
        "delta": delta,
        "status": 2,
    }
    with patch("CortexXDRIR.update_incident_command") as mock_update_incident_command:
        get_incident_extra_data_mock = mocker.patch.object(client, "get_incident_extra_data")
        get_incident_extra_data_mock.return_value = {"alerts": {"data": [{"alert_id": "123"}]}}
        mock_update_incident_command.return_value = {}
        http_request_mock = mocker.patch.object(client, "update_alerts_in_xdr_request")
        http_request_mock.return_value = "1,2,3"
        update_remote_system_command(client, args)


def test_update_alerts_in_xdr_request_called_with():
    """
    Given:
        - an XDR client
        - arguments (incident fields)
    When
        - update_alerts_in_xdr_request is called
    Then
        - the http request is called with the right args
    """
    alerts_ids = "1,2,3"
    severity = "High"
    status = "resolved"
    comment = "i am a test"
    from CortexXDRIR import Client

    client = Client(
        base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False, params={"close_alerts_in_xdr": True}
    )
    with patch.object(client, "_http_request") as mock_http_request, patch("CortexXDRIR.get_headers") as get_headers_mock:
        mock_http_request.return_value = {"reply": {"alerts_ids": alerts_ids}}
        get_headers_mock.return_value = {
            "x-xdr-timestamp": 123,
            "x-xdr-nonce": 456,
            "x-xdr-auth-id": str(678),
            "Authorization": 123,
        }
        client.update_alerts_in_xdr_request(alerts_ids, severity, status, comment)
        mock_http_request.assert_called_once_with(
            method="POST",
            url_suffix="/alerts/update_alerts",
            json_data={
                "request_data": {
                    "alert_id_list": "1,2,3",
                    "update_data": {"severity": "High", "status": "resolved", "comment": "i am a test"},
                }
            },
            headers={"x-xdr-timestamp": 123, "x-xdr-nonce": 456, "x-xdr-auth-id": "678", "Authorization": 123},
            timeout=120,
        )


def test_update_alerts_in_xdr_request_invalid_response():
    """
    Given:
        - an XDR client
        - arguments (incident fields)
    When
        - update_alerts_in_xdr_request is called
    Then
        - response is not in format-  raise an error
    """
    alerts_ids = "1,2,3"
    severity = "High"
    status = "resolved"
    comment = "i am a test"
    from CortexXDRIR import Client

    client = Client(
        base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False, params={"close_alerts_in_xdr": True}
    )
    with (
        patch.object(client, "_http_request") as mock_http_request,
        patch("CortexXDRIR.get_headers") as get_headers_mock,
        pytest.raises(DemistoException) as e,
    ):
        mock_http_request.return_value = {"replys": {"alerts_ids": alerts_ids}}
        get_headers_mock.return_value = {
            "x-xdr-timestamp": 123,
            "x-xdr-nonce": 456,
            "x-xdr-auth-id": str(678),
            "Authorization": 123,
        }
        client.update_alerts_in_xdr_request(alerts_ids, severity, status, comment)
    assert e.value.message == (
        "Parse Error. Response not in format, can't find reply key. The response {'replys': {'alerts_ids': '1,2,3'}}."
    )


def test_update_alerts_in_xdr_command():
    """
    Given:
        - an XDR client
        - arguments (incident fields)
    When
        - test_update_alerts_in_xdr_command is called
    Then
        - raises an error since there is no field to update
    """
    from CommonServerPython import DemistoException
    from CortexXDRIR import Client, update_alerts_in_xdr_command

    args = {"alert_ids": "1"}
    client = Client(
        base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False, params={"close_alerts_in_xdr": True}
    )
    with pytest.raises(DemistoException) as e:
        update_alerts_in_xdr_command(client, args)
    assert e.value.message == "Can not find a field to update for alerts ['1'], please fill in severity/status/comment."


def test_main(mocker):
    """
    Given:
        - Only the required params in the configuration.
    When:
        - Running a command.
    Then:
        - Validate that the code executes gracefully.
    """
    from CortexXDRIR import main

    mocker.patch.object(demisto, "params", return_value={"url": "test_url"})
    mocker.patch.object(demisto, "command", return_value="test-module")
    mock_client = mocker.patch("CortexXDRIR.Client", autospec=True)
    mock_client.test_module.return_value = "ok"
    main()


@freeze_time("1993-06-17 11:00:00 GMT")
def test_core_http_request_xpanse_tenant(mocker):
    """
    Unit test to verify behavior in Xpanse tenants on the Xsiam platform with XSOAR Marketplace.

    This test ensures that when working with Xpanse tenants on the Xsiam platform integrated with the
    XSOAR Marketplace, the http_request function from CommonServerPython is used instead of _apiCall,
    as required in Xsiam tenants (CIAC-10878).

    Given:
        - Only the required params in the configuration.
    When:
        - Running a get_incidents to test the http_request function in CoreIRApiModule.
    Then:
        - Should fail since command '_apiCall' is not available via engine.
    """
    from CommonServerPython import BaseClient
    from CortexXDRIR import Client

    base_url = urljoin("dummy_url", "/public_api/v1")
    client = Client(base_url=base_url, proxy=False, verify=False, timeout=120, params=False)
    mocker.patch("CoreIRApiModule.FORWARD_USER_RUN_RBAC", new=False)
    mocker.patch.object(demisto, "_apiCall", return_value=Exception("command '_apiCall' is not available via engine (85)"))
    mocker.patch.object(BaseClient, "_http_request", return_value={"reply": {"incidents": [{"incident": {"incident_id": "1"}}]}})
    res = client.get_incidents(incident_id_list=["1"])
    assert res == [{"incident": {"incident_id": "1"}}]


def test_get_xsoar_close_reasons(mocker):
    mock_response = {
        "body": '{"sysConf":{"incident.closereasons":"CustomReason1, CustomReason 2, Foo","versn":40},"defaultMap":{}}\n',
        "headers": {
            "Content-Length": ["104"],
            "X-Xss-Protection": ["1; mode=block"],
            "X-Content-Type-Options": ["nosniff"],
            "Strict-Transport-Security": ["max-age=10886400000000000; includeSubDomains"],
            "Vary": ["Accept-Encoding"],
            "Server-Timing": ["7"],
            "Date": ["Wed, 03 Jul 2010 09:11:35 GMT"],
            "X-Frame-Options": ["DENY"],
            "Content-Type": ["application/json"],
        },
        "status": "200 OK",
        "statusCode": 200,
    }
    mocker.patch.object(demisto, "internalHttpRequest", return_value=mock_response)
    assert get_xsoar_close_reasons() == list(XSOAR_RESOLVED_STATUS_TO_XDR.keys()) + ["CustomReason1", "CustomReason 2", "Foo"]


@freeze_time("1970-01-01 00:00:00.100")
def test_fetch_incidents_dedup():
    """
    Unit test to verify that incidents that occur in the same instant are not not missed or duplicated.

    Given:
        - Two incidents occur in the same instant.
    When:
        - Fetching incidents.
    Then:
        - Assert no incidents are missed or duplicated.
    """
    from CortexXDRIR import fetch_incidents

    last_run = {"time": 0}

    class MockClient:
        _incidents = load_test_data("./test_data/get_incidents_list_dedup.json")

        def save_modified_incidents_to_integration_context(self): ...

        def get_multiple_incidents_extra_data(self, gte_creation_time_milliseconds=0, limit=100, **_):
            return [inc for inc in self._incidents if inc["creation_time"] >= gte_creation_time_milliseconds][:limit]

    mock_client = MockClient()

    last_run, result_1 = fetch_incidents(
        client=mock_client,
        first_fetch_time="3 days",
        integration_instance={},
        exclude_artifacts=True,
        last_run=last_run,
        max_fetch=2,
    )

    assert len(result_1) == 2
    assert "XDR Incident 1" in result_1[0]["name"]
    assert "XDR Incident 2" in result_1[1]["name"]
    assert last_run["time"] == 100000001
    assert last_run["dedup_incidents"] == ["2"]

    last_run, result_2 = fetch_incidents(
        client=mock_client,
        first_fetch_time="3 days",
        integration_instance={},
        exclude_artifacts=True,
        last_run=last_run,
        max_fetch=2,
    )

    assert len(result_2) == 2
    assert "XDR Incident 3" in result_2[0]["name"]
    assert "XDR Incident 4" in result_2[1]["name"]
    assert last_run["time"] == 100000001
    assert last_run["dedup_incidents"] == ["2", "3", "4"]

    last_run, result_3 = fetch_incidents(
        client=mock_client,
        first_fetch_time="3 days",
        integration_instance={},
        exclude_artifacts=True,
        last_run=last_run,
        max_fetch=2,
    )

    assert len(result_3) == 2
    assert "XDR Incident 5" in result_3[0]["name"]
    assert "XDR Incident 6" in result_3[1]["name"]
    assert last_run["time"] == 100000002
    assert last_run["dedup_incidents"] == ["6"]

    # run empty test and assert last_run stays the same
    old_last_run = last_run.copy()

    last_run, empty_result = fetch_incidents(
        client=mock_client,
        first_fetch_time="3 days",
        integration_instance={},
        exclude_artifacts=True,
        last_run=last_run,
        max_fetch=2,
    )

    assert empty_result == []
    assert last_run == old_last_run


@freeze_time("2020-11-18T13:20:00.00000", tz_offset=0)
def test_get_modified_remote_data_default_xdr_delay(mocker):
    """
    Given:
        - an XDR client
        - arguments - lastUpdate time
        - raw incidents (result of client.get_incidents)
        - xdr_delay = None
    When
        - running get_modified_remote_data_command
    Then
        - the method is returning a list of incidents IDs that were modified after adding xdr_delay
    """
    from CommonServerPython import BaseClient
    from CortexXDRIR import Client, get_modified_remote_data_command

    mocker.patch.object(demisto, "getIntegrationContext")
    mocker.patch.object(
        BaseClient,
        "_http_request",
        return_value={"reply": {"total_count": 0, "result_count": 0, "incidents": [], "restricted_incident_ids": []}},
    )
    previous_last_update_time = "2020-11-18T13:15:00.000"
    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)

    modified_incidents_empty, new_last_run_time_empty = get_modified_remote_data_command(
        client,
        {
            "lastUpdate": previous_last_update_time,
        },
        previous_last_update_time,
    )

    assert not modified_incidents_empty.modified_incident_ids
    assert new_last_run_time_empty == "2020-11-18 13:19:00.001"


@freeze_time("2020-11-18T13:20:00.00000", tz_offset=0)
def test_get_modified_remote_data_two_minutes_xdr_delay(mocker):
    """
    Given:
        - an XDR client
        - arguments - lastUpdate time
        - raw incidents (result of client.get_incidents)
        - xdr_delay = 2 minutes
    When
        - running get_modified_remote_data_command
    Then
        - the method is returning a list of incidents IDs that were modified after adding xdr_delay
    """
    from CommonServerPython import BaseClient
    from CortexXDRIR import Client, get_modified_remote_data_command

    mocker.patch.object(demisto, "getIntegrationContext")
    mocker.patch.object(BaseClient, "_http_request", return_value=load_test_data("./test_data/get_incidents_list.json"))
    previous_last_update_time = "2020-11-18T13:15:00.000"
    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)

    incidents_response, new_last_time_stamp = get_modified_remote_data_command(
        client, {"lastUpdate": previous_last_update_time}, previous_last_update_time, xdr_delay=2
    )

    assert new_last_time_stamp == "2020-11-18 13:18:00.001"
    assert incidents_response.modified_incident_ids == ["1", "2"]


@freeze_time("2020-11-18T13:20:00.00000", tz_offset=0)
def test_mirror_in_empty_last_update(mocker):
    """
    Given:
        - an XDR client
        - Empty mirror-in args - lastUpdate time = '' (e.g. {'lastUpdate': ''}) may happen the first mirror-in iteration
        - raw incidents (result of client.get_incidents)
    When
        - Running get_modified_remote_data_command function
    Then
        - Make sure we set a default last_update time.
    """
    from CommonServerPython import BaseClient
    from CortexXDRIR import Client, get_modified_remote_data_command

    mocker.patch.object(demisto, "getIntegrationContext")
    mocker.patch.object(BaseClient, "_http_request", return_value=load_test_data("./test_data/get_incidents_list.json"))
    mock_debug = mocker.patch.object(demisto, "debug")

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    _, _ = get_modified_remote_data_command(client, {"lastUpdate": ""})

    expected_log = "Mirror last update is: last_update='' will set it to default_last_update='2020-11-18 13:18:00'"
    assert mock_debug.call_args_list[1].args[0] == expected_log
    assert "last_update='2020-11-18 13:18:00'" in mock_debug.call_args_list[2].args[0]


def test_mirror_in_wrong_last_update(mocker):
    """
    Given:
        - an XDR client
        - Wrong mirror-in args - lastUpdate time = 'abcdefg' (e.g. {'lastUpdate': 'abcdefg'})
        - raw incidents (result of client.get_incidents)
    When
        - Running get_modified_remote_data_command function
    Then
        - Make sure we raise an exception with the expected message.
    """
    from CommonServerPython import BaseClient
    from CortexXDRIR import Client, get_modified_remote_data_command

    mocker.patch.object(demisto, "getIntegrationContext")
    mocker.patch.object(BaseClient, "_http_request", return_value=load_test_data("./test_data/get_incidents_list.json"))

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    with pytest.raises(DemistoException) as e:
        _, _ = get_modified_remote_data_command(client, {"lastUpdate": "abcdefg"})

    assert e.value.message == "Failed to parse last_update='abcdefg' got last_update_utc=None"


def test_get_distribution_url_command_without_download():
    """
    Given:
        - `download_package` argument set to False.
    When:
        - Calling `get_distribution_url_command` without downloading the package.
    Then:
        - Should return a CommandResults object with the distribution URL and no file download.
    """
    from CoreIRApiModule import get_distribution_url_command

    client = MagicMock()
    client.get_distribution_url = MagicMock(return_value="https://example.com/distribution")

    args = {
        "distribution_id": "12345",
        "package_type": "x64",
        "download_package": "false",
        "integration_context_brand": "PaloAltoNetworksXDR",
    }

    result = get_distribution_url_command(client, args)
    client.get_distribution_url.assert_called_once_with("12345", "x64")
    assert isinstance(result, CommandResults)
    assert result.outputs == {"id": "12345", "url": "https://example.com/distribution"}
    assert result.outputs_prefix == "PaloAltoNetworksXDR.Distribution"
    assert result.outputs_key_field == "id"
    assert "[Distribution URL](https://example.com/distribution)" in result.readable_output


def test_get_distribution_url_command_with_download(mocker):
    """
    Given:
        - `download_package` set to True.
    When:
        - Calling `get_distribution_url_command` with downloading the package.
    Then:
        - Should return a list with CommandResults for the distribution URL and the downloaded file information.
    """
    from CoreIRApiModule import get_distribution_url_command

    client = MagicMock()
    client.get_distribution_url = MagicMock(return_value="https://example.com/distribution")
    client._http_request = MagicMock(return_value=b"mock_binary_data")

    args = {
        "distribution_id": "12345",
        "package_type": "x64",
        "download_package": "true",
        "integration_context_brand": "PaloAltoNetworksXDR",
    }
    mocker.patch(
        "CortexXDRIR.fileResult",
        return_value={
            "Contents": "",
            "ContentsFormat": "text",
            "Type": 3,
            "File": "xdr-agent-install-package.msi",
            "FileID": "11111",
        },
    )
    result = get_distribution_url_command(client, args)
    client.get_distribution_url.assert_called_once_with("12345", "x64")
    client._http_request.assert_called_once_with(method="GET", full_url="https://example.com/distribution", resp_type="content")
    assert isinstance(result, list)
    assert len(result) == 2
    command_result = result[1]
    assert isinstance(command_result, CommandResults)
    assert command_result.outputs == {"id": "12345", "url": "https://example.com/distribution"}
    assert command_result.outputs_prefix == "PaloAltoNetworksXDR.Distribution"
    assert command_result.outputs_key_field == "id"
    assert "Installation package downloaded successfully." in command_result.readable_output


def test_get_distribution_url_command_without_download_not_supported_type():
    """
    Given:
        - `download_package` argument set to True but package_type is not x64 or x86.
    When:
        - Calling `get_distribution_url_command` without downloading the package.
    Then:
        - Should raise a demisto error.
    """
    from CoreIRApiModule import get_distribution_url_command

    client = MagicMock()
    client.get_distribution_url = MagicMock(return_value="https://example.com/distribution")

    args = {
        "distribution_id": "12345",
        "package_type": "sh",
        "download_package": "true",
        "integration_context_brand": "PaloAltoNetworksXDR",
    }
    with pytest.raises(DemistoException) as e:
        get_distribution_url_command(client, args)
    client.get_distribution_url.assert_called_once_with("12345", "sh")
    assert e.value.message == "`download_package` argument can be used only for package_type 'x64' or 'x86'."


def test_handle_incoming_incident(capfd, mocker):
    """
    Given:
        - incident data of resolved incident
    When
        - Handling incoming closing-incident (handle_incoming_closing_incident(...) executed).
    Then
        - a resolved entry is being added
    """
    from CommonServerPython import EntryFormat, EntryType
    from CortexXDRIR import handle_incoming_incident

    custom_mapping = (
        "Known Issue=Other,Duplicate Incident=Duplicate,False Positive=False Positive,"
        "True Positive=Resolved,Security Testing=Other,Other=Other"
    )
    mocker.patch.object(
        demisto, "params", return_value={"mirror_direction": "Both", "custom_xdr_to_xsoar_close_reason_mapping": custom_mapping}
    )

    for xdr_reopen_reason in XDR_OPEN_STATUS_TO_XSOAR:
        incident_data = load_test_data("./test_data/resolved_incident_data.json")
        # Set incident status to be tested reopen-reason.
        incident_data["status"] = xdr_reopen_reason

        # Overcoming expected non-empty stderr test failures (Errors are submitted to stderr when improper mapping is provided).
        with capfd.disabled():
            reopen_entry = handle_incoming_incident(incident_data)
        assert reopen_entry == {
            "Type": EntryType.NOTE,
            "Contents": {"dbotIncidentReopen": True},
            "ContentsFormat": EntryFormat.JSON,
        }


def test_get_remote_data_command_exclude_fields(mocker):
    """
    Given:
        - An XDR client with base URL, headers, and mock HTTP requests
        - Arguments (`id` set to 1 and `lastUpdate` set to 0, which is lower than incident modification time)
    When:
        - Running `get_remote_data_command` with different combinations of `exclude_artifacts`,
        `excluded_alert_fields`, and `remove_nulls_from_alerts` arguments
    Then:
        - The correct `POST` request is made to the `/incidents/get_multiple_incidents_extra_data/`
        endpoint with the appropriate parameters
        - The request data contains correct filters, exclusions, and sorting options based on the provided arguments
    """
    from CortexXDRIR import Client, get_remote_data_command

    client = Client(base_url=f"{XDR_URL}/public_api/v2", verify=False, timeout=120, proxy=False)
    args = {"id": 1, "lastUpdate": 0}
    mocker.patch.object(Client, "headers", return_value={"Authorization": "Bearer test_token"})
    # make sure get-extra-data is returning an incident
    mocker.patch("CortexXDRIR.get_last_mirrored_in_time", return_value=0)
    mocker.patch("CortexXDRIR.check_if_incident_was_modified_in_xdr", return_value=True)
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    client._http_request = MagicMock()

    # Test case 1: no excluded data
    get_remote_data_command(client, args)
    client._http_request.assert_called_with(
        method="POST",
        url_suffix="/incidents/get_multiple_incidents_extra_data/",
        json_data={
            "request_data": {
                "search_to": 100,
                "sort": {"field": "creation_time", "keyword": "asc"},
                "full_alert_fields": True,
                "search_from": 0,
                "filters": [{"field": "incident_id_list", "operator": "in", "value": ["1"]}],
            }
        },
        headers=client.headers,
        timeout=120,
    )

    # Test case 2: With excluded_alert_fields
    excluded_alert_fields = ["fieldA", "fieldB"]
    get_remote_data_command(client, args, excluded_alert_fields=excluded_alert_fields)
    client._http_request.assert_called_with(
        method="POST",
        url_suffix="/incidents/get_multiple_incidents_extra_data/",
        json_data={
            "request_data": {
                "search_to": 100,
                "sort": {"field": "creation_time", "keyword": "asc"},
                "full_alert_fields": True,
                "search_from": 0,
                "alert_fields_to_exclude": ["fieldA", "fieldB"],
                "filters": [{"field": "incident_id_list", "operator": "in", "value": ["1"]}],
            }
        },
        headers=client.headers,
        timeout=120,
    )

    # Test case 3: With remove_nulls_from_alerts
    get_remote_data_command(client, args, remove_nulls_from_alerts=True)
    client._http_request.assert_called_with(
        method="POST",
        url_suffix="/incidents/get_multiple_incidents_extra_data/",
        json_data={
            "request_data": {
                "search_to": 100,
                "sort": {"field": "creation_time", "keyword": "asc"},
                "full_alert_fields": True,
                "search_from": 0,
                "drop_nulls": True,
                "filters": [{"field": "incident_id_list", "operator": "in", "value": ["1"]}],
            }
        },
        headers=client.headers,
        timeout=120,
    )

    # Test case 5: With remove_nulls_from_alerts, excluded_alert_fields
    get_remote_data_command(client, args, remove_nulls_from_alerts=True, excluded_alert_fields=excluded_alert_fields)
    client._http_request.assert_called_with(
        method="POST",
        url_suffix="/incidents/get_multiple_incidents_extra_data/",
        json_data={
            "request_data": {
                "search_to": 100,
                "sort": {"field": "creation_time", "keyword": "asc"},
                "full_alert_fields": True,
                "search_from": 0,
                "alert_fields_to_exclude": ["fieldA", "fieldB"],
                "drop_nulls": True,
                "filters": [{"field": "incident_id_list", "operator": "in", "value": ["1"]}],
            }
        },
        headers=client.headers,
        timeout=120,
    )


@pytest.fixture
def mock_client():
    from CortexXDRIR import Client

    mock = MagicMock(Client)
    mock.get_multiple_incidents_extra_data = MagicMock()
    return mock


def test_fetch_incidents_multiple_incidents_extra_data_with_excluded_fields(mock_client):
    """
    Given:
        - An XDR client.
        - Parameters for fetching incidents including `exclude_artifacts`, `excluded_alert_fields`,
          and `remove_nulls_from_alerts`.
    When:
        - Running `fetch_incidents` to fetch multiple incidents with provided parameters.
    Then:
        - The correct call is made to `get_multiple_incidents_extra_data` with expected arguments.
        - The call parameters correctly reflect the input values, such as filters, exclusions,
          and sorting options.
    """
    from CortexXDRIR import fetch_incidents

    # Prepare test inputs
    first_fetch_time = "2023-01-01T00:00:00Z"
    integration_instance = "test_integration"
    last_run = {"time": 0, "incidents_from_previous_run": [], "dedup_incidents": []}
    statuses = ["open"]
    starred = False
    starred_incidents_fetch_window = None
    excluded_alert_fields = ["fieldA", "fieldB"]
    remove_nulls_from_alerts = True
    max_fetch = 10

    fetch_incidents(
        mock_client,
        first_fetch_time=first_fetch_time,
        integration_instance=integration_instance,
        last_run=last_run,
        exclude_artifacts=False,
        max_fetch=max_fetch,
        statuses=statuses,
        starred=starred,
        starred_incidents_fetch_window=starred_incidents_fetch_window,
        excluded_alert_fields=excluded_alert_fields,
        remove_nulls_from_alerts=remove_nulls_from_alerts,
    )
    mock_client.get_multiple_incidents_extra_data.assert_called_with(
        gte_creation_time_milliseconds=0,
        statuses=statuses,
        alert_sources=None,
        limit=max_fetch + len(last_run["dedup_incidents"]),
        starred=starred,
        starred_incidents_fetch_window=None,
        exclude_artifacts=False,
        excluded_alert_fields=excluded_alert_fields,
        remove_nulls_from_alerts=remove_nulls_from_alerts,
    )


def test_fetch_incidents_incidents_extra_datat_with_excluded_fields(mocker):
    """
    Given:
        - An XDR client.
        - Parameters for fetching incidents including `exclude_artifacts`, `excluded_alert_fields`,
          and `remove_nulls_from_alerts`.
    When:
        - Running `fetch_incidents` to fetch multiple incidents with provided parameters.
    Then:
        - The correct call is made to `get_multiple_incidents_extra_data` with expected arguments.
        - The call parameters correctly reflect the input values, such as filters, exclusions,
          and sorting options.
    """
    from CortexXDRIR import Client, fetch_incidents

    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    client = Client(base_url=f"{XDR_URL}/public_api/v2", verify=False, timeout=120, proxy=False)
    first_fetch_time = "2023-01-01T00:00:00Z"
    integration_instance = "test_integration"
    last_run = {"time": 0, "incidents_from_previous_run": [], "dedup_incidents": []}
    statuses = ["open"]
    starred = False
    starred_incidents_fetch_window = None
    excluded_alert_fields = ["fieldA", "fieldB"]
    remove_nulls_from_alerts = True
    max_fetch = 10

    raw_incident = load_test_data("./test_data/get_multiple_incidents_extra_data.json").get("reply", {}).get("incidents")[0]
    raw_incident["incident"]["alert_count"] = 10000
    raw_incident["incident"]["incident_id"] = 11

    mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=[raw_incident])
    mock_get_incident_extra_data = mocker.patch.object(Client, "get_incident_extra_data", return_value=raw_incident)
    fetch_incidents(
        client,
        first_fetch_time=first_fetch_time,
        integration_instance=integration_instance,
        last_run=last_run,
        exclude_artifacts=False,
        max_fetch=max_fetch,
        statuses=statuses,
        starred=starred,
        starred_incidents_fetch_window=starred_incidents_fetch_window,
        excluded_alert_fields=excluded_alert_fields,
        remove_nulls_from_alerts=remove_nulls_from_alerts,
    )
    # Assume the alert count is above ALERTS_LIMIT_PER_INCIDENTS
    mock_get_incident_extra_data.assert_called_with(
        incident_id=11,
        exclude_artifacts=False,
        excluded_alert_fields=excluded_alert_fields,
        remove_nulls_from_alerts=remove_nulls_from_alerts,
    )


def test_handle_excluded_data_param_old_param():
    """
    Given:
        - The `excluded_data_from_alerts` parameter with various combinations of fields to exclude.
    When:
        - Calling the `handle_excluded_data_from_alerts_param` function.
    Then:
        - Ensure that the function correctly separates `null_values` from the rest of the exclusions.
        - Verify that the returned tuple matches the expected exclusions list and boolean value for `null_values`.
    """
    from CortexXDRIR import handle_excluded_data_from_alerts_param

    excluded_data_from_alerts = ["a", "b"]
    assert handle_excluded_data_from_alerts_param(excluded_data_from_alerts) == (["a", "b"], False)
    excluded_data_from_alerts = ["null_values", "b"]
    assert handle_excluded_data_from_alerts_param(excluded_data_from_alerts) == (["b"], True)


def test_extract_paths_and_names_valid_mapping():
    """
    Given:
        - Dictionary mapping file paths to file names
    When:
        - Calling extract_paths_and_names
    Then:
        - Returns tuple with separate lists of paths and names
    """
    from CortexXDRIR import extract_paths_and_names

    paths = ["C:\\folder\\file.exe", "/home/user/script.py", "document.txt"]

    file_paths, file_names = extract_paths_and_names(paths)

    assert set(file_paths) == {"C:\\folder\\file.exe", "/home/user/script.py", "document.txt"}
    assert set(file_names) == {"file.exe", "script.py", "document.txt"}
    assert len(file_paths) == len(file_names) == 3


def test_extract_paths_and_names_empty_mapping():
    """
    Given:
        - Empty dictionary
    When:
        - Calling extract_paths_and_names
    Then:
        - Returns tuple with empty lists
    """
    from CortexXDRIR import extract_paths_and_names

    paths = []
    file_paths, file_names = extract_paths_and_names(paths)

    assert file_paths == []
    assert file_names == []


def test_extract_paths_and_names_single_item():
    """
    Given:
        - Dictionary with single mapping
    When:
        - Calling extract_paths_and_names
    Then:
        - Returns tuple with single item lists
    """
    from CortexXDRIR import extract_paths_and_names

    paths = ["C:\\test\\file.exe"]
    file_paths, file_names = extract_paths_and_names(paths)

    assert file_paths == ["C:\\test\\file.exe"]
    assert file_names == ["file.exe"]


def test_api_key_list_command(requests_mock):
    """
    Given:
        - an XDR client
        - arguments (api_id, role, expires_before, expires_after)
    When
        - Running api_key_list_command
    Then
        - Verify the returned result is as we expected
    """
    from CortexXDRIR import Client, api_key_list_command

    api_keys_response = load_test_data("./test_data/get_api_keys.json")
    requests_mock.post(f"{XDR_URL}/public_api/v1/api_keys/get_api_keys/", json=api_keys_response)

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {
        "api_id": "1",
        "role": "Admin",
        "expires_before": "2024-01-01T00:00:00Z",
        "expires_after": "2020-01-01T00:00:00Z",
    }

    response = api_key_list_command(client, args)

    assert response.outputs == api_keys_response["reply"]["DATA"]
    assert response.outputs_prefix == "PaloAltoNetworksXDR.APIKeyData"
    assert "API Keys" in response.readable_output


def test_api_key_delete_command(requests_mock):
    """
    Given:
        - an XDR client
        - arguments (api_id)
    When
        - Running api_key_delete_command
    Then
        - Verify the returned result is as we expected
    """
    from CortexXDRIR import Client, api_key_delete_command

    requests_mock.post(f"{XDR_URL}/public_api/v1/api_keys/delete/", json={"reply": "ok"})

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"api_id": "1,2"}

    response = api_key_delete_command(client, args)

    assert response.readable_output == "API Keys deleted successfully."


@freeze_time("1993-06-17 11:00:00 GMT")
def test_fetch_incidents_name_generation(mocker):
    """
    Given:
        - Raw incidents from XDR (V4 with incident_name and Legacy without it)
    When:
        - Running fetch_incidents
    Then:
        - Verify the incident name is generated correctly for both cases
    """
    from CortexXDRIR import Client, fetch_incidents

    # 1. XDR V4 (has incident_name)
    # 2. XDR Legacy (no incident_name, has description)
    raw_incidents = [
        {
            "incident": {
                "incident_id": "100",
                "incident_name": "V4 Incident Name",
                "creation_time": 740314800000,
                "description": "V4 Description",
            }
        },
        {"incident": {"incident_id": "200", "creation_time": 740314800000, "description": "Legacy Description"}},
    ]

    mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=raw_incidents)
    mocker.patch.object(Client, "save_modified_incidents_to_integration_context")
    mocker.patch.object(demisto, "params", return_value={"exclude_fields": False, "mirror_direction": "Incoming"})
    mocker.patch("CortexXDRIR.ALERTS_LIMIT_PER_INCIDENTS", new=50)

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)

    _, incidents = fetch_incidents(client, "3 month", "MyInstance", exclude_artifacts=False, last_run={})

    assert len(incidents) == 2
    assert incidents[0]["name"] == "XDR Incident 100 - V4 Incident Name"
    assert incidents[1]["name"] == "XDR Incident 200 - Legacy Description"


def test_get_asset_list_command(mocker):
    """
    Given:
        - asset_id_list in args
    When:
        - Running get_asset_list_command
    Then:
        - Verify the client.get_asset is called and results are correct with rich data
    """
    from CortexXDRIR import Client, get_asset_list_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"asset_id": "asset1,asset2"}
    mock_assets = [
        {
            "xdm.asset.id": "asset1",
            "xdm.asset.name": "name1",
            "xdm.asset.related_issues.critical_assets": 5,
            "xdm.asset.related_issues.critical_issues": 10,
            "xdm.asset.first_observed": 1609459200000,
            "xdm.asset.last_observed": 1609545600000,
        },
        {
            "xdm.asset.id": "asset2",
            "xdm.asset.name": "name2",
            "xdm.asset.related_issues.critical_assets": 0,
            "xdm.asset.related_issues.critical_issues": 1,
            "xdm.asset.first_observed": 1609459200000,
            "xdm.asset.last_observed": 1609545600000,
        },
    ]
    mocker.patch.object(Client, "get_asset", side_effect=[[mock_assets[0]], [mock_assets[1]]])

    res = get_asset_list_command(client, args)
    assert isinstance(res.outputs, list)
    assert len(res.outputs) == 2
    assert res.outputs[0]["xdm_asset_id"] == "asset1"
    assert res.outputs[1]["xdm_asset_id"] == "asset2"
    assert res.outputs[0]["xdm_asset_related_issues_critical_assets"] == 5
    assert "Cortex XDR Assets" in res.readable_output
    assert "asset1" in res.readable_output
    assert "name1" in res.readable_output
    assert "asset2" in res.readable_output
    assert "name2" in res.readable_output


def test_get_asset_list_command_list(mocker):
    """
    Given:
        - No asset_id in args, but filter and sort
    When:
        - Running get_asset_list_command
    Then:
        - Verify the client.list_assets is called and results are correct with rich data
    """
    from CortexXDRIR import Client, get_asset_list_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {
        "filter_json": '{"field": "xdm.asset.name", "operator": "contains", "value": "test"}',
        "sort_field": "xdm.asset.name",
        "sort_order": "DESC",
        "limit": "2",
    }
    mock_assets = [
        {
            "xdm.asset.id": "asset1",
            "xdm.asset.name": "test-asset-1",
            "xdm.asset.related_issues.critical_assets": 1,
            "xdm.asset.related_issues.critical_issues": 2,
            "xdm.asset.first_observed": 1609459200000,
            "xdm.asset.last_observed": 1609545600000,
        },
        {
            "xdm.asset.id": "asset2",
            "xdm.asset.name": "test-asset-2",
            "xdm.asset.related_issues.critical_assets": 0,
            "xdm.asset.related_issues.critical_issues": 0,
            "xdm.asset.first_observed": 1609459200000,
            "xdm.asset.last_observed": 1609545600000,
        },
    ]
    mocker.patch.object(Client, "list_assets", return_value=mock_assets)

    res = get_asset_list_command(client, args)
    assert isinstance(res.outputs, list)
    assert len(res.outputs) == 2
    assert res.outputs[0]["xdm_asset_id"] == "asset1"
    assert res.outputs[1]["xdm_asset_name"] == "test-asset-2"
    assert "Cortex XDR Assets" in res.readable_output
    assert "test-asset-1" in res.readable_output


def test_get_asset_schema_command(mocker):
    """
    Given:
        - No args
    When:
        - Running get_asset_schema_command
    Then:
        - Verify the client.get_asset_schema is called and results are correct
    """
    from CortexXDRIR import Client, get_asset_schema_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_schema = [
        {"name": "xdm.asset.id", "type": "string", "description": "Asset ID"},
        {"name": "xdm.asset.name", "type": "string", "description": "Asset Name"},
        {"name": "xdm.asset.status", "type": "enum", "description": "Asset Status"},
    ]
    mocker.patch.object(Client, "get_asset_schema", return_value=mock_schema)

    res = get_asset_schema_command(client, {})
    assert isinstance(res.outputs, list)
    assert res.outputs == mock_schema
    assert len(res.outputs) == 3
    assert res.outputs[0]["name"] == "xdm.asset.id"
    assert res.outputs[2]["type"] == "enum"
    assert "Cortex XDR Asset Schema" in res.readable_output


def test_get_asset_schema_field_options_command(mocker):
    """
    Given:
        - field_name in args
    When:
        - Running get_asset_schema_field_options_command
    Then:
        - Verify the client.get_asset_schema_field_options is called and results are correct
    """
    from CortexXDRIR import Client, get_asset_schema_field_options_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"field_name": "xdm.asset.status"}
    mock_options = [
        {"value": "active", "description": "Active Asset"},
        {"value": "inactive", "description": "Inactive Asset"},
        {"value": "pending", "description": "Pending Asset"},
    ]
    mocker.patch.object(Client, "get_asset_schema_field_options", return_value=mock_options)

    res = get_asset_schema_field_options_command(client, args)
    assert isinstance(res.outputs, dict)
    assert res.outputs["field_name"] == "xdm.asset.status"
    assert res.outputs["options"] == mock_options
    assert len(res.outputs["options"]) == 3
    assert res.outputs["options"][0]["value"] == "active"
    assert "Cortex XDR Asset Schema Options for xdm.asset.status" in res.readable_output


def test_create_asset_group_command(mocker):
    """
    Given:
        - group_name, group_type, group_description, membership_predicate_json in args
    When:
        - Running create_asset_group_command
    Then:
        - Verify the client.create_asset_group is called and results are correct
    """
    from CortexXDRIR import Client, create_asset_group_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {
        "group_name": "group1",
        "group_type": "static",
        "group_description": "description1",
        "membership_predicate_json": '{"field": "xdm.asset.name", "operator": "eq", "value": "test"}',
    }
    mock_res = {"group_id": "g1", "group_name": "group1", "status": "created"}
    mocker.patch.object(Client, "create_asset_group", return_value=mock_res)

    res = create_asset_group_command(client, args)
    assert res.readable_output == "Asset group created successfully"
    assert res.raw_response == mock_res
    assert res.raw_response["status"] == "created"


def test_delete_asset_group_command(mocker):
    """
    Given:
        - group_id in args
    When:
        - Running delete_asset_group_command
    Then:
        - Verify the client.delete_asset_group is called
    """
    from CortexXDRIR import Client, delete_asset_group_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"group_id": "g1"}
    mocker.patch.object(Client, "delete_asset_group")

    res = delete_asset_group_command(client, args)
    assert res.readable_output == "Asset group deleted successfully."


def test_list_asset_groups_command(mocker):
    """
    Given:
        - No args
    When:
        - Running list_asset_groups_command
    Then:
        - Verify the client.list_asset_groups is called and results are correct
    """
    from CortexXDRIR import Client, list_asset_groups_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_groups = [
        {
            "XDM.ASSET_GROUP.ID": "g1",
            "XDM.ASSET_GROUP.NAME": "group1",
            "XDM.ASSET_GROUP.TYPE": "static",
            "XDM.ASSET_GROUP.DESCRIPTION": "desc1",
        },
        {
            "XDM.ASSET_GROUP.ID": "g2",
            "XDM.ASSET_GROUP.NAME": "group2",
            "XDM.ASSET_GROUP.TYPE": "dynamic",
            "XDM.ASSET_GROUP.DESCRIPTION": "desc2",
        },
    ]
    mocker.patch.object(Client, "list_asset_groups", return_value=mock_groups)

    res = list_asset_groups_command(client, {})
    assert isinstance(res.outputs, list)
    assert len(res.outputs) == 2
    assert res.outputs[0]["XDM_ASSET_GROUP_ID"] == "g1"
    assert res.outputs[1]["XDM_ASSET_GROUP_NAME"] == "group2"
    assert "Cortex XDR Asset Groups" in res.readable_output
    assert "group1" in res.readable_output
    assert "group2" in res.readable_output


def test_update_asset_group_command(mocker):
    """
    Given:
        - group_id, group_name, group_type, group_description, membership_predicate_json in args
    When:
        - Running update_asset_group_command
    Then:
        - Verify the client.update_asset_group is called
    """
    from CortexXDRIR import Client, update_asset_group_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {
        "group_id": "g1",
        "group_name": "new_name",
        "group_type": "dynamic",
        "group_description": "new_desc",
        "membership_predicate_json": '{"field": "xdm.asset.name", "operator": "contains", "value": "test"}',
    }
    mocker.patch.object(Client, "update_asset_group")

    res = update_asset_group_command(client, args)
    assert res.readable_output == "Asset group updated successfully"


def test_replace_dots_in_keys():
    """
    Given:
        - A data structure (dict, list, or primitive) containing keys with dots.
    When:
        - Calling replace_dots_in_keys.
    Then:
        - All dots in dictionary keys should be replaced with underscores.
        - Nested structures (dicts within lists, etc.) should be processed correctly.
    """
    from CortexXDRIR import replace_dots_in_keys

    # Test with a simple dictionary
    data = {"a.b": 1, "c.d.e": "value"}
    expected = {"a_b": 1, "c_d_e": "value"}
    assert replace_dots_in_keys(data) == expected

    # Test with nested dictionary
    data = {"a.b": {"c.d": 1}}
    expected = {"a_b": {"c_d": 1}}
    assert replace_dots_in_keys(data) == expected

    # Test with list of dictionaries
    data = [{"a.b": 1}, {"c.d": 2}]
    expected = [{"a_b": 1}, {"c_d": 2}]
    assert replace_dots_in_keys(data) == expected

    # Test with complex nested structure
    data = {"outer.key": [{"inner.key": 1, "another.key": {"deep.key": "deep.value"}}, "simple string"], "primitive": 123}
    expected = {"outer_key": [{"inner_key": 1, "another_key": {"deep_key": "deep.value"}}, "simple string"], "primitive": 123}
    assert replace_dots_in_keys(data) == expected

    # Test with no dots
    data = {"key": "value", "list": [1, 2, 3]}
    assert replace_dots_in_keys(data) == data

    # Test with non-dict/list input
    assert replace_dots_in_keys("string.with.dots") == "string.with.dots"
    assert replace_dots_in_keys(123) == 123


@pytest.mark.parametrize(
    "file_name, file_content",
    [
        ("test_script.py", b"print('hello world')"),
        ("script_with_spaces.py", b"import os\nos.listdir('.')"),
        ("empty_script.py", b""),
    ],
    ids=["simple-script", "multi-line-script", "empty-script"],
)
def test_automation_script_create_command(mocker, tmp_path, file_name, file_content):
    """
    Given:
        - An XDR client
        - An entry_id pointing to a file to upload as an automation script
    When:
        - Running automation_script_create_command
    Then:
        - Verify the command returns a success message
        - Verify the client.create_automation_script is called with the correct file data
    """
    from CortexXDRIR import Client, automation_script_create_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)

    # Create a temporary file to simulate the war room file
    test_file = tmp_path / file_name
    test_file.write_bytes(file_content)

    mocker.patch.object(demisto, "getFilePath", return_value={"path": str(test_file), "name": file_name})
    mock_create = mocker.patch.object(Client, "create_automation_script")

    args = {"entry_id": "test_entry_id"}
    result = automation_script_create_command(client, args)

    assert result.readable_output == "Automation script created successfully."
    mock_create.assert_called_once()
    call_args = mock_create.call_args
    files_arg = call_args[0][0] if call_args[0] else call_args[1]["files"]
    assert files_arg["file"][0] == file_name
    assert files_arg["file"][1] == file_content


@pytest.mark.parametrize(
    "field, value, expected_filename",
    [
        ("script_uid", "abc123", "automation_script_abc123"),
        ("script_name", "my_script", "automation_script_my_script"),
        ("script_uid", "uid-with-dashes", "automation_script_uid-with-dashes"),
    ],
    ids=["by-uid", "by-name", "uid-with-special-chars"],
)
def test_automation_script_get_command(mocker, field, value, expected_filename):
    """
    Given:
        - An XDR client
        - Arguments specifying a field and value to identify the script
    When:
        - Running automation_script_get_command
    Then:
        - Verify the command returns a file result with the correct filename
        - Verify the client.get_automation_script is called with the correct request data
    """
    from CortexXDRIR import Client, automation_script_get_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)

    mock_file_content = b"script file content bytes"
    mocker.patch.object(Client, "get_automation_script", return_value=mock_file_content)
    mock_file_result = mocker.patch(
        "CortexXDRIR.fileResult",
        return_value={"Contents": "", "ContentsFormat": "text", "Type": 3, "File": expected_filename, "FileID": "123"},
    )

    args = {"field": field, "value": value}
    result = automation_script_get_command(client, args)

    expected_request_data = {"request_data": {"filter": {"field": field, "value": value}}}
    Client.get_automation_script.assert_called_once_with(expected_request_data)
    mock_file_result.assert_called_once_with(filename=expected_filename, data=mock_file_content)
    assert result["File"] == expected_filename


@pytest.mark.parametrize(
    "field, value",
    [
        ("script_uid", "abc123"),
        ("script_name", "my_script"),
        ("script_uid", "uid-456"),
    ],
    ids=["delete-by-uid", "delete-by-name", "delete-by-uid-2"],
)
def test_automation_script_delete_command(mocker, field, value):
    """
    Given:
        - An XDR client
        - Arguments specifying a field and value to identify the script to delete
    When:
        - Running automation_script_delete_command
    Then:
        - Verify the command returns a success message
        - Verify the client.delete_automation_script is called with the correct request data
    """
    from CortexXDRIR import Client, automation_script_delete_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_delete = mocker.patch.object(Client, "delete_automation_script")

    args = {"field": field, "value": value}
    result = automation_script_delete_command(client, args)

    expected_request_data = {"request_data": {"filter": {"field": field, "value": value}}}
    mock_delete.assert_called_once_with(expected_request_data)
    assert result.readable_output == "Automation script deleted successfully."


@pytest.mark.parametrize(
    "file_name, file_content",
    [
        ("test_playbook.json", b'{"name": "test playbook"}'),
        ("playbook.yml", b"name: test\nsteps:\n  - step1"),
        ("empty_playbook.json", b""),
    ],
    ids=["json-playbook", "yaml-playbook", "empty-playbook"],
)
def test_automation_playbook_create_command(mocker, tmp_path, file_name, file_content):
    """
    Given:
        - An XDR client
        - An entry_id pointing to a file to upload as an automation playbook
    When:
        - Running automation_playbook_create_command
    Then:
        - Verify the command returns a success message
        - Verify the client.create_automation_playbook is called with the correct file data
    """
    from CortexXDRIR import Client, automation_playbook_create_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)

    # Create a temporary file to simulate the war room file
    test_file = tmp_path / file_name
    test_file.write_bytes(file_content)

    mocker.patch.object(demisto, "getFilePath", return_value={"path": str(test_file), "name": file_name})
    mock_create = mocker.patch.object(Client, "create_automation_playbook")

    args = {"entry_id": "test_entry_id"}
    result = automation_playbook_create_command(client, args)

    assert result.readable_output == "Automation playbook created successfully."
    mock_create.assert_called_once()
    call_args = mock_create.call_args
    files_arg = call_args[0][0] if call_args[0] else call_args[1]["files"]
    assert files_arg["file"][0] == file_name
    assert files_arg["file"][1] == file_content


@pytest.mark.parametrize(
    "field, value, expected_filename",
    [
        ("playbook_uid", "pb-123", "automation_playbook_pb-123"),
        ("playbook_name", "my_playbook", "automation_playbook_my_playbook"),
        ("playbook_uid", "uid-with-dashes", "automation_playbook_uid-with-dashes"),
    ],
    ids=["by-uid", "by-name", "uid-with-special-chars"],
)
def test_automation_playbook_get_command(mocker, field, value, expected_filename):
    """
    Given:
        - An XDR client
        - Arguments specifying a field and value to identify the playbook
    When:
        - Running automation_playbook_get_command
    Then:
        - Verify the command returns a file result with the correct filename
        - Verify the client.get_automation_playbook is called with the correct request data
    """
    from CortexXDRIR import Client, automation_playbook_get_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)

    mock_file_content = b"playbook file content bytes"
    mocker.patch.object(Client, "get_automation_playbook", return_value=mock_file_content)
    mock_file_result = mocker.patch(
        "CortexXDRIR.fileResult",
        return_value={"Contents": "", "ContentsFormat": "text", "Type": 3, "File": expected_filename, "FileID": "456"},
    )

    args = {"field": field, "value": value}
    result = automation_playbook_get_command(client, args)

    expected_request_data = {"request_data": {"filter": {"field": field, "value": value}}}
    Client.get_automation_playbook.assert_called_once_with(expected_request_data)
    mock_file_result.assert_called_once_with(filename=expected_filename, data=mock_file_content)
    assert result["File"] == expected_filename


@pytest.mark.parametrize(
    "field, value",
    [
        ("playbook_uid", "pb-123"),
        ("playbook_name", "my_playbook"),
        ("playbook_uid", "uid-789"),
    ],
    ids=["delete-by-uid", "delete-by-name", "delete-by-uid-2"],
)
def test_automation_playbook_delete_command(mocker, field, value):
    """
    Given:
        - An XDR client
        - Arguments specifying a field and value to identify the playbook to delete
    When:
        - Running automation_playbook_delete_command
    Then:
        - Verify the command returns a success message
        - Verify the client.delete_automation_playbook is called with the correct request data
    """
    from CortexXDRIR import Client, automation_playbook_delete_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_delete = mocker.patch.object(Client, "delete_automation_playbook")

    args = {"field": field, "value": value}
    result = automation_playbook_delete_command(client, args)

    expected_request_data = {"request_data": {"filter": {"field": field, "value": value}}}
    mock_delete.assert_called_once_with(expected_request_data)
    assert result.readable_output == "Automation playbook deleted successfully."


@pytest.mark.parametrize(
    "args, expected_filters, expected_sort, expected_search_from, expected_search_to",
    [
        (
            {"case_id": "100", "status": "new"},
            [
                {"field": "case_id", "operator": "in", "value": [100]},
                {"field": "status_progress", "operator": "in", "value": ["new"]},
            ],
            {},
            # automatic pagination: no page/page_size -> window [0, default limit=50)
            0,
            50,
        ),
        (
            {"severity": "high", "sort_field": "creation_time", "sort_order": "asc"},
            [{"field": "severity", "operator": "in", "value": ["high"]}],
            {"field": "creation_time", "keyword": "asc"},
            0,
            50,
        ),
        (
            {"case_domain": "example.com", "limit": "10"},
            [{"field": "case_domain", "operator": "in", "value": ["example.com"]}],
            {},
            # automatic pagination driven by limit -> window [0, 10)
            0,
            10,
        ),
        (
            # manual pagination with page + page_size -> limit is ignored
            {"case_domain": "example.com", "limit": "10", "page": "2", "page_size": "5"},
            [{"field": "case_domain", "operator": "in", "value": ["example.com"]}],
            {},
            10,
            15,
        ),
        (
            # manual pagination with only page -> page_size falls back to limit (default 50)
            {"case_domain": "example.com", "page": "1"},
            [{"field": "case_domain", "operator": "in", "value": ["example.com"]}],
            {},
            50,
            100,
        ),
    ],
)
def test_case_list_command(args, expected_filters, expected_sort, expected_search_from, expected_search_to):
    """
    Given:
        - args for case list command
    When:
        - Running case_list_command
    Then:
        - Verify the client.search_cases is called with correct filters, sort and pagination window
    """
    from CortexXDRIR import Client, case_list_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    with patch.object(Client, "search_cases", return_value=[{"case_id": 1}]) as mock_search:
        case_list_command(client, args)

        call_args = mock_search.call_args[0][0]
        assert call_args["request_data"]["filters"] == expected_filters
        assert call_args["request_data"]["sort"] == expected_sort
        assert call_args["request_data"]["search_from"] == expected_search_from
        assert call_args["request_data"]["search_to"] == expected_search_to


@pytest.mark.parametrize(
    "args, expected_search_from, expected_limit",
    [
        # automatic pagination: default limit=50, no page/page_size -> window [0, 50)
        ({"extra_data": "true"}, 0, 50),
        # automatic pagination driven by limit -> window [0, 10)
        ({"extra_data": "true", "limit": "10"}, 0, 10),
        # manual pagination with page + page_size -> limit ignored, window [10, 15)
        ({"extra_data": "true", "limit": "10", "page": "2", "page_size": "5"}, 10, 15),
    ],
    ids=["auto-default", "auto-limit", "manual-paged"],
)
def test_case_list_command_extra_data_pagination(mocker, args, expected_search_from, expected_limit):
    """
    Given:
        - args for case list command with extra_data=true
    When:
        - Running case_list_command (extra data path)
    Then:
        - Verify client.get_multiple_incidents_extra_data is called with a paging window
          that respects manual ('page'/'page_size') vs automatic ('limit') pagination
    """
    from CortexXDRIR import Client, case_list_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_extra_data = mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=[])

    case_list_command(client, args)

    call_kwargs = mock_extra_data.call_args.kwargs
    assert call_kwargs["search_from"] == expected_search_from
    assert call_kwargs["limit"] == expected_limit


@pytest.mark.parametrize(
    "args, expected_update_data",
    [
        # status mapping to the exact API strings
        ({"case_id": "100", "status": "new"}, {"status_progress": "New"}),
        ({"case_id": "100", "status": "under_investigation"}, {"status_progress": "In Progress"}),
        # notes-only update (operational comment, e.g. a ServiceNow ticket id)
        ({"case_id": "100", "notes": "SNOW-12345"}, {"notes": "SNOW-12345"}),
        # assigned_user update
        ({"case_id": "100", "assigned_user": "analyst@example.com"}, {"assigned_user": "analyst@example.com"}),
        # user_severity update
        ({"case_id": "100", "user_severity": "high"}, {"user_severity": "high"}),
        # clearing user_severity with an explicit empty string
        ({"case_id": "100", "user_severity": ""}, {"user_severity": ""}),
        # each resolve_reason mapping (requires status Resolved)
        (
            {"case_id": "100", "status": "resolved", "resolve_reason": "resolved_known_issue"},
            {"status_progress": "Resolved", "resolve_reason": "Resolved - Known Issue"},
        ),
        (
            {"case_id": "100", "status": "resolved", "resolve_reason": "resolved_duplicate"},
            {"status_progress": "Resolved", "resolve_reason": "Resolved - Duplicate Case"},
        ),
        (
            {"case_id": "100", "status": "resolved", "resolve_reason": "resolved_false_positive"},
            {"status_progress": "Resolved", "resolve_reason": "Resolved - False Positive"},
        ),
        (
            {"case_id": "100", "status": "resolved", "resolve_reason": "resolved_true_positive"},
            {"status_progress": "Resolved", "resolve_reason": "Resolved - True Positive"},
        ),
        (
            {"case_id": "100", "status": "resolved", "resolve_reason": "resolved_security_testing"},
            {"status_progress": "Resolved", "resolve_reason": "Resolved - Security Testing"},
        ),
        (
            {"case_id": "100", "status": "resolved", "resolve_reason": "resolved_other"},
            {"status_progress": "Resolved", "resolve_reason": "Resolved - Other"},
        ),
        # resolving with a resolve_comment as well
        (
            {
                "case_id": "100",
                "status": "resolved",
                "resolve_reason": "resolved_known_issue",
                "resolve_comment": "done",
            },
            {
                "status_progress": "Resolved",
                "resolve_reason": "Resolved - Known Issue",
                "resolve_comment": "done",
            },
        ),
    ],
)
def test_case_update_command(args, expected_update_data):
    """
    Given:
        - args for case update command
    When:
        - Running case_update_command
    Then:
        - Verify the client.update_case is called with the correct update_data payload
    """
    from CortexXDRIR import Client, case_update_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    with patch.object(Client, "update_case") as mock_update:
        res = case_update_command(client, args)

        assert res.readable_output == f"Case {args['case_id']} updated successfully"
        mock_update.assert_called_with(args["case_id"], request_data={"request_data": {"update_data": expected_update_data}})


@pytest.mark.parametrize(
    "args, expected_error",
    [
        # resolving without a resolve_reason
        (
            {"case_id": "100", "status": "resolved"},
            "The 'resolve_reason' argument is required when resolving a case",
        ),
        # resolve_reason provided without status Resolved
        (
            {"case_id": "100", "resolve_reason": "resolved_other"},
            "can only be provided when 'status' is set to 'Resolved'",
        ),
        # resolve_comment provided without status Resolved
        (
            {"case_id": "100", "resolve_comment": "some comment"},
            "can only be provided when 'status' is set to 'Resolved'",
        ),
        # empty update (no updatable fields)
        ({"case_id": "100"}, "No fields to update were provided"),
    ],
)
def test_case_update_command_errors(args, expected_error):
    """
    Given:
        - args that violate the case update conditional rules
    When:
        - Running case_update_command
    Then:
        - A DemistoException is raised with a clear message and no API call is made
    """
    from CortexXDRIR import Client, case_update_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    with patch.object(Client, "update_case") as mock_update:
        with pytest.raises(DemistoException, match=expected_error):
            case_update_command(client, args)
        mock_update.assert_not_called()


@pytest.mark.parametrize(
    "args, expected_update_data",
    [
        # custom_fields valid JSON object only -> merged keys appear in update_data
        (
            {"case_id": "100", "custom_fields": '{"my_custom_field": "value", "another_field": 42}'},
            {"my_custom_field": "value", "another_field": 42},
        ),
        # custom_fields combined with a standard field (notes) -> both present
        (
            {"case_id": "100", "notes": "see ticket", "custom_fields": '{"my_custom_field": "value"}'},
            {"notes": "see ticket", "my_custom_field": "value"},
        ),
        # custom_fields key colliding with a standard field name must NOT override the standard value
        (
            {"case_id": "100", "notes": "authoritative", "custom_fields": '{"notes": "override-attempt", "extra": 1}'},
            {"notes": "authoritative", "extra": 1},
        ),
    ],
)
def test_case_update_command_custom_fields(args, expected_update_data):
    """
    Given:
        - args for case update command including a custom_fields JSON object
    When:
        - Running case_update_command
    Then:
        - Verify the parsed custom_fields are merged into update_data and standard fields win on collision
    """
    from CortexXDRIR import Client, case_update_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    with patch.object(Client, "update_case") as mock_update:
        res = case_update_command(client, args)

        assert res.readable_output == f"Case {args['case_id']} updated successfully"
        mock_update.assert_called_with(args["case_id"], request_data={"request_data": {"update_data": expected_update_data}})


@pytest.mark.parametrize(
    "custom_fields_value",
    [
        # invalid JSON string
        "{not valid json}",
        # valid JSON but not an object (a list)
        "[1, 2, 3]",
        # valid JSON but not an object (a bare string)
        '"a string"',
    ],
)
def test_case_update_command_custom_fields_errors(custom_fields_value):
    """
    Given:
        - args with a custom_fields value that is not a valid JSON object
    When:
        - Running case_update_command
    Then:
        - A DemistoException is raised with a clear message and no API call is made
    """
    from CortexXDRIR import Client, case_update_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    args = {"case_id": "100", "custom_fields": custom_fields_value}
    with patch.object(Client, "update_case") as mock_update:
        with pytest.raises(DemistoException, match="The 'custom_fields' argument must be a valid JSON object."):
            case_update_command(client, args)
        mock_update.assert_not_called()


@pytest.mark.parametrize(
    "mock_response, expected_count_network, expected_count_file",
    [
        (
            [
                {
                    "network_artifacts": {"DATA": [{"id": 1}], "TOTAL_COUNT": 1},
                    "file_artifacts": {"DATA": [{"id": 2}], "TOTAL_COUNT": 1},
                }
            ],
            1,
            1,
        ),
        (
            [
                {
                    "network_artifacts": {"DATA": [], "TOTAL_COUNT": 0},
                    "file_artifacts": {"DATA": [{"id": 2}], "TOTAL_COUNT": 1},
                }
            ],
            0,
            1,
        ),
        (
            [
                {
                    "network_artifacts": {"DATA": [], "TOTAL_COUNT": 0},
                    "file_artifacts": {"DATA": [], "TOTAL_COUNT": 0},
                }
            ],
            0,
            0,
        ),
    ],
)
def test_case_artifact_list_command(mock_response, expected_count_network, expected_count_file):
    """
    Given:
        - mock response for get_case_artifacts
    When:
        - Running case_artifact_list_command
    Then:
        - Verify the number of returned results matches expected artifacts
    """
    from CortexXDRIR import Client, case_artifact_list_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    with patch.object(Client, "get_case_artifacts", return_value=mock_response):
        res = case_artifact_list_command(client, {"case_id": "100"})

        if expected_count_network == 0 and expected_count_file == 0:
            assert len(res) == 1
            assert "No artifacts found" in res[0].readable_output
        else:
            count = 0
            if expected_count_network > 0:
                count += 1
            if expected_count_file > 0:
                count += 1
            assert len(res) == count


@pytest.mark.parametrize(
    "args, expected_request_data",
    [
        (
            {"name": "test_bioc", "severity": "high", "page": "1", "limit": "10", "extra_data": "true"},
            {
                "request_data": {
                    "filters": [
                        {"field": "name", "operator": "EQ", "value": "test_bioc"},
                        {"field": "severity", "operator": "EQ", "value": "SEV_040_HIGH"},
                    ],
                    "extended_view": True,
                    "search_from": 10,
                    "search_to": 20,
                }
            },
        ),
        (
            {},
            {
                "request_data": {
                    "extended_view": False,
                    "search_from": 0,
                    "search_to": 50,
                    "filters": [],
                }
            },
        ),
    ],
)
def test_bioc_list_command(mocker, args, expected_request_data):
    """
    Given:
        - Arguments for filtering BIOCs.
    When:
        - Running bioc_list_command.
    Then:
        - Verify the client.get_biocs is called with correct parameters.
    """
    from CortexXDRIR import Client, bioc_list_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_reply = {"objects": [{"rule_id": "1", "name": "test_bioc", "type": "host", "severity": "high", "status": "enabled"}]}
    mocker.patch.object(Client, "get_biocs", return_value=mock_reply)

    res = bioc_list_command(client, args)

    assert res.outputs == mock_reply["objects"]
    Client.get_biocs.assert_called_with(expected_request_data)


@pytest.mark.parametrize(
    "args, expected_request_data, expected_output, expected_error",
    [
        (
            {
                "name": "test_bioc",
                "severity": "high",
                "type": "bioc_type",
                "is_xql": "true",
                "comment": "test_comment",
                "status": "enabled",
                "mitre_technique_id_and_name": "T1000",
                "mitre_tactic_id_and_name": "TA0001",
                "indicator": '{"field": "value"}',
            },
            {
                "request_data": [
                    {
                        "rule_id": None,
                        "name": "test_bioc",
                        "severity": "SEV_040_HIGH",
                        "type": "bioc_type",
                        "is_xql": True,
                        "comment": "test_comment",
                        "status": "enabled",
                        "mitre_technique_id_and_name": "T1000",
                        "mitre_tactic_id_and_name": "TA0001",
                        "indicator": {"field": "value"},
                    }
                ]
            },
            {"rule_id": "1", "readable_output": "BIOC created successfully"},
            None,
        ),
        (
            {"name": "test_bioc", "severity": "high", "indicator": "invalid_json"},
            None,
            None,
            "Unable to parse 'indicator'. Please use the JSON format.",
        ),
    ],
)
def test_bioc_create_command(mocker, args, expected_request_data, expected_output, expected_error):
    """
    Given:
        - Arguments for creating a BIOC.
    When:
        - Running bioc_create_command.
    Then:
        - Verify the client.insert_or_update_biocs is called and results are correct.
    """
    from CortexXDRIR import Client, bioc_create_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_reply = {"added_objects": [{"id": "1", "status": "BIOC created successfully"}]}
    mocker.patch.object(Client, "insert_or_update_biocs", return_value=mock_reply)

    if expected_error:
        with pytest.raises(DemistoException) as e:
            bioc_create_command(client, args)
        assert expected_error in str(e.value)
    else:
        res = bioc_create_command(client, args)
        assert res.outputs == {"rule_id": expected_output["rule_id"]}
        assert res.readable_output == expected_output["readable_output"]
        Client.insert_or_update_biocs.assert_called_with(expected_request_data)


@pytest.mark.parametrize(
    "mock_reply, expected_output, expected_readable_output",
    [
        (
            {"updated_objects": [{"id": "1", "status": "BIOC updated successfully"}]},
            {"rule_id": "1"},
            "BIOC updated successfully",
        ),
        (
            {"updated_objects": []},
            {},
            "No BIOCs updated.",
        ),
    ],
)
def test_bioc_update_command(mocker, mock_reply, expected_output, expected_readable_output):
    """
    Given:
        - Arguments for updating a BIOC.
    When:
        - Running bioc_update_command.
    Then:
        - Verify the client.insert_or_update_biocs is called and results are correct.
    """
    from CortexXDRIR import Client, bioc_update_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mocker.patch.object(Client, "insert_or_update_biocs", return_value=mock_reply)

    args = {"rule_id": "1", "name": "test_bioc", "severity": "high"}
    res = bioc_update_command(client, args)

    assert res.outputs == expected_output
    assert res.readable_output == expected_readable_output


@pytest.mark.parametrize(
    "mock_reply, expected_output",
    [
        ({"objects": ["1"]}, "BIOC with id 1 deleted successfully."),
        ({"objects": ["1", "2"]}, "BIOCs with ids 1, 2 deleted successfully."),
        ({"objects": []}, "No BIOCs were found to delete."),
    ],
)
def test_bioc_delete_command(mocker, mock_reply, expected_output):
    """
    Given:
        - Arguments for deleting a BIOC.
    When:
        - Running bioc_delete_command.
    Then:
        - Verify the client.delete_biocs is called and results are correct.
    """
    from CortexXDRIR import Client, bioc_delete_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mocker.patch.object(Client, "delete_biocs", return_value=mock_reply)

    args = {"name": "test_bioc"}
    res = bioc_delete_command(client, args)

    assert res.readable_output == expected_output


@pytest.mark.parametrize(
    "args, expected_request_data",
    [
        (
            {"name": "test_rule", "page": "1", "limit": "10", "extra_data": "true"},
            {
                "request_data": {
                    "filters": [{"field": "name", "operator": "EQ", "value": "test_rule"}],
                    "extended_view": True,
                    "search_from": 10,
                    "search_to": 20,
                }
            },
        ),
        (
            {"filter_json": '[{"field": "name", "operator": "EQ", "value": "test_rule"}]'},
            {
                "request_data": {
                    "filters": [{"field": "name", "operator": "EQ", "value": "test_rule"}],
                    "extended_view": False,
                    "search_from": 0,
                    "search_to": 50,
                }
            },
        ),
    ],
)
def test_correlation_rule_list_command(mocker, args, expected_request_data):
    """
    Given:
        - Arguments for filtering correlation rules.
    When:
        - Running correlation_rule_list_command.
    Then:
        - Verify the client.get_correlation_rules is called and results are correct.
    """
    from CortexXDRIR import Client, correlation_rule_list_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_reply = {"objects": [{"rule_id": "1", "name": "test_rule", "description": "desc", "is_enabled": True}]}
    mocker.patch.object(Client, "get_correlation_rules", return_value=mock_reply)

    res = correlation_rule_list_command(client, args)

    assert res.outputs == mock_reply["objects"]
    Client.get_correlation_rules.assert_called_with(expected_request_data)


@pytest.mark.parametrize(
    "args, expected_request_data, expected_output",
    [
        (
            {
                "name": "test_rule",
                "severity": "high",
                "xql_query": "dataset = xdr_data",
                "is_enabled": "true",
                "timezone": "UTC",
                "dataset": "xdr_data",
                "alert_category": "category",
                "execution_mode": "real_time",
                "mapping_strategy": "strategy",
                "description": "desc",
                "alert_name": "alert",
                "alert_description": "alert_desc",
                "search_window": "1h",
                "schedule_linux": "* * * * *",
                "schedule": "daily",
                "drilldown_query_timeframe": "1h",
                "investigation_query_link": "link",
                "suppression_enabled": "true",
                "suppression_duration": "1h",
                "suppression_fields": "field1",
                "user_defined_severity": "medium",
                "user_defined_category": "cat",
                "mitre_defs_json": '{"tactic": "test"}',
                "alert_fields": '{"field": "value"}',
            },
            {
                "request_data": [
                    {
                        "rule_id": None,
                        "name": "test_rule",
                        "severity": "SEV_040_HIGH",
                        "xql_query": "dataset = xdr_data",
                        "is_enabled": True,
                        "action": "ALERTS",
                        "timezone": "UTC",
                        "dataset": "xdr_data",
                        "alert_category": "CATEGORY",
                        "execution_mode": "REAL_TIME",
                        "mapping_strategy": "STRATEGY",
                        "description": "desc",
                        "alert_name": "alert",
                        "alert_description": "alert_desc",
                        "search_window": "1h",
                        "crontab": "* * * * *",
                        "simple_schedule": "daily",
                        "drilldown_query_timeframe": "1h",
                        "investigation_query_link": "link",
                        "suppression_enabled": True,
                        "suppression_duration": "1h",
                        "suppression_fields": "field1",
                        "user_defined_severity": "medium",
                        "user_defined_category": "cat",
                        "mitre_defs": {"tactic": "test"},
                        "alert_fields": {"field": "value"},
                    }
                ]
            },
            {"rule_id": "1", "readable_output": "Rule created successfully"},
        )
    ],
)
def test_correlation_rule_create_command(mocker, args, expected_request_data, expected_output):
    """
    Given:
        - Arguments for creating a correlation rule.
    When:
        - Running correlation_rule_create_command.
    Then:
        - Verify the client.create_or_update_correlation_rules is called and results are correct.
    """
    from CortexXDRIR import Client, correlation_rule_create_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_reply = {"added_objects": [{"id": "1", "status": "Rule created successfully"}]}
    mocker.patch.object(Client, "create_or_update_correlation_rules", return_value=mock_reply)

    res = correlation_rule_create_command(client, args)

    assert res.outputs == {"rule_id": expected_output["rule_id"]}
    assert res.readable_output == expected_output["readable_output"]
    Client.create_or_update_correlation_rules.assert_called_with(expected_request_data)


@pytest.mark.parametrize(
    "args, expected_request_data, expected_output",
    [
        (
            {"rule_id": "1", "name": "test_rule", "severity": "high", "is_enabled": "true"},
            {
                "request_data": [
                    {
                        "rule_id": "1",
                        "name": "test_rule",
                        "severity": "SEV_040_HIGH",
                        "xql_query": None,
                        "is_enabled": True,
                        "action": "ALERTS",
                        "timezone": None,
                        "dataset": None,
                        "alert_category": None,
                        "execution_mode": None,
                        "mapping_strategy": None,
                        "description": None,
                        "alert_name": None,
                        "alert_description": None,
                        "search_window": None,
                        "crontab": None,
                        "simple_schedule": None,
                        "drilldown_query_timeframe": None,
                        "investigation_query_link": None,
                        "suppression_enabled": None,
                        "suppression_duration": None,
                        "suppression_fields": None,
                        "user_defined_severity": None,
                        "user_defined_category": None,
                        "mitre_defs": {},
                        "alert_fields": {},
                    }
                ]
            },
            {"rule_id": "1", "readable_output": "Rule updated successfully"},
        )
    ],
)
def test_correlation_rule_update_command(mocker, args, expected_request_data, expected_output):
    """
    Given:
        - Arguments for updating a correlation rule.
    When:
        - Running correlation_rule_update_command.
    Then:
        - Verify the client.create_or_update_correlation_rules is called and results are correct.
    """
    from CortexXDRIR import Client, correlation_rule_update_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_reply = {"updated_objects": [{"id": "1", "status": "Rule updated successfully"}]}
    mocker.patch.object(Client, "create_or_update_correlation_rules", return_value=mock_reply)

    res = correlation_rule_update_command(client, args)

    assert res.outputs == {"rule_id": expected_output["rule_id"]}
    assert res.readable_output == expected_output["readable_output"]
    Client.create_or_update_correlation_rules.assert_called_with(expected_request_data)


@pytest.mark.parametrize(
    "mock_reply, args, expected_output, expected_filters",
    [
        (
            {"objects": ["1"], "objects_count": 1},
            {"rule_id": "1"},
            "Correlation Rule 1 was deleted.",
            {"request_data": {"filters": [{"field": "rule_id", "operator": "EQ", "value": 1}]}},
        ),
        (
            {"objects": ["1", "2"], "objects_count": 2},
            {"rule_id": "1,2"},
            "Correlation Rules 1, 2 were deleted.",
            {
                "request_data": {
                    "filters": [
                        {"field": "rule_id", "operator": "EQ", "value": 1},
                        {"field": "rule_id", "operator": "EQ", "value": 2},
                    ]
                }
            },
        ),
        (
            {"objects": [], "objects_count": 0},
            {"rule_id": "1"},
            "Could not find any correlation rules to delete.",
            {"request_data": {"filters": [{"field": "rule_id", "operator": "EQ", "value": 1}]}},
        ),
        (
            {"objects": ["1"], "objects_count": 1},
            {"rule_id": "1,invalid"},
            "Correlation Rule 1 was deleted.",
            {"request_data": {"filters": [{"field": "rule_id", "operator": "EQ", "value": 1}]}},
        ),
    ],
)
def test_correlation_rule_delete_command(mocker, mock_reply, args, expected_output, expected_filters):
    """
    Given:
        - Arguments for deleting correlation rules.
    When:
        - Running correlation_rule_delete_command.
    Then:
        - Verify the client.delete_correlation_rules is called and results are correct.
    """
    from CortexXDRIR import Client, correlation_rule_delete_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mocker.patch.object(Client, "delete_correlation_rules", return_value=mock_reply)

    res = correlation_rule_delete_command(client, args)

    assert res.readable_output == expected_output
    Client.delete_correlation_rules.assert_called_with(expected_filters)


def test_create_filters_for_bioc_and_correlation_rules_all_fields():
    """
    Given:
        - All possible arguments for creating filters.
    When:
        - Running create_filters_for_bioc_and_correlation_rules.
    Then:
        - Verify the returned filters list contains all expected filters.
    """
    from CortexXDRIR import create_filters_for_bioc_and_correlation_rules

    args = {
        "name": "test_name",
        "severity": "high",
        "type": "bioc_type",
        "is_xql": "true",
        "comment": "test_comment",
        "status": "enabled",
        "indicator": "test_indicator",
        "mitre_technique_id_and_name": "T1000,T1001",
        "mitre_tactic_id_and_name": "TA0001,TA0002",
        "xql_query": "test_query",
        "is_enabled": "true",
        "description": "test_description",
        "alert_name": "test_alert_name",
        "alert_category": "test_alert_category",
        "alert_description": "test_alert_description",
        "alert_fields": "field1,field2",
        "execution_mode": "real_time",
        "search_window": "1h",
        "schedule": "daily",
        "timezone": "UTC",
        "schedule_linux": "* * * * *",
        "suppression_enabled": "true",
        "suppression_duration": "1h",
        "suppression_fields": "field1",
        "dataset": "xdr_data",
        "user_defined_severity": "medium",
        "user_defined_category": "category",
        "mitre_defs_json": '{"tactic": "test"}',
        "investigation_query_link": "link",
        "drilldown_query_timeframe": "1h",
        "mapping_strategy": "strategy",
        "alert_domain": "domain",
    }

    filters = create_filters_for_bioc_and_correlation_rules(args)

    assert {"field": "name", "operator": "EQ", "value": "test_name"} in filters
    assert {"field": "severity", "operator": "EQ", "value": "SEV_040_HIGH"} in filters
    assert {"field": "type", "operator": "EQ", "value": "bioc_type"} in filters
    assert {"field": "is_xql", "operator": "EQ", "value": True} in filters
    assert {"field": "comment", "operator": "EQ", "value": "test_comment"} in filters
    assert {"field": "status", "operator": "EQ", "value": "enabled"} in filters
    assert {"field": "indicator", "operator": "EQ", "value": "test_indicator"} in filters
    assert {"field": "mitre_technique_id_and_name", "operator": "EQ", "value": ["T1000", "T1001"]} in filters
    assert {"field": "mitre_tactic_id_and_name", "operator": "EQ", "value": ["TA0001", "TA0002"]} in filters
    assert {"field": "xql_query", "operator": "EQ", "value": "test_query"} in filters
    assert {"field": "is_enabled", "operator": "EQ", "value": True} in filters
    assert {"field": "description", "operator": "EQ", "value": "test_description"} in filters
    assert {"field": "alert_name", "operator": "EQ", "value": "test_alert_name"} in filters
    assert {"field": "alert_category", "operator": "EQ", "value": "test_alert_category"} in filters
    assert {"field": "alert_description", "operator": "EQ", "value": "test_alert_description"} in filters
    assert {"field": "alert_fields", "operator": "EQ", "value": ["field1", "field2"]} in filters
    assert {"field": "execution_mode", "operator": "EQ", "value": "real_time"} in filters
    assert {"field": "search_window", "operator": "EQ", "value": "1h"} in filters
    assert {"field": "schedule", "operator": "EQ", "value": "daily"} in filters
    assert {"field": "timezone", "operator": "EQ", "value": "UTC"} in filters
    assert {"field": "schedule_linux", "operator": "EQ", "value": "* * * * *"} in filters
    assert {"field": "suppression_enabled", "operator": "EQ", "value": True} in filters
    assert {"field": "suppression_duration", "operator": "EQ", "value": "1h"} in filters
    assert {"field": "suppression_fields", "operator": "EQ", "value": "field1"} in filters
    assert {"field": "dataset", "operator": "EQ", "value": "xdr_data"} in filters
    assert {"field": "user_defined_severity", "operator": "EQ", "value": "medium"} in filters
    assert {"field": "user_defined_category", "operator": "EQ", "value": "category"} in filters
    assert {"field": "mitre_defs", "operator": "EQ", "value": {"tactic": "test"}} in filters
    assert {"field": "investigation_query_link", "operator": "EQ", "value": "link"} in filters
    assert {"field": "drilldown_query_timeframe", "operator": "EQ", "value": "1h"} in filters
    assert {"field": "mapping_strategy", "operator": "EQ", "value": "strategy"} in filters
    assert {"field": "alert_domain", "operator": "EQ", "value": "domain"} in filters


@pytest.mark.parametrize(
    "mock_response, args, expected_outputs_prefix, expected_hr_contains",
    [
        (
            {
                "vulnerabilityID": "CVE-2021-44228",
                "description": "Apache Log4j2 RCE",
                "cvss": {"score": 10.0},
                "publishedDate": "2021-12-10",
            },
            {"vulnerability_id": "CVE-2021-44228"},
            "PaloAltoNetworksXDR.Vulnerability",
            "CVE-2021-44228",
        ),
        (
            {
                "vulnerabilityID": "CVE-2023-0001",
                "description": "Test vulnerability",
                "cvss": {},
                "publishedDate": None,
            },
            {"vulnerability_id": "CVE-2023-0001"},
            "PaloAltoNetworksXDR.Vulnerability",
            "CVE-2023-0001",
        ),
    ],
)
def test_get_vulnerability_details_command(mocker, mock_response, args, expected_outputs_prefix, expected_hr_contains):
    """
    Given:
        - A vulnerability ID to look up
    When:
        - Running get_vulnerability_details_command
    Then:
        - Verify the returned CommandResults contains the expected vulnerability data
    """
    from CortexXDRIR import Client, get_vulnerability_details_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mocker.patch.object(Client, "get_vulnerability_details", return_value=mock_response)

    result = get_vulnerability_details_command(client, args)

    assert result.outputs_prefix == expected_outputs_prefix
    assert result.outputs_key_field == "vulnerabilityID"
    assert result.outputs == mock_response
    assert result.raw_response == mock_response
    assert expected_hr_contains in result.readable_output
    assert "Vulnerability Details" in result.readable_output


def test_endpoint_triage_preset_list_command(mocker):
    """
    Given:
        - An XDR client
    When:
        - Running endpoint_triage_preset_list_command
    Then:
        - Verify the returned CommandResults contains the expected presets
    """
    from CortexXDRIR import Client, endpoint_triage_preset_list_command

    mock_presets = [
        {
            "name": "Full Triage",
            "uuid": "uuid-1234",
            "os": "windows",
            "type": "full",
            "created_by": "admin",
            "description": "Full triage preset",
        },
        {
            "name": "Quick Triage",
            "uuid": "uuid-5678",
            "os": "linux",
            "type": "quick",
            "created_by": "admin",
            "description": "Quick triage preset",
        },
    ]

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mocker.patch.object(Client, "get_triage_presets", return_value=mock_presets)

    result = endpoint_triage_preset_list_command(client)

    assert result.outputs_prefix == "PaloAltoNetworksXDR.EndpointTriagePreset"
    assert result.outputs_key_field == "uuid"
    assert result.outputs == mock_presets
    assert result.raw_response == mock_presets
    assert len(result.outputs) == 2
    assert "Endpoint Triage Presets" in result.readable_output
    assert "Full Triage" in result.readable_output
    assert "Quick Triage" in result.readable_output


def test_endpoint_triage_preset_list_command_empty(mocker):
    """
    Given:
        - An XDR client with no triage presets
    When:
        - Running endpoint_triage_preset_list_command
    Then:
        - Verify the returned CommandResults contains an empty list
    """
    from CortexXDRIR import Client, endpoint_triage_preset_list_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mocker.patch.object(Client, "get_triage_presets", return_value=[])

    result = endpoint_triage_preset_list_command(client)

    assert result.outputs == []
    assert result.outputs_prefix == "PaloAltoNetworksXDR.EndpointTriagePreset"


@pytest.mark.parametrize(
    "mock_response, expected_status_text",
    [
        ({"status": "OK"}, "Cortex XDR health status: OK"),
        ({"status": "ERROR"}, "Cortex XDR health status: ERROR"),
        ({}, "Cortex XDR health status: unknown"),
    ],
)
def test_healthcheck_run_command(mocker, mock_response, expected_status_text):
    """
    Given:
        - An XDR client
    When:
        - Running healthcheck_run_command
    Then:
        - Verify the returned CommandResults contains the expected health status
    """
    from CortexXDRIR import Client, healthcheck_run_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mocker.patch.object(Client, "run_healthcheck", return_value=mock_response)

    result = healthcheck_run_command(client)

    assert result.outputs_prefix == "PaloAltoNetworksXDR.HealthStatus"
    assert result.outputs == mock_response
    assert result.raw_response == mock_response
    assert expected_status_text in result.readable_output


@pytest.mark.parametrize(
    "args, expected_request_data",
    [
        (
            {"endpoint_id": "agent1,agent2"},
            {"request_data": {"agent_ids": ["agent1", "agent2"]}},
        ),
        (
            {"endpoint_id": "agent1", "collector_uuid": "preset-uuid-123"},
            {"request_data": {"agent_ids": ["agent1"], "collector_uuid": "preset-uuid-123"}},
        ),
        (
            {"endpoint_id": "agent1"},
            {"request_data": {"agent_ids": ["agent1"]}},
        ),
    ],
)
def test_endpoint_triage_command(mocker, args, expected_request_data):
    """
    Given:
        - Endpoint IDs and optional collector_uuid
    When:
        - Running endpoint_triage_command
    Then:
        - Verify the client.triage_endpoint is called with correct request data
        - Verify the returned CommandResults contains the expected outputs
    """
    from CortexXDRIR import Client, endpoint_triage_command

    mock_reply = {
        "TRIAGE_ID": "triage-123",
        "SUCCESSFUL_AGENT_IDS": ["agent1"],
        "UNSUCCESSFUL_AGENT_IDS": [],
    }

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_triage = mocker.patch.object(Client, "triage_endpoint", return_value=mock_reply)

    result = endpoint_triage_command(client, args)

    mock_triage.assert_called_once_with(expected_request_data)
    assert result.outputs_prefix == "PaloAltoNetworksXDR.EndpointTriage"
    assert result.outputs == mock_reply
    assert result.raw_response == mock_reply
    assert "Triage Endpoint Results" in result.readable_output


@pytest.mark.parametrize(
    "args, expected_filters, expected_sort",
    [
        (
            {"issue_id": "100", "status": "new"},
            [
                {"field": "id", "operator": "in", "value": [100]},
                {"field": "status.progress", "operator": "in", "value": ["New"]},
            ],
            {},
        ),
        (
            {"severity": "high", "sort_field": "severity", "sort_order": "desc"},
            [{"field": "severity", "operator": "in", "value": ["high"]}],
            {"field": "severity", "keyword": "desc"},
        ),
        (
            {"domain": "network", "limit": "10"},
            [{"field": "issue_domain", "operator": "in", "value": ["network"]}],
            {},
        ),
        (
            {"external_id": "ext-1,ext-2"},
            [{"field": "external_id", "operator": "in", "value": ["ext-1", "ext-2"]}],
            {},
        ),
        (
            {"detection_method": "xdr_agent"},
            [{"field": "detection.method", "operator": "in", "value": ["xdr_agent"]}],
            {},
        ),
        (
            {"sort_field": "issue_id", "sort_order": "asc"},
            [],
            {"field": "id", "keyword": "asc"},
        ),
    ],
)
def test_list_issues_command(args, expected_filters, expected_sort):
    """
    Given:
        - args for issue list command
    When:
        - Running list_issues_command
    Then:
        - Verify the client.list_issues is called with correct filters and sort arguments
    """
    from CortexXDRIR import Client, list_issues_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    with patch.object(Client, "list_issues", return_value=[{"id": 1, "name": "test issue"}]) as mock_list:
        result = list_issues_command(client, args)

        call_args = mock_list.call_args[0][0]
        if expected_filters:
            assert call_args["request_data"]["filters"] == expected_filters
        else:
            assert "filters" not in call_args["request_data"]
        if expected_sort:
            assert call_args["request_data"]["sort"] == expected_sort
        else:
            assert "sort" not in call_args["request_data"]
        assert result.outputs_prefix == "PaloAltoNetworksXDR.Issue"
        assert result.outputs_key_field == "id"
        assert "Issues" in result.readable_output


@pytest.mark.parametrize(
    "args, expected_issue_data",
    [
        (
            {
                "name": "Test Issue",
                "description": "A test issue",
                "observation_time": "2024-01-01T00:00:00Z",
                "domain": "network",
                "category": "security",
                "severity": "high",
            },
            {
                "name": "Test Issue",
                "description": "A test issue",
                "issue_domain": "network",
                "category": "security",
                "severity": "HIGH",
            },
        ),
        (
            {
                "name": "Issue with extras",
                "description": "Extended issue",
                "observation_time": "2024-01-01T00:00:00Z",
                "domain": "identity",
                "category": "compliance",
                "severity": "medium",
                "type": "misconfiguration",
                "is_excluded": "true",
                "is_starred": "false",
                "assigned_to": "admin@example.com",
                "asset_id": "asset-1,asset-2",
            },
            {
                "name": "Issue with extras",
                "description": "Extended issue",
                "issue_domain": "identity",
                "category": "compliance",
                "severity": "MEDIUM",
                "type": "misconfiguration",
                "is_excluded": True,
                "is_starred": False,
                "assigned_to": "admin@example.com",
                "asset_ids": ["asset-1", "asset-2"],
            },
        ),
    ],
)
def test_create_issue_command(args, expected_issue_data):
    """
    Given:
        - args for issue create command
    When:
        - Running create_issue_command
    Then:
        - Verify the client.create_issue is called with correct issue data
        - Verify the returned CommandResults contains the expected outputs
    """
    from CortexXDRIR import Client, create_issue_command

    mock_reply = {"external_id": "ext-123", "id": 1}
    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    with patch.object(Client, "create_issue", return_value=mock_reply) as mock_create:
        result = create_issue_command(client, args)

        call_args = mock_create.call_args[0][0]
        issue_data = call_args["request_data"]["issue"]
        for key, value in expected_issue_data.items():
            assert issue_data[key] == value
        assert result.outputs_prefix == "PaloAltoNetworksXDR.Issue"
        assert result.outputs_key_field == "external_id"
        assert result.outputs == mock_reply
        assert "Created Issue" in result.readable_output


def test_create_issue_command_invalid_json():
    """
    Given:
        - args with invalid JSON in normalized_fields_json
    When:
        - Running create_issue_command
    Then:
        - Verify a DemistoException is raised for invalid JSON
    """
    from CortexXDRIR import Client, create_issue_command

    args = {
        "name": "Test",
        "description": "desc",
        "observation_time": "2024-01-01T00:00:00Z",
        "domain": "network",
        "category": "security",
        "severity": "high",
        "normalized_fields_json": "invalid-json{",
    }

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    with pytest.raises(DemistoException, match="Invalid JSON format in field"):
        create_issue_command(client, args)


@pytest.mark.parametrize(
    "args, expected_update_data",
    [
        (
            {"issue_id": "100", "status": "new"},
            {"status": "New"},
        ),
        (
            {"issue_id": "200", "severity": "high"},
            {"severity": "HIGH"},
        ),
        (
            {
                "issue_id": "300",
                "status": "resolved",
                "resolve_reason": "resolved_false_positive",
                "resolve_comment": "Not a real issue",
            },
            {
                "status": "Resolved",
                "status_resolution_reason": "resolved - false positive",
                "status_resolution_comment": "Not a real issue",
            },
        ),
        (
            {"issue_id": "400", "status": "in_progress", "severity": "low"},
            {"severity": "LOW", "status": "In Progress"},
        ),
        (
            {
                "issue_id": "500",
                "resolve_reason": "resolved_known_issue",
            },
            {
                "status_resolution_reason": "resolved - known issue",
            },
        ),
    ],
)
def test_update_issue_command(args, expected_update_data):
    """
    Given:
        - args for issue update command
    When:
        - Running update_issue_command
    Then:
        - Verify the client.update_issue is called with correct arguments
        - Verify the readable output confirms the update
    """
    from CortexXDRIR import Client, update_issue_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    with patch.object(Client, "update_issue") as mock_update:
        result = update_issue_command(client, args)

        assert result.readable_output == f"Issue with ID {args['issue_id']} updated successfully"
        mock_update.assert_called_with(args["issue_id"], {"request_data": {"update_data": expected_update_data}})


def test_normalize_case_data_record_maps_fields_and_nests_data():
    """
    Given:
        - A raw record from the get_multiple_incidents_extra_data endpoint, wrapped in an
          "incident" key and containing nested alerts, file_artifacts and network_artifacts.
    When:
        - Running normalize_case_data_record (used by the xdr-case-list extra_data path).
    Then:
        - Incident fields are renamed to their case-shaped equivalents (e.g. incident_id -> case_id).
        - Nested alerts/artifacts are surfaced under Issues/FileArtifacts/NetworkArtifacts.
        - Each nested issue record's alert_id is renamed to the documented issue_id.
        - Each nested record inherits the parent case_id when one is not already set.
        - Each nested issue record gets a host_ip_list derived from host_ip.
    """
    from CortexXDRIR import normalize_case_data_record

    incident_record = {
        "incident": {
            "incident_id": "100",
            "incident_name": "My Case",
            "status": "new",
            "incident_domain": "example.com",
            "alert_count": 3,
            "description": "some description",
        },
        "alerts": {"data": [{"alert_id": "a1"}, {"alert_id": "a2", "case_id": "999"}]},
        "file_artifacts": {"data": [{"name": "file.exe"}]},
        "network_artifacts": {"data": [{"ip": "1.2.3.4"}]},
    }

    case = normalize_case_data_record(incident_record)

    # Renamed incident fields.
    assert case["case_id"] == "100"
    assert case["case_name"] == "My Case"
    assert case["status_progress"] == "new"
    assert case["case_domain"] == "example.com"
    assert case["issue_count"] == 3
    # Fields without a mapping are kept as-is.
    assert case["description"] == "some description"
    assert "incident_id" not in case

    # Nested data surfaced under the case-shaped keys, with alert_id renamed to issue_id.
    assert case["Issues"] == [
        {"issue_id": "a1", "case_id": "100", "host_ip_list": []},
        {"issue_id": "a2", "case_id": "999", "host_ip_list": []},
    ]
    assert case["FileArtifacts"] == [{"name": "file.exe", "case_id": "100"}]
    assert case["NetworkArtifacts"] == [{"ip": "1.2.3.4", "case_id": "100"}]


def test_normalize_case_data_record_flat_record_without_nested_data():
    """
    Given:
        - A flat record (no "incident" wrapper) and without any nested alerts/artifacts.
    When:
        - Running normalize_case_data_record.
    Then:
        - The flat fields are mapped and no Issues/FileArtifacts/NetworkArtifacts keys are added.
    """
    from CortexXDRIR import normalize_case_data_record

    case = normalize_case_data_record({"incident_id": "200", "incident_name": "Flat Case"})

    assert case["case_id"] == "200"
    assert case["case_name"] == "Flat Case"
    assert "Issues" not in case
    assert "FileArtifacts" not in case
    assert "NetworkArtifacts" not in case


def test_normalize_case_data_record_derives_host_ip_list():
    """
    Given:
        - A raw record whose nested issues carry a single host_ip, a comma-separated
          host_ip, an explicit null host_ip, and no host_ip key at all.
    When:
        - Running normalize_case_data_record (used by the xdr-case-list extra_data path).
    Then:
        - host_ip_list is derived from host_ip exactly as sort_incident_data derives it for
          the legacy xdr-get-incident-extra-data output, so playbook inputs that read
          PaloAltoNetworksXDR.Case.Issues.host_ip_list keep resolving after the migration.
    """
    from CortexXDRIR import normalize_case_data_record

    incident_record = {
        "incident": {"incident_id": "300"},
        "alerts": {
            "data": [
                {"alert_id": "single", "host_ip": "192.0.2.26"},
                {"alert_id": "multi", "host_ip": "10.0.0.1,10.0.0.2"},
                {"alert_id": "null", "host_ip": None},
                {"alert_id": "absent"},
            ]
        },
    }

    issues = normalize_case_data_record(incident_record)["Issues"]

    assert issues[0]["host_ip_list"] == ["192.0.2.26"]
    assert issues[1]["host_ip_list"] == ["10.0.0.1", "10.0.0.2"]
    assert issues[2]["host_ip_list"] == []
    assert issues[3]["host_ip_list"] == []


def test_case_list_command_extra_data_returns_normalized_cases(mocker):
    """
    Given:
        - args for the case list command with extra_data=true.
        - The client returns raw extra-data records with nested alerts/artifacts.
    When:
        - Running case_list_command.
    Then:
        - The extra-data client method is used (search_cases is NOT called).
        - The outputs are normalized into case-shaped records (mapped fields + nested data).
        - The CommandResults metadata (outputs_prefix, key field, raw_response) is correct.
    """
    from CortexXDRIR import Client, case_list_command

    raw_records = [
        {
            "incident": {
                "incident_id": "100",
                "incident_name": "My Case",
                "status": "new",
                "incident_domain": "example.com",
            },
            "alerts": {"data": [{"alert_id": "a1"}]},
            "file_artifacts": {"data": [{"name": "file.exe"}]},
            "network_artifacts": {"data": [{"ip": "1.2.3.4"}]},
        }
    ]

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_extra_data = mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=raw_records)
    mock_search = mocker.patch.object(Client, "search_cases")

    result = case_list_command(client, {"extra_data": "true", "case_id": "100"})

    # The extra-data path was taken, not the regular search path.
    mock_extra_data.assert_called_once()
    mock_search.assert_not_called()

    assert result.outputs_prefix == "PaloAltoNetworksXDR.Case"
    assert result.outputs_key_field == "case_id"
    assert result.raw_response == raw_records

    assert isinstance(result.outputs, list)
    assert len(result.outputs) == 1
    case = result.outputs[0]
    assert case["case_id"] == "100"
    assert case["case_name"] == "My Case"
    assert case["case_domain"] == "example.com"
    assert case["Issues"] == [{"issue_id": "a1", "host_ip_list": [], "case_id": "100"}]
    assert case["FileArtifacts"] == [{"name": "file.exe", "case_id": "100"}]
    assert case["NetworkArtifacts"] == [{"ip": "1.2.3.4", "case_id": "100"}]


def test_case_list_command_extra_data_maps_sort_field(mocker):
    """
    Given:
        - args for the case list command with extra_data=true and sort_field=case_id.
    When:
        - Running case_list_command.
    Then:
        - The case-shaped sort field is translated to the incident-shaped sort field
          (case_id -> incident_id) before calling the extra-data client method.
    """
    from CortexXDRIR import Client, case_list_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_extra_data = mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=[])

    case_list_command(client, {"extra_data": "true", "sort_field": "case_id", "sort_order": "asc"})

    call_kwargs = mock_extra_data.call_args.kwargs
    assert call_kwargs["sort_field"] == "incident_id"
    assert call_kwargs["sort_order"] == "asc"


def test_case_list_command_alert_sources(mocker):
    """
    Given:
        - args for the case list command with alert_sources.
    When:
        - Running case_list_command with extra_data=true and with extra_data=false.
    Then:
        - With extra_data=true, the alert sources are passed to get_multiple_incidents_extra_data.
        - With extra_data=false, no alert_sources filter is sent to search_cases.
    """
    from CortexXDRIR import Client, case_list_command

    client = Client(base_url=f"{XDR_URL}/public_api/v1", verify=False, timeout=120, proxy=False)
    mock_extra_data = mocker.patch.object(Client, "get_multiple_incidents_extra_data", return_value=[])
    mock_search = mocker.patch.object(Client, "search_cases", return_value=[])

    case_list_command(client, {"extra_data": "true", "alert_sources": "XDR Agent,Correlation"})
    assert mock_extra_data.call_args.kwargs["alert_sources"] == ["XDR Agent", "Correlation"]

    case_list_command(client, {"extra_data": "false", "alert_sources": "XDR Agent,Correlation"})
    sent_filters = mock_search.call_args.args[0]["request_data"]["filters"]
    assert all(search_filter["field"] != "alert_sources" for search_filter in sent_filters)
