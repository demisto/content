import io
import json
import time
import zipfile
from datetime import datetime, UTC

import dateparser
import pytest
import demistomock as demisto
from importlib import import_module
import os
import sys
import builtins

sentinelone_v2 = import_module("SentinelOne-V2")
main = sentinelone_v2.main

UAM_ALERT_ID = "01tc8est-test-7a6f-beeb-eddummya986"
THREAT_ID = "2421825212122725692"
BASE_URL = "https://usea1.sentinelone.net"
BASE_PARAMS = {"token": "token", "url": BASE_URL, "api_version": "2.1"}
GRAPHQL_URL = f"{BASE_URL}/web/api/v2.1/unifiedalerts/graphql"
THREATS_URL = f"{BASE_URL}/web/api/v2.1/threats"


def _make_client() -> "sentinelone_v2.Client":
    """Return a minimal Client instance for unit tests."""
    return sentinelone_v2.Client(
        base_url=f"{BASE_URL}/web/api/v2.1",
        verify=False,
        proxy=False,
        headers={"Authorization": "ApiToken token"},
    )


def util_load_json(path):
    # Always resolve path relative to this test file's directory
    base = os.path.dirname(__file__)
    with open(os.path.join(base, path), encoding="utf-8") as f:
        return json.loads(f.read())


@pytest.fixture()
def demisto_mocker_2_1(mocker):
    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "token": "token",
            "url": "https://usea1.sentinelone.net",
            "api_version": "2.1",
            "fetch_threat_rank": "4",
            "fetch_type": "Threats",
        },
    )
    mocker.patch.object(demisto, "getLastRun", return_value={"time": 1558541949000})
    mocker.patch.object(demisto, "incidents")


@pytest.fixture()
def demisto_mocker_2_0(mocker):
    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "token": "token",
            "url": "https://usea1.sentinelone.net",
            "api_version": "2.0",
            "fetch_threat_rank": "4",
            "fetch_type": "Threats",
        },
    )
    mocker.patch.object(demisto, "getLastRun", return_value={"time": 1558541949000})
    mocker.patch.object(demisto, "incidents")
    mocker.patch.object(demisto, "results")


def test_fetch_incidents__2_1(mocker, requests_mock, demisto_mocker_2_1):
    """
    When:
        fetch-incident and API version is 2.1
    Returns:
        All the threats received by the API as incidents regardless to the rank.
    """
    raw_threat_response = util_load_json("test_data/get_threats_2_1_raw_response.json")
    incidents_for_fetch = util_load_json("test_data/incidents_2_1.json")
    mocker.patch.object(demisto, "command", return_value="fetch-incidents")
    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.1/threats", json=raw_threat_response)

    main()

    assert demisto.incidents.call_count == 1
    incidents = demisto.incidents.call_args[0][0]
    assert len(incidents) == 4
    assert incidents[0]["occurred"] == "2019-09-15T12:05:49.095889Z"
    assert incidents[1]["occurred"] == "2019-09-15T12:14:42.440985Z"
    assert incidents[2]["occurred"] == "2019-09-15T12:14:43.349807Z"
    assert incidents[3]["occurred"] == "2019-09-15T12:14:44.069617Z"
    assert incidents_for_fetch == incidents


def test_fetch_incidents__2_0(mocker, requests_mock, demisto_mocker_2_0):
    """
    When:
        fetch-incident and API version is 2.0
    Returns:
        List of incidents with rank threshold matches to the fetch_threat_rank.
    """
    raw_threat_response = util_load_json("test_data/get_threats_2_0_raw_response.json")
    incidents_for_fetch = util_load_json("test_data/incidents_2_0.json")
    mocker.patch.object(demisto, "command", return_value="fetch-incidents")
    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.0/threats", json=raw_threat_response)

    main()

    assert demisto.incidents.call_count == 1
    incidents = demisto.incidents.call_args[0][0]
    assert len(incidents) == 2
    assert incidents[0]["occurred"] == "2019-09-15T12:05:49.095889Z"
    assert incidents[1]["occurred"] == "2019-09-15T12:14:42.440985Z"
    assert incidents_for_fetch == incidents


def test_get_threats_outputs():
    """
    When:
        parsing raw response from the API to XSOAR output
    Returns:
        List of threat outputs.
    """
    raw_threat_response = util_load_json("test_data/get_threats_2_1_raw_response.json")["data"]
    expected = util_load_json("test_data/threats_outputs.json")
    threats_output = list(sentinelone_v2.get_threats_outputs(raw_threat_response))
    assert expected == threats_output


def test_get_agents_outputs():
    """
    When:
        parsing raw response of agents from the API to XSOAR output
    Returns:
        List of agents.
    """
    raw_agent_response = util_load_json("test_data/agents_raw_response.json")
    expected = util_load_json("test_data/agent_outputs.json")
    agent_output = list(sentinelone_v2.get_agents_outputs(raw_agent_response))
    assert expected == agent_output


def test_fetch_uam_alerts(mocker, requests_mock):
    """
    When:
        fetch-incidents is called with fetch_uam_alert_type configured.
    Then:
        Ensure UAM alerts are fetched via GraphQL and converted to XSOAR incidents with correct mapping.
    """

    mock_graphql_response = util_load_json("test_data/uam_alerts_raw.json")
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/unifiedalerts/graphql", json=mock_graphql_response)

    # Mock demisto params to include UAM fetch settings
    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "token": "token",
            "url": "https://usea1.sentinelone.net",
            "api_version": "2.1",
            "fetch_type": "None",  # Disable standard Threats/Alerts for this test
            "fetch_uam_alert_type": "ALL",
            "fetch_limit": "10",
        },
    )

    # Set the last run to a time before our mock incident
    mocker.patch.object(demisto, "getLastRun", return_value={"uam_time": 1735041600000})
    mocker.patch.object(demisto, "command", return_value="fetch-incidents")
    mock_incidents = mocker.patch.object(demisto, "incidents")

    main()

    assert mock_incidents.call_count == 1
    incidents = mock_incidents.call_args[0][0]

    assert len(incidents) == 1
    uam_incident = incidents[0]

    assert uam_incident["name"] == "Sentinel One UAM Alert: Malicious Activity Detected"
    assert uam_incident["occurred"] == "2025-12-23T12:24:03.059Z"
    assert uam_incident["severity"] == 4

    # Verify Custom Fields
    custom_fields = uam_incident["CustomFields"]
    assert custom_fields["sentineloneaccountid"] == "12345"
    assert custom_fields["sentinelonesitename"] == "Default site"


def test_fetch_uam_alerts_shifted_window(mocker, requests_mock):
    """
    When:
        fetch-incidents is called with fetch_uam_alert_type configured.
    Then:
        The GraphQL query must include both start and end timestamps, with end = now - 5 minutes,
        so that alerts have time to be indexed by SentinelOne before being queried (Geopost fix).
        uam_time in lastRun must advance to the window end (uam_query_to), not the last alert's createdAt.
    """
    import time as time_module

    mock_graphql_response = util_load_json("test_data/uam_alerts_raw.json")
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/unifiedalerts/graphql", json=mock_graphql_response)

    uam_last_fetch = 1735041600000  # window start stored in lastRun
    now_ms = int(time_module.time() * 1000)
    expected_query_to = now_ms - sentinelone_v2.UAM_FETCH_DELAY_MS  # now - 5 min

    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "token": "token",
            "url": "https://usea1.sentinelone.net",
            "api_version": "2.1",
            "fetch_type": "None",
            "fetch_uam_alert_type": "ALL",
            "fetch_limit": "10",
        },
    )
    mocker.patch.object(demisto, "getLastRun", return_value={"uam_time": uam_last_fetch})
    mocker.patch.object(demisto, "command", return_value="fetch-incidents")
    mocker.patch.object(demisto, "incidents")
    mock_set_last_run = mocker.patch.object(demisto, "setLastRun")

    main()

    sent_query = requests_mock.last_request.json()["query"]

    # Query must contain the window start
    assert str(uam_last_fetch) in sent_query, "GQL query must include the start timestamp"

    # Query must contain an end timestamp (shifted window)
    assert "end:" in sent_query, "GQL query must include an end timestamp for the shifted window"

    # uam_time saved to lastRun must be the window end (uam_query_to), not the last alert's createdAt
    saved_uam_time = mock_set_last_run.call_args[0][0]["uam_time"]["ALL"]
    tolerance_ms = 5000  # 5 seconds to account for test execution time
    assert (
        abs(saved_uam_time - expected_query_to) < tolerance_ms
    ), f"uam_time ({saved_uam_time}) must be close to now-5min ({expected_query_to}), not the last alert's createdAt"


def test_fetch_file(mocker, requests_mock):
    """
    When:
        fetch file request submitted
    Returns
        "String that it was successfully initiated"
    """
    agent_id = 1
    requests_mock.post(f"https://usea1.sentinelone.net/web/api/v2.1/agents/{agent_id}/actions/fetch-files", json={})

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-fetch-file")
    mocker.patch.object(
        demisto,
        "args",
        return_value={"agent_id": agent_id, "file_path": "/does/not/matter/for/test", "password": "doesnotmatterfortest"},
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    sentinelone_v2.return_results.assert_called_once_with(
        f"Intiated fetch-file action for /does/not/matter/for/test on Agent {agent_id}"
    )


def test_download_fetched_file(mocker, requests_mock, capfd):
    """
    When:
        request sent to retrieve a downloaded file
    Return:
        File entry of the file downloaded
    """
    agent_id = 1
    test_data_path = os.path.join(os.path.dirname(__file__), "test_data", "download_fetched_file.zip")
    with open(test_data_path, "rb") as f:
        dffzip_contents = f.read()

    requests_mock.get(f"https://usea1.sentinelone.net/web/api/v2.1/agents/{agent_id}/uploads/1", content=dffzip_contents)

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-download-fetched-file")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "agent_id": agent_id,
            "activity_id": "1",
            "password": "password",  # This matches the password of the `download_fetched_file.zip` file in test_data
        },
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results, file_result = call[0].args[0]

    assert command_results.outputs["Path"] == "download_fetched_file/test.txt"
    assert file_result["File"] == "download_fetched_file_test.txt"


def _build_zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


@pytest.mark.parametrize(
    "entries, expected",
    [
        ({"manifest.json": b"{}", "C/": b"", "C/path/": b"", "C/path/file.txt": b"hello"}, ("C/path/file.txt", b"hello")),
        ({"manifest.json": b"{}", "C/path/file.txt": b"hello"}, ("C/path/file.txt", b"hello")),
    ],
)
def test_extract_sentinelone_zip_file(entries, expected):
    """
    Given:
        A zip with and without explicit directory entries
    Then:
        The collected file is returned, never a directory entry
    """
    assert sentinelone_v2.extract_sentinelone_zip_file(_build_zip(entries), "password") == expected


def test_extract_sentinelone_zip_file_no_file():
    """
    Given:
        A zip containing only the manifest and directory entries
    Then:
        A DemistoException is raised
    """
    zip_data = _build_zip({"manifest.json": b"{}", "C/": b"", "C/path/": b""})
    with pytest.raises(sentinelone_v2.DemistoException, match="No file found"):
        sentinelone_v2.extract_sentinelone_zip_file(zip_data, "password")


def test_get_blocklist(mocker, requests_mock):
    """
    When:
        Request is made to retrieve the blocklist
    Return:
        The blocklist
    """
    raw_blockist_response = util_load_json("test_data/get_blocklist.json")
    blocklist_results = util_load_json("test_data/get_blocklist_results.json")
    requests_mock.get(
        "https://usea1.sentinelone.net/web/api/v2.1/restrictions?tenant=True&groupIds=group_id&siteIds=site_id"
        "&accountIds=account_id&skip=0&limit=1&sortBy=updatedAt&sortOrder=desc",
        json=raw_blockist_response,
    )

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-blocklist")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "offset": "0",
            "limit": "1",
            "group_ids": ["group_id"],
            "site_ids": ["site_id"],
            "account_ids": ["account_id"],
            "global": "true",
        },
    )

    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]

    assert command_results.outputs == blocklist_results


def test_remove_hash_from_blocklist_global(mocker, requests_mock):
    """
    When:
        A hash is removed from the blocklist globally (no scope)
    Return:
        Status that it has been removed from the blocklist
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = (
        "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
        "?tenant=True&skip=0&limit=4&sortBy=updatedAt&sortOrder=asc&value__contains=" + sha1
    )
    raw_blockist_response = util_load_json("test_data/remove_hash_from_blocklist.json")
    requests_mock.get(url, json=raw_blockist_response)
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/restrictions", json={"data": []})

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-remove-hash-from-blocklist")
    mocker.patch.object(demisto, "args", return_value={"sha1": sha1})

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Removed 1 entries from blocklist"


def test_remove_hash_from_blocklist_global_sha256(mocker, requests_mock):
    """
    When:
        A SHA256 hash is removed from the blocklist globally (no scope)
    Return:
        Status that it has been removed from the blocklist
    """
    sha256 = "3a7bd3e2360a3d5bca2c7e6f3c4d7b1a2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8"
    url = (
        "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
        "?tenant=True&skip=0&limit=4&sortBy=updatedAt&sortOrder=asc&value__contains=" + sha256
    )
    raw_blockist_response = util_load_json("test_data/remove_hash_from_blocklist_sha256.json")
    requests_mock.get(url, json=raw_blockist_response)
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/restrictions", json={"data": []})

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-remove-hash-from-blocklist")
    mocker.patch.object(demisto, "args", return_value={"sha256Value": sha256})

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["hash"] == sha256
    assert outputs["status"] == "Removed 1 entries from blocklist"


def test_remove_hash_from_blocklist_multiple_site_scope(mocker, requests_mock):
    mocker.patch.object(sys, "exit")
    """
    When:
        A hash is removed from the blocklist for multiple sites
    Return:
        Status that it has been removed from the blocklist
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    raw_blockist_response = util_load_json("test_data/remove_hash_from_blocklist.json")
    requests_mock.get(
        "https://usea1.sentinelone.net/web/api/v2.1/restrictions",
        json=raw_blockist_response,
        request_headers={"Authorization": "ApiToken token"},
        complete_qs=False,  # ignore exact query string match
    )

    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/restrictions", json={"data": []})

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-remove-hash-from-blocklist")
    mocker.patch.object(
        demisto, "args", return_value={"sha1": sha1, "os_type": "WINDOWS", "site_ids": "2134673222384,2144637475766"}
    )

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Removed 1 entries from blocklist"


def test_remove_hash_from_blocklist_single_site_scope(mocker, requests_mock):
    """
    When:
        A hash is removed from the blocklist for a specific site
    Return:
        Status that it has been removed from the blocklist
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = (
        "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
        "?tenant=False&siteIds=2134673222384&skip=0&limit=20&osTypes=WINDOWS&sortBy=updatedAt&sortOrder=asc&value__contains="
        + sha1
    )
    raw_blockist_response = util_load_json("test_data/remove_hash_from_blocklist.json")
    requests_mock.get(url, json=raw_blockist_response)
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/restrictions", json={"data": []})

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-remove-hash-from-blocklist")
    mocker.patch.object(demisto, "args", return_value={"sha1": sha1, "os_type": "WINDOWS", "site_ids": "2134673222384"})

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Removed 1 entries from blocklist"


def test_remove_hash_from_blocklist_wrong_site_scope(mocker, requests_mock):
    """
    When:
        An invalid site_id is provided, the response should indicate that the hash is not on the blocklist.
    Return:
        Status indicating the hash is not found on the blocklist.
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"

    # Construct the URL with the invalid site ID
    url = (
        f"https://usea1.sentinelone.net/web/api/v2.1/restrictions"
        f"?tenant=False&siteIds=2134673222300&skip=0&limit=20&osTypes=WINDOWS&sortBy=updatedAt&sortOrder=asc&value__contains={sha1}"
    )

    # Simulate the hash not being on the blocklist (empty list)
    raw_blocklist_response = {"data": []}  # Empty response indicates hash not found

    # Mock the GET request to return the blocklist response indicating the hash is not on the blocklist
    requests_mock.get(url, json=raw_blocklist_response)

    # Mock the DELETE request (this should not be called as the hash is not found)
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/restrictions", json={"data": []})

    # Mocking the 'demisto' environment as in the reference test
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-remove-hash-from-blocklist")
    mocker.patch.object(demisto, "args", return_value={"sha1": sha1, "os_type": "WINDOWS", "site_ids": "2134673222300"})

    # Patch the return_results function to capture the result of the command execution
    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    # Run the main function which triggers the integration logic
    main()

    # Capture the call and assert the correct outputs
    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    # Assertions for the test
    assert outputs["hash"] == sha1
    assert outputs["status"] == "Not on blocklist"  # Status should indicate hash is not on blocklist

    # Ensure that the GET and DELETE requests were called
    assert len(requests_mock.request_history) == 1  # Only one GET request, no DELETE since hash is not found
    assert requests_mock.request_history[0].method == "GET"  # First request is GET

    # Ensure the GET request was called with the correct URL (with the invalid site_id)
    assert requests_mock.request_history[0].url == url


def test_remove_hash_from_blocklist_invalid_site_id(mocker, requests_mock):
    """
    When:
        An invalid site_id (e.g., site_id = 0) is provided, the response should indicate that the site_id is invalid.
    Return:
        Status indicating an invalid site_id error.
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"

    # Construct the URL with an invalid site ID (0)
    url = (
        f"https://usea1.sentinelone.net/web/api/v2.1/restrictions"
        f"?tenant=False&siteIds=0&skip=0&limit=20&osTypes=WINDOWS&sortBy=updatedAt&sortOrder=asc&value__contains={sha1}"
    )

    # Mocking the error response from SentinelOne API for invalid siteId
    error_response = {
        "errors": [
            {
                "code": 4000010,
                "detail": "siteIds: 0: Must be greater than or equal to 100000000000000000.",
                "title": "Validation Error",
            }
        ]
    }

    # Mock the GET request to return the error response for invalid siteId
    requests_mock.get(url, json=error_response, status_code=400)

    # Mock the DELETE request (this should not be called due to the error)
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/restrictions", json={"data": []})

    # Mocking the 'demisto' environment as in the reference test
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-remove-hash-from-blocklist")
    mocker.patch.object(demisto, "args", return_value={"sha1": sha1, "os_type": "WINDOWS", "site_ids": "0"})

    # Patch the return_results function to capture the result of the command execution
    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    # Run the main function which triggers the integration logic
    main()

    # Capture the call and assert the correct outputs
    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    # Assertions for the test
    assert outputs["hash"] == sha1
    assert outputs["status"] == "Error: Invalid siteId - siteIds: 0: Must be greater than or equal to 100000000000000000."

    # Ensure that the GET request was called with the correct URL (with invalid site_id)
    assert len(requests_mock.request_history) == 1  # Only one GET request due to the error
    assert requests_mock.request_history[0].method == "GET"  # First request is GET

    # Ensure the GET request was called with the correct URL (with the invalid site_id)
    assert requests_mock.request_history[0].url == url


def test_remove_hash_from_blocklist_multiple_group_scope(mocker, requests_mock):
    """
    When:
        A hash is removed from the blocklist for multiple group
    Return:
        Status that it has been removed from the blocklist
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = (
        "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
        "?tenant=False&groupIds=3327473684756,3365722136475&skip=0&limit=20&osTypes=WINDOWS&sortBy=updatedAt&sortOrder=asc&value__contains="
        + sha1
    )
    raw_blockist_response = util_load_json("test_data/remove_hash_from_blocklist.json")
    requests_mock.get(url, json=raw_blockist_response)
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/restrictions", json={"data": []})

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-remove-hash-from-blocklist")
    mocker.patch.object(
        demisto, "args", return_value={"sha1": sha1, "os_type": "WINDOWS", "group_ids": "3327473684756,3365722136475"}
    )

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Removed 1 entries from blocklist"


def test_remove_hash_from_blocklist_single_group_scope(mocker, requests_mock):
    """
    When:
        A hash is removed from the blocklist for a specific group
    Return:
        Status that it has been removed from the blocklist
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = (
        "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
        "?tenant=False&groupIds=3327473684756&skip=0&limit=20&osTypes=WINDOWS&sortBy=updatedAt&sortOrder=asc&value__contains="
        + sha1
    )
    raw_blockist_response = util_load_json("test_data/remove_hash_from_blocklist.json")
    requests_mock.get(url, json=raw_blockist_response)
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/restrictions", json={"data": []})

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-remove-hash-from-blocklist")
    mocker.patch.object(demisto, "args", return_value={"sha1": sha1, "os_type": "WINDOWS", "group_ids": "3327473684756"})

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Removed 1 entries from blocklist"


def test_remove_hash_from_blocklist_multiple_account_scope(mocker, requests_mock):
    """
    When:
        A hash is removed from the blocklist for multiple account
    Return:
        Status that it has been removed from the blocklist
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = (
        "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
        "?tenant=False&accountIds=4437562837465,4467983212746&skip=0&limit=20&osTypes=WINDOWS&sortBy=updatedAt&sortOrder=asc&value__contains="
        + sha1
    )
    raw_blockist_response = util_load_json("test_data/remove_hash_from_blocklist.json")
    requests_mock.get(url, json=raw_blockist_response)
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/restrictions", json={"data": []})

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-remove-hash-from-blocklist")
    mocker.patch.object(
        demisto, "args", return_value={"sha1": sha1, "os_type": "WINDOWS", "account_ids": "4437562837465,4467983212746"}
    )

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Removed 1 entries from blocklist"


def test_remove_hash_from_blocklist_single_account_scope(mocker, requests_mock):
    """
    When:
        A hash is removed from the blocklist for a specific account
    Return:
        Status that it has been removed from the blocklist
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = (
        "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
        "?tenant=False&accountIds=4437562837465&skip=0&limit=20&osTypes=WINDOWS&sortBy=updatedAt&sortOrder=asc&value__contains="
        + sha1
    )
    raw_blockist_response = util_load_json("test_data/remove_hash_from_blocklist.json")
    requests_mock.get(url, json=raw_blockist_response)
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/restrictions", json={"data": []})

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-remove-hash-from-blocklist")
    mocker.patch.object(demisto, "args", return_value={"sha1": sha1, "os_type": "WINDOWS", "account_ids": "4437562837465"})

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Removed 1 entries from blocklist"


def test_add_hash_to_blocklist_args_multiple_site_ids(mocker, requests_mock):
    """
    Test: args multiple site_ids
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
    requests_mock.post(url, json={"data": []})

    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "token": "token",
            "url": "https://usea1.sentinelone.net",
            "api_version": "2.1",
            "fetch_threat_rank": "4",
        },
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-add-hash-to-blocklist")
    args = {"sha1": sha1, "os_type": "WINDOWS", "site_ids": "2134673222384,2144637475766"}
    mocker.patch.object(demisto, "args", return_value=args)
    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    request_body = requests_mock.last_request.json()
    request_filter = request_body.get("filter")

    assert sorted(request_filter.get("siteIds").split(",")) == sorted(["2134673222384", "2144637475766"])

    call = mock_return_results.call_args_list
    assert call, "return_results not called"

    result = call[0].args[0]
    outputs = result.outputs

    assert outputs["hash"] == sha1

    actual_sites = sorted(outputs["status"].replace("Added to site: ", "").replace(" blocklist", "").split(","))
    expected_sites = sorted(["2134673222384", "2144637475766"])
    assert actual_sites == expected_sites

    assert sorted(outputs["site_ids"].split(",")) == expected_sites


def test_add_hash_to_blocklist_args_single_site_id(mocker, requests_mock):
    """
    Test: arg single site_id
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
    requests_mock.post(url, json={"data": []})
    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "token": "token",
            "url": "https://usea1.sentinelone.net",
            "api_version": "2.1",
            "fetch_threat_rank": "4",
        },
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-add-hash-to-blocklist")
    args = {"sha1": sha1, "os_type": "WINDOWS", "site_ids": "2134673222384"}
    mocker.patch.object(demisto, "args", return_value=args)
    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    request_body = requests_mock.last_request.json()
    request_filter = request_body.get("filter")
    assert request_filter.get("siteIds") == "2134673222384"

    call = mock_return_results.call_args_list
    assert call, "return_results not called"

    result = call[0].args[0]
    outputs = result.outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Added to site: 2134673222384 blocklist"
    assert outputs.get("site_ids") == "2134673222384"


def test_add_hash_to_blocklist_invalid_site_id(mocker, requests_mock):
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"

    error_response = {
        "errors": [
            {
                "code": 4000010,
                "detail": "siteIds: 0: Must be greater than or equal to 100000000000000000.",
                "title": "Validation Error",
            }
        ]
    }

    # Mock the POST request to the SentinelOne API to return validation error
    requests_mock.post(
        "https://usea1.sentinelone.net/web/api/v2.1/restrictions",
        json=error_response,
        status_code=400,
    )

    # Patch demisto.args() to provide inputs
    mocker.patch.object(demisto, "args", return_value={"sha1": sha1, "os_type": "WINDOWS", "site_ids": "0"})

    # Patch demisto.params() to provide integration params
    mocker.patch.object(
        demisto, "params", return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"}
    )

    # Patch demisto.command() to simulate command name
    mocker.patch.object(demisto, "command", return_value="sentinelone-add-hash-to-blocklist")

    # Patch return_results to capture the output
    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    # Run main() which will call add_hash_to_blocklist internally
    main()

    # Check what was returned
    call_args = mock_return_results.call_args[0][0]
    outputs = call_args.outputs

    assert outputs["hash"] == sha1
    assert "Invalid siteId" in outputs["status"] or "Validation Error" in outputs["status"]

    # You can also assert the requests_mock history to confirm one POST call with the invalid site id
    assert len(requests_mock.request_history) == 1
    assert requests_mock.request_history[0].method == "POST"


def test_add_hash_to_blocklist_wrong_site_id(mocker, requests_mock):
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"

    error_response = {
        "errors": [
            {
                "code": 4000010,
                "detail": "Cannot find blocklist or exclusion for the requested scope [2163822726089822800]",
                "title": "Validation Error",
            }
        ]
    }

    # Mock the POST request to the SentinelOne API to return validation error
    requests_mock.post(
        "https://usea1.sentinelone.net/web/api/v2.1/restrictions",
        json=error_response,
        status_code=400,
    )

    # Patch demisto.args() to provide inputs
    mocker.patch.object(demisto, "args", return_value={"sha1": sha1, "os_type": "WINDOWS", "site_ids": "2163822726089822800"})

    # Patch demisto.params() to provide integration params
    mocker.patch.object(
        demisto, "params", return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"}
    )

    # Patch demisto.command() to simulate command name
    mocker.patch.object(demisto, "command", return_value="sentinelone-add-hash-to-blocklist")

    # Patch return_results to capture the output
    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    # Run main() which will call add_hash_to_blocklist internally
    main()

    # Get what was returned by return_results()
    call_args = mock_return_results.call_args[0][0]

    outputs = call_args.outputs
    readable = call_args.readable_output

    assert outputs["hash"] == sha1
    assert "Invalid siteId" in outputs["status"] or "Validation Error" in outputs["status"]
    assert "Cannot find blocklist or exclusion for the requested scope" in readable

    # Confirm one POST call with the invalid site id was made
    assert len(requests_mock.request_history) == 1
    assert requests_mock.request_history[0].method == "POST"


def test_add_hash_to_blocklist_args_multiple_group_ids(mocker, requests_mock):
    """
    Test: args multiple group_ids
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
    requests_mock.post(url, json={"data": []})
    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "token": "token",
            "url": "https://usea1.sentinelone.net",
            "api_version": "2.1",
            "fetch_threat_rank": "4",
        },
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-add-hash-to-blocklist")
    args = {"sha1": sha1, "os_type": "WINDOWS", "group_ids": "3327473684756,3365722136475"}
    mocker.patch.object(demisto, "args", return_value=args)
    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    request_body = requests_mock.last_request.json()
    request_filter = request_body.get("filter")
    assert request_filter.get("groupIds") == "3327473684756,3365722136475"

    call = mock_return_results.call_args_list
    assert call, "return_results not called"

    result = call[0].args[0]
    outputs = result.outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Added to group: 3327473684756,3365722136475 blocklist"
    assert outputs.get("group_ids") == "3327473684756,3365722136475"


def test_add_hash_to_blocklist_args_single_group_id(mocker, requests_mock):
    """
    Test: args single group_id
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
    requests_mock.post(url, json={"data": []})
    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "token": "token",
            "url": "https://usea1.sentinelone.net",
            "api_version": "2.1",
            "fetch_threat_rank": "4",
        },
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-add-hash-to-blocklist")
    args = {"sha1": sha1, "os_type": "WINDOWS", "group_ids": "3327473684756"}
    mocker.patch.object(demisto, "args", return_value=args)
    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    request_body = requests_mock.last_request.json()
    request_filter = request_body.get("filter")
    assert request_filter.get("groupIds") == "3327473684756"

    call = mock_return_results.call_args_list
    assert call, "return_results not called"

    result = call[0].args[0]
    outputs = result.outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Added to group: 3327473684756 blocklist"
    assert outputs.get("group_ids") == "3327473684756"


def test_add_hash_to_blocklist_args_multiple_account_ids(mocker, requests_mock):
    """
    Test: args multiple account_ids
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
    requests_mock.post(url, json={"data": []})
    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "token": "token",
            "url": "https://usea1.sentinelone.net",
            "api_version": "2.1",
            "fetch_threat_rank": "4",
        },
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-add-hash-to-blocklist")
    args = {"sha1": sha1, "os_type": "WINDOWS", "account_ids": "4437562837465,4467983212746"}
    mocker.patch.object(demisto, "args", return_value=args)
    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    request_body = requests_mock.last_request.json()
    request_filter = request_body.get("filter")
    assert request_filter.get("accountIds") == "4437562837465,4467983212746"

    call = mock_return_results.call_args_list
    assert call, "return_results not called"

    result = call[0].args[0]
    outputs = result.outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Added to account: 4437562837465,4467983212746 blocklist"
    assert outputs.get("account_ids") == "4437562837465,4467983212746"


def test_add_hash_to_blocklist_args_single_account_id(mocker, requests_mock):
    """
    Test: args single account_id
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
    requests_mock.post(url, json={"data": []})
    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "token": "token",
            "url": "https://usea1.sentinelone.net",
            "api_version": "2.1",
            "fetch_threat_rank": "4",
        },
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-add-hash-to-blocklist")
    args = {"sha1": sha1, "os_type": "WINDOWS", "account_ids": "4437562837465"}
    mocker.patch.object(demisto, "args", return_value=args)
    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    request_body = requests_mock.last_request.json()
    request_filter = request_body.get("filter")
    assert request_filter.get("accountIds") == "4437562837465"

    call = mock_return_results.call_args_list
    assert call, "return_results not called"

    result = call[0].args[0]
    outputs = result.outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Added to account: 4437562837465 blocklist"
    assert outputs.get("account_ids") == "4437562837465"


def test_add_hash_to_blocklist_global_fallback(mocker, requests_mock):
    """
    Test: No args, global fallback
    """
    sha1 = "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    url = "https://usea1.sentinelone.net/web/api/v2.1/restrictions"
    requests_mock.post(url, json={"data": []})
    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "token": "token",
            "url": "https://usea1.sentinelone.net",
            "api_version": "2.1",
            "fetch_threat_rank": "4",
        },
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-add-hash-to-blocklist")
    args = {"sha1": sha1, "os_type": "WINDOWS"}
    mocker.patch.object(demisto, "args", return_value=args)
    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    request_body = requests_mock.last_request.json()
    request_filter = request_body.get("filter")
    assert request_filter.get("tenant") is True

    call = mock_return_results.call_args_list
    assert call, "return_results not called"

    result = call[0].args[0]
    outputs = result.outputs

    assert outputs["hash"] == sha1
    assert outputs["status"] == "Added to global blocklist"


def test_remove_item_from_whitelist(mocker, requests_mock):
    """
    When:
        A hash is removed from the whitelist
    Return:
        Status that it has been removed from the whitelist
    """
    raw_whitelist_response = util_load_json("test_data/remove_item_from_whitelist.json")
    requests_mock.get(
        "https://usea1.sentinelone.net/web/api/v2.1/exclusions?osTypes=windows&type=white_hash"
        "&value__contains=f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2&"
        "includeChildren=True&includeParents=True&limit=5",
        json=raw_whitelist_response,
    )
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/exclusions", json={"data": []})

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-remove-item-from-whitelist")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            # 'sha1': 'f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2'
            "item": "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2",
            "exclusion_type": "white_hash",
            "os_type": "windows",
        },
    )

    mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = sentinelone_v2.return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["item"] == "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2"
    assert outputs["status"] == "Removed 1 entries from whitelist"


def test_update_threat_analyst_verdict(mocker, requests_mock):
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/threats/analyst-verdict", json={"data": {"affected": 1}})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-update-threats-verdict")
    mocker.patch.object(demisto, "args", return_value={"threat_ids": "1234567890", "verdict": "true_positive"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [{"ID": "1234567890", "Updated": True, "Update": {"Action": "true_positive"}}]


def test_update_alert_analyst_verdict(mocker, requests_mock):
    requests_mock.post(
        "https://usea1.sentinelone.net/web/api/v2.1/cloud-detection/alerts/analyst-verdict", json={"data": {"affected": 1}}
    )
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-update-alerts-verdict")
    mocker.patch.object(demisto, "args", return_value={"alert_ids": "1234567890", "verdict": "true_positive"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [{"ID": "1234567890", "Updated": True, "Update": {"Action": "true_positive"}}]


def test_update_threat_status(mocker, requests_mock):
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/threats/incident", json={"data": {"affected": 1}})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-update-threats-status")
    mocker.patch.object(demisto, "args", return_value={"threat_ids": "1234567890", "status": "in_progress"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [{"ID": "1234567890", "Updated": True, "Status": "in_progress"}]


def test_update_alert_status(mocker, requests_mock):
    requests_mock.post(
        "https://usea1.sentinelone.net/web/api/v2.1/cloud-detection/alerts/incident", json={"data": {"affected": 1}}
    )
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-update-alerts-status")
    mocker.patch.object(demisto, "args", return_value={"alert_ids": "1234567890", "status": "in_progress"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [{"ID": "1234567890", "Updated": True, "Status": "in_progress"}]


def test_create_star_rule(mocker, requests_mock):
    raw_star_rule_response = util_load_json("test_data/create_star_rule_response.json")
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/cloud-detection/rules", json=raw_star_rule_response)
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-create-star-rule")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "name": "sample",
            "description": "description",
            "query": "sample query",
            "query_type": "events",
            "rule_severity": "Low",
            "account_ids": "1234567890",
            "group_ids": "1234567890",
            "site_ids": "123456789",
            "expiration_mode": "Permanent",
            "expiration_date": "",
            "network_quarantine": "true",
            "treatAsThreat": "suspicious",
        },
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == {}


def test_create_star_rule_with_query_lang(mocker, requests_mock):
    """
    Given: Valid args for sentinelone-create-star-rule with query_lang set to "2.0".
    When: Running the command.
    Then: queryLang is included in the request payload with value "2.0".
    """
    raw_star_rule_response = util_load_json("test_data/create_star_rule_response.json")
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/cloud-detection/rules", json=raw_star_rule_response)
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-create-star-rule")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "name": "sample",
            "description": "description",
            "query": "sample query",
            "query_type": "events",
            "rule_severity": "Low",
            "account_ids": "1234567890",
            "group_ids": "1234567890",
            "site_ids": "123456789",
            "expiration_mode": "Permanent",
            "expiration_date": "",
            "network_quarantine": "true",
            "treatAsThreat": "suspicious",
            "query_lang": "2.0",
        },
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    request_body = requests_mock.last_request.json()
    assert request_body.get("data", {}).get("queryLang") == "2.0"


def test_update_star_rule_with_query_lang(mocker, requests_mock):
    """
    Given: Valid args for sentinelone-update-star-rule with query_lang set to "1.0".
    When: Running the command.
    Then: queryLang is included in the request payload with value "1.0".
    """
    raw_star_rule_response = util_load_json("test_data/create_star_rule_response.json")
    requests_mock.put(
        "https://usea1.sentinelone.net/web/api/v2.1/cloud-detection/rules/225494730938493804",
        json=raw_star_rule_response,
    )
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-update-star-rule")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "rule_id": "225494730938493804",
            "name": "sample",
            "description": "description",
            "query": "sample query",
            "query_type": "events",
            "rule_severity": "Low",
            "account_ids": "1234567890",
            "group_ids": "1234567890",
            "site_ids": "123456789",
            "expiration_mode": "Permanent",
            "expiration_date": "",
            "network_quarantine": "true",
            "treatAsThreat": "suspicious",
            "query_lang": "1.0",
        },
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    request_body = requests_mock.last_request.json()
    assert request_body.get("data", {}).get("queryLang") == "1.0"


def test_enable_star_rules(mocker, requests_mock):
    requests_mock.put("https://usea1.sentinelone.net/web/api/v2.1/cloud-detection/rules/enable", json={"data": {"affected": 1}})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-enable-star-rules")
    mocker.patch.object(demisto, "args", return_value={"rule_ids": "1234567890"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [{"ID": "1234567890", "Enabled": True}]


def test_disable_star_rules(mocker, requests_mock):
    requests_mock.put("https://usea1.sentinelone.net/web/api/v2.1/cloud-detection/rules/disable", json={"data": {"affected": 1}})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-disable-star-rules")
    mocker.patch.object(demisto, "args", return_value={"rule_ids": "1234567890"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [{"ID": "1234567890", "Disabled": True}]


def test_delete_star_rule(mocker, requests_mock):
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/cloud-detection/rules", json={"data": {"affected": 1}})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-delete-star-rule")
    mocker.patch.object(demisto, "args", return_value={"rule_ids": "1234567890"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [{"ID": "1234567890", "Deleted": True}]


def test_get_events(mocker, requests_mock):
    """
    Given:
    When: run get events
    Then: ensure the context output are as expected and contained the 'ProcessID' and 'EventID' as id keys
    """
    from CommonServerPython import CommandResults

    requests_mock.get(
        "https://usea1.sentinelone.net/web/api/v2.1/dv/events",
        json={
            "data": [{"ProcessID": "ProcessID_1", "EventID": "EventID_1"}, {"ProcessID": "ProcessID_2", "EventID": "EventID_2"}]
        },
    )
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-events")
    mocker.patch.object(demisto, "args", return_value={"query_id": "1234567890"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    expected_context = (
        CommandResults(outputs_prefix="SentinelOne.Event", outputs_key_field=["ProcessID", "EventID"], outputs=[{}])
        .to_context()
        .get("EntryContext", {})
    )

    call = sentinelone_v2.return_results.call_args_list
    context_outputs = call[0].args[0].outputs
    assert all(key in context_outputs for key in expected_context)


def test_run_remote_script(mocker, requests_mock):
    """
    Given
        - required arguments i.e account_id, script_id, output_description, task_description, agent_ids and output_directory
    When
        - running sentinelone-run-remote-script command
    Then
        - returns a table of result had the affected process details
    """
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/remote-scripts/execute", json={"data": {"affected": 1}})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-run-remote-script")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "account_ids": "1234567890",
            "script_id": "1",
            "output_destination": "test",
            "task_description": "test",
            "output_directory": "file",
            "agent_ids": "2",
        },
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == {"affected": 1}


def test_initiate_endpoint_scan(mocker, requests_mock):
    """
    Given
        - required agent_ids argument
    When
        - running sentinelone-initiate-endpoint-scan command
    Then
        - returns a table of result had the details, like agent id and status of the scan
    """
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/agents/actions/initiate-scan", json={"data": {"affected": 1}})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-initiate-endpoint-scan")
    mocker.patch.object(demisto, "args", return_value={"agent_ids": "123456"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [{"Agent ID": "123456", "Initiated": True}]


def test_abort_endpoint_scan(mocker, requests_mock):
    """
    Given
        - required agent_ids argument
    When
        - running sentinelone-abort-endpoint-scan command
    Then
        - returns a table of result had the details, like agent id and status of the scan
    """
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/agents/actions/abort-scan", json={"data": {"affected": 1}})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-abort-endpoint-scan")
    mocker.patch.object(demisto, "args", return_value={"agent_ids": "123456"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [{"Agent ID": "123456", "Aborted": True}]


def test_endpoint_fetch_logs(mocker, requests_mock):
    """
    Given
        - required arguments i.e agent_ids, agents_logs, customer_facing_logs, platform_logs
    When
        - running sentinelone-endpoint-fetch-logs command
    Then
        - returns a table of result with the number of affected endpoints.
    """
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/agents/actions/fetch-logs", json={"data": {"affected": 1}})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-endpoint-fetch-logs")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "agent_ids": "123456",
            "agents_logs": "true",
            "customer_facing_logs": "false",
            "platform_logs": "false",
        },
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == {"Affected": 1}


def test_run_powerquery(mocker, requests_mock):
    """
    Given
        - required arguments i.e singularity_xdr_url, singularity_xdr_api_key, and query
    When
        - running sentinelone-run-powerquery command.
    Then
        - returns a table of query results with correct columns and data.
    """
    mock_response_data = {
        "cpuUsage": 49,
        "columns": [{"name": "dataSource.name"}, {"name": "dataSource.vendor"}],
        "warnings": [],
        "values": [
            ["Microsoft O365", "Microsoft"],
            ["Microsoft O365", "Microsoft"],
            ["Microsoft O365", "Microsoft"],
        ],
        "matchingEvents": 3.0,
        "status": "success",
        "omittedEvents": 0.0,
    }
    requests_mock.post(
        "https://example.com/api/powerQuery",
        json=mock_response_data,
    )
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-run-powerquery")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "query": 'dataSource.name = "Microsoft O365" | columns dataSource.name, dataSource.vendor| limit 3',
            "singularity_xdr_url": "https://example.com",
            "singularity_xdr_api_key": "api_key",
        },
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs["status"] == "success"
    assert command_results.outputs["matchingEvents"] == 3.0
    assert command_results.outputs["results"][0]["dataSource.name"] == "Microsoft O365"
    assert command_results.outputs["results"][0]["dataSource.vendor"] == "Microsoft"


def test_create_bulk_ioc(mocker, requests_mock):
    """
    Given
        - required arguments i.e entry_id, account_ids
    When
        - running sentinelone-create-bulk-ioc command
    Then
        - returns a table of result had the list of data from the API response
    """
    mock_ioc_payload = util_load_json("test_data/iocs_payload.json")
    mock_ioc_raw_response = util_load_json("test_data/iocs_raw_response.json")
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/threat-intelligence/iocs", json=mock_ioc_raw_response)

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-create-bulk-ioc")
    mocker.patch.object(
        demisto,
        "args",
        return_value={"entry_id": "fake-entry-id", "account_ids": "123456"},
    )
    mocker.patch.object(demisto, "getFilePath", return_value={"path": "fake_path", "name": "iocs.json"})
    mocker.patch.object(builtins, "open", mocker.mock_open(read_data=json.dumps(mock_ioc_payload)))
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]

    assert command_results.outputs_prefix == "SentinelOne.IOCs"
    assert len(command_results.outputs) == len(mock_ioc_raw_response["data"])
    assert command_results.outputs[0]["Creator"] == "mark@test.com"


def test_get_threat_analysis_command(mocker, requests_mock):
    """
    Given
        - required argument i.e threat_id
    When
        - running sentinelone-threat-analysis command
    Then
        - returns CommandResults with Threat Analysis data containing AgentDetectionInfo, AgentRealtimeInfo, and ThreatInfo
    """
    threat_analysis_response = util_load_json("test_data/threat_analysis_raw.json")
    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.1/private/threats/12345/analysis", json=threat_analysis_response)

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )

    mocker.patch.object(demisto, "command", return_value="sentinelone-threat-analysis")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "threat_id": "12345",
        },
    )

    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs_prefix == "SentinelOne.Threat"
    assert command_results.outputs["ThreatInfo"]["threatId"] == "12345"
    assert command_results.outputs["AgentDetectionInfo"]["accountName"] == "Test"


def test_get_installed_applications(mocker, requests_mock):
    """
    Given
        - required agent_ids argument
    When
        - running sentinelone-get-installed-applications command
    Then
        - returns a table of result had the list of installed applications on the provided agent
    """
    requests_mock.get(
        "https://usea1.sentinelone.net/web/api/v2.1/agents/applications",
        json={"data": [{"name": "test", "publisher": "abc", "size": 50, "version": "2.1", "installedDate": "2023-02-10"}]},
    )
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-installed-applications")
    mocker.patch.object(demisto, "args", return_value={"agent_ids": "123456"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [
        {"InstalledOn": "2023-02-10", "Name": "test", "Publisher": "abc", "Size": 50, "Version": "2.1"}
    ]  # noqa


def test_get_remote_script_status(mocker, requests_mock):
    """
    Given
        - required parentTaskId argument
    When
        - running sentinelone-get-remote-script-task-status command
    Then
        - returns a table of result had the list of taskIds which are available on ParentTaskIds
    """
    json_output = {
        "data": [
            {
                "accountId": "1234567890",
                "accountName": "Metron Team",
                "agentComputerName": "MSEDGEWIN10",
                "agentId": "0987654321",
                "agentIsActive": True,
                "agentIsDecommissioned": False,
                "agentMachineType": "desktop",
                "agentOsType": "windows",
                "agentUuid": "25682583752987932878722323",
                "createdAt": "2024-07-30T06:43:22.938877Z",
                "description": "A test get cloud services",
                "detailedStatus": "Execution completed successfully",
                "groupId": "12334654321",
                "groupName": "Default Group",
                "id": "123456",
                "initiatedBy": "user",
                "initiatedById": "099999",
                "parentTaskId": "123456789",
                "scriptResultsSignature": "34324324324324235r24fe2r2333432",
                "siteId": "99999999",
                "siteName": "Default site",
                "status": "completed",
                "statusCode": None,
                "statusDescription": "Completed",
                "type": "script_execution",
                "updatedAt": "2024-07-30T06:44:50.881432Z",
            }
        ]
    }
    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.1/remote-scripts/status", json=json_output)
    mocker.patch.object(
        demisto, "params", return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"}
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-remote-script-task-status")
    mocker.patch.object(demisto, "args", return_value={"parent_task_id": "123456789"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert_response = util_load_json("test_data/get_remote_script_task_status.json")
    assert command_results.outputs == assert_response


def test_remote_script_results(mocker, requests_mock):
    """
    Given
        - required taskIds argument
    When
        - running sentinelone-get-remote-script-task-results command
    Then
        - returns file details
    """
    task_ids = "1234566"
    output_json = {
        "data": {"download_links": [{"downloadUrl": "https://url/1", "fileName": "file1.zip", "taskId": task_ids}], "errors": []}
    }
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/remote-scripts/fetch-files", json=output_json)
    requests_mock.get("https://url/1", json={})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-remote-script-task-results")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "task_ids": task_ids,
        },
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()
    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    outputs = command_results[0].outputs
    assert outputs[0].get("taskId") == task_ids
    assert outputs[0].get("fileName") == "file1.zip"
    assert outputs[0].get("downloadUrl") == "https://url/1"


def test_get_power_query_results(mocker, requests_mock):
    """
    Given
        - required query, from_date and to_date arguments
    When
        - running sentinelone-get-power-query-results command
    Then
        - returns a table of result if data present
    """
    json_output = util_load_json("test_data/get_power_query_response.json")
    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.1/dv/events/pq-ping", json=json_output)
    mocker.patch.object(
        demisto, "params", return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"}
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-power-query-results")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "query_id": "pq123456789",
            "from_date": "2024-08-20T04:49:26.257525Z",
            "to_date": "2024-08-21T04:49:26.257525Z",
            "query": "event.time = * | columns eventTime = event.time, agentUuid = agent.uuid, siteId = site.id",
        },
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()
    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    readable_output = (
        "### SentinelOne - Get Power Query Results for ID pqe5a4cbb0a0f0981f4125976b49fb0ebb"
        "\nRecommendation: Result set limited to 1000 rows by default. To display more rows, add"
        ' a command like "| limit 10000".\n\nSummary information and details about the power query'
        "\n|Agent Uuid|Event Time|Site Id|\n|---|---|---|\n"
        "| ed8f14f1-f35b-0eca-1c1e-e31e97aefc71 | 1724151854609 | 123456789 |\n"
        "| ed8f14f1-f35b-0eca-1c1e-e31e97aefc71 | 1724151823332 | 123456789 |\n"
    )
    assert command_results.readable_output == readable_output


def test_get_power_query_results_without_query_id(mocker, requests_mock):
    """
    Given
        - required query, from_date and to_date arguments
    When
        - running sentinelone-get-power-query-results command
    Then
        - returns a table of result if data present
    """
    json_output = util_load_json("test_data/get_power_query_response.json")
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/dv/events/pq", json=json_output)
    mocker.patch.object(
        demisto, "params", return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"}
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-power-query-results")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "from_date": "2024-08-20T04:49:26.257525Z",
            "to_date": "2024-08-21T04:49:26.257525Z",
            "query": "event.time = * | columns eventTime = event.time, agentUuid = agent.uuid, siteId = site.id",
        },
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()
    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    readable_output = (
        "### SentinelOne - Get Power Query Results for ID pqe5a4cbb0a0f0981f4125976b49fb0ebb"
        "\nRecommendation: Result set limited to 1000 rows by default. To display more rows, add"
        ' a command like "| limit 10000".\n\nSummary information and details about the power query'
        "\n|Agent Uuid|Event Time|Site Id|\n|---|---|---|\n"
        "| ed8f14f1-f35b-0eca-1c1e-e31e97aefc71 | 1724151854609 | 123456789 |\n"
        "| ed8f14f1-f35b-0eca-1c1e-e31e97aefc71 | 1724151823332 | 123456789 |\n"
    )
    assert command_results.readable_output == readable_output


def test_get_remote_data_command(mocker, requests_mock):
    """
    Given
        - an incident ID on the remote system
    When
        - running get_remote_data_command with changes to make on an incident
    Then
        - returns the relevant incident entity from the remote system with the relevant incoming mirroring fields
    """
    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.1/threats", json={"data": [{"name": "test", "id": "123456"}]})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="get-remote-data")
    mocker.patch.object(demisto, "args", return_value={"id": "123456", "lastUpdate": "321456"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = vars(call[0].args[0])
    assert command_results == {
        "mirrored_object": {"name": "test", "id": "123456", "incident_type": "SentinelOne Incident"},
        "entries": [],
    }


def test_list_installed_singularity_mark_apps(mocker, requests_mock):
    """
    Given
        - all of these are optional arguments, but for this case, providing the id argument
    When
        - running sentinelone-list-installed-singularity-marketplace-applications command
    Then
        - returns a table of result had the list of installed singularity marketplace applications
    """
    json_page_1 = util_load_json("test_data/get_singularity_marketplace_apps_page_1_response.json")

    json_page_2 = util_load_json("test_data/get_singularity_marketplace_apps_page_2_response.json")

    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.1/singularity-marketplace/applications", json=json_page_1)
    requests_mock.get(
        "https://usea1.sentinelone.net/web/api/v2.1/singularity-marketplace/applications?cursor=1234", json=json_page_2
    )

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-list-installed-singularity-marketplace-applications")
    mocker.patch.object(demisto, "args", return_value={"id": "123456"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]

    expected_outputs = expected_outputs = [
        {
            "ID": "123456",
            "Account": "SentinelOne",
            "AccountId": "1234567890",
            "ApplicationCatalogId": "90909090909090",
            "ApplicationCatalogName": "SentinelOne Threat Intelligence IOC Ingestion",
            "AlertMessage": "",
            "CreatedAt": "2025-01-23T13:11:23.12758",
            "Creator": "admin@user.sentinelone.net",
            "CreatorId": "212212121211212",
            "DesiredStatus": "active",
            "HasAlert": False,
            "LastEntityCreatedAt": "2025-01-23T13:11:23.127579",
            "Modifier": "admin@user.sentinelone.net",
            "ModifierId": "212212121211212",
            "ScopeId": "1230123012301230",
            "ScopeLevel": "account",
            "Status": "active",
            "UpdatedAt": "2025-01-23T13:11:25.96604",
            "ApplicationInstanceName": "SentinelOne Threat Intelligence IOC Ingestion",
        },
        {
            "ID": "123457",
            "Account": "SentinelOne",
            "AccountId": "1234567890",
            "ApplicationCatalogId": "90909090909090",
            "ApplicationCatalogName": "SentinelOne Threat Intelligence IOC Ingestion",
            "AlertMessage": "",
            "CreatedAt": "2025-01-23T13:11:23.12758",
            "Creator": "admin@user.sentinelone.net",
            "CreatorId": "212212121211212",
            "DesiredStatus": "active",
            "HasAlert": False,
            "LastEntityCreatedAt": "2025-01-23T13:11:23.127579",
            "Modifier": "admin@user.sentinelone.net",
            "ModifierId": "212212121211212",
            "ScopeId": "1230123012301230",
            "ScopeLevel": "account",
            "Status": "active",
            "UpdatedAt": "2025-01-23T13:11:25.96604",
            "ApplicationInstanceName": "SentinelOne Threat Intelligence IOC Ingestion",
        },
    ]
    assert command_results.outputs == expected_outputs
    assert requests_mock.call_count == 2, f"Expected 2 API calls, but got {requests_mock.call_count}"


def test_get_service_users(mocker, requests_mock):
    """
    Given
        - all of these are optional arguments, but for this case, providing the ids argument
    When
        - running sentinelone-get-service-users command
    Then
        - returns a table of result had the list of service users
    """
    json_page_1 = util_load_json("test_data/get_service_users_page_1_response.json")
    json_page_2 = util_load_json("test_data/get_service_users_page_2_response.json")
    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.1/service-users", json=json_page_1)
    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.1/service-users?cursor=1234", json=json_page_2)
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-service-users")
    mocker.patch.object(demisto, "args", return_value={"ids": "123456"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    expected_outputs = [
        {
            "ID": "123456",
            "ApiTokenCreatedAt": "2025-01-30T10:12:09.458490Z",
            "ApiTokenExpiresAt": "2025-03-01T10:12:08Z",
            "CreatedAt": "2025-01-30T10:12:09.407923Z",
            "CreatedById": "123456789099",
            "CreatedByName": "sentinelone",
            "Description": None,
            "LastActivation": "2025-02-04T10:00:07.637184Z",
            "Name": "Service user for SentinelOne Alert Ingestion app for 0101010101010 site id",
            "Scope": "site",
            "UpdatedAt": "2025-01-30T10:12:09.405748Z",
            "UpdatedById": "2323232323232323",
            "UpdatedByName": "sentinelone",
            "ScopeRolesRoleId": "999999999",
            "ScopeRolesRoleName": "Admin",
            "ScopeRolesAccountName": "SentinelOne",
            "ScopeRolesId": "0101010101010",
        },
        {
            "ID": "123457",
            "ApiTokenCreatedAt": "2025-01-30T10:12:09.458490Z",
            "ApiTokenExpiresAt": "2025-03-01T10:12:08Z",
            "CreatedAt": "2025-01-30T10:12:09.407923Z",
            "CreatedById": "123456789099",
            "CreatedByName": "sentinelone",
            "Description": None,
            "LastActivation": "2025-02-04T10:00:07.637184Z",
            "Name": "Service user for SentinelOne Alert Ingestion app for 0101010101010 site id",
            "Scope": "site",
            "UpdatedAt": "2025-01-30T10:12:09.405748Z",
            "UpdatedById": "2323232323232323",
            "UpdatedByName": "sentinelone",
            "ScopeRolesRoleId": "999999999",
            "ScopeRolesRoleName": "Admin",
            "ScopeRolesAccountName": "SentinelOne",
            "ScopeRolesId": "0101010101010",
        },
    ]

    assert command_results.outputs == expected_outputs
    assert requests_mock.call_count == 2, f"Expected 2 API calls, but got {requests_mock.call_count}"


def test_get_modified_remote_data_command(mocker, requests_mock):
    """
    Given
        - arguments - lastUpdate time
        - raw incidents (results of get_incidents_ids and get_fetch_detections)
    When
        - running get_modified_remote_data_command
    Then
        - returns a list of incidents and detections IDs that were modified since the lastUpdate time
    """
    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.1/threats", json={"data": [{"name": "test", "id": "123456"}]})
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="get-modified-remote-data")
    mocker.patch.object(demisto, "args", return_value={"id": "123456", "lastUpdate": "2023-02-16 09:35:40.020660+00:00"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = vars(call[0].args[0])
    assert command_results == {"modified_incident_ids": ["123456"]}


def test_get_modified_remote_data_command_queries_each_configured_uam_view_type(requests_mock):
    """
    Given
        - The UAM view types CLOUD and ENDPOINT passed in the integration parameters
    When
        - running get_modified_remote_data_command
    Then
        - one UAM GraphQL request is sent per view type, using the parameters passed in
        - the modified UAM alert IDs are returned together with the modified threat IDs
    """
    requests_mock.get(THREATS_URL, json={"data": [{"id": "123456"}]})
    requests_mock.post(
        GRAPHQL_URL,
        json={"data": {"alerts": {"edges": [{"node": {"id": UAM_ALERT_ID, "updatedAt": "2023-02-16T10:00:00Z"}}]}}},
    )

    result = sentinelone_v2.get_modified_remote_data_command(
        _make_client(),
        {"lastUpdate": "2023-02-16 09:35:40.020660+00:00"},
        {"fetch_uam_alert_type": ["CLOUD", "ENDPOINT"]},
    )

    graphql_requests = [request for request in requests_mock.request_history if request.method == "POST"]
    assert len(graphql_requests) == 2
    assert "123456" in result.modified_incident_ids
    assert UAM_ALERT_ID in result.modified_incident_ids


def test_update_remote_system_command(requests_mock):
    """
    Given
        - incident changes (one of the mirroring field changed or it was closed in XSOAR)
    When
        - outgoing mirroring triggered by a change in the incident
    Then
        - the relevant incident is updated with the corresponding fields in the remote system
        - the returned result corresponds to the incident ID
    """
    args = {
        "delta": {"sentinelonethreatanalystverdict": "", "sentinelonethreatstatus": "", "closeNotes": "a test"},
        "incidentChanged": True,
        "remoteId": "123456",
    }
    command_result = sentinelone_v2.update_remote_system_command(requests_mock, args)
    assert command_result == "123456"


def test_get_mapping_fields_command():
    """
    Given
        - nothing
    When
        - running get_mapping_fields_command
    Then
        - the result fits the expected mapping scheme
    """
    result = sentinelone_v2.get_mapping_fields_command()
    assert result.scheme_types_mappings[0].type_name == "SentinelOne Incident"
    assert list(result.scheme_types_mappings[0].fields.keys()) == [
        "analystVerdict",
        "incidentStatus",
        "uamStatus",
        "uamAnalystVerdict",
    ]


def test_get_dv_query_status(mocker, requests_mock):
    """
    Given: queryId
    When: run get_status
    Then: ensure the context output are as expected and contained the Query Status
    """
    requests_mock.get(
        "https://usea1.sentinelone.net/web/api/v2.1/dv/query-status",
        json={
            "data": {
                "QueryID": "1234567890",
                "progressStatus": 100,
                "queryModeInfo": {"lastActivatedAt": "2022-07-19T21:20:54+00:00", "mode": "scalyr"},
                "responseState": "FINISHED",
                "warnings": None,
            }
        },
    )
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-dv-query-status")
    mocker.patch.object(demisto, "args", return_value={"query_id": "1234567890"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs.get("QueryID") == "1234567890"
    assert command_results.outputs.get("responseState") == "FINISHED"


def test_get_agent_request(mocker, requests_mock):
    """
    Test get_agent_request returns agent details for a valid agent_id.
    """
    # Arrange
    agent_id = "1234567890"
    api_response = {
        "data": [
            {
                "id": agent_id,
                "computerName": "test-computer",
                "networkInterfaces": [{"int_name": "eth0", "inet": "192.168.1.10", "physical": "00:11:22:33:44:55"}],
            }
        ]
    }
    # Patch the GET request to the agents endpoint
    requests_mock.get(
        f"https://usea1.sentinelone.net/web/api/v2.1/agents?ids={agent_id}",
        json=api_response,
    )

    # Patch demisto params and command context
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"},
    )
    client = sentinelone_v2.Client(base_url="https://usea1.sentinelone.net/web/api/v2.1", verify=False, proxy=False, headers={})

    # Act
    result = client.get_agent_request(agent_id)

    # Assert
    assert isinstance(result, list)
    assert result[0]["id"] == agent_id
    assert result[0]["computerName"] == "test-computer"
    assert result[0]["networkInterfaces"][0]["inet"] == "192.168.1.10"


def test_get_agent_request_multiple_ids(mocker, requests_mock):
    """
    Test get_agent_request returns agent details for multiple agent_ids.
    """
    # Arrange
    agent_ids = "1234567890,1475812345"
    api_response = {
        "data": [
            {
                "id": "1234567890",
                "computerName": "test-computer-1",
                "networkInterfaces": [{"int_name": "eth0", "inet": "192.168.1.10", "physical": "00:11:22:33:44:55"}],
            },
            {
                "id": "1475812345",
                "computerName": "test-computer-2",
                "networkInterfaces": [{"int_name": "eth1", "inet": "10.0.0.5", "physical": "66:77:88:99:AA:BB"}],
            },
        ]
    }
    # Patch the GET request to the agents endpoint
    requests_mock.get(
        f"https://usea1.sentinelone.net/web/api/v2.1/agents?ids={agent_ids}",
        json=api_response,
    )

    # Patch demisto params and command context
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"},
    )
    client = sentinelone_v2.Client(base_url="https://usea1.sentinelone.net/web/api/v2.1", verify=False, proxy=False, headers={})

    # Act
    result = client.get_agent_request(agent_ids)

    # Assert
    assert isinstance(result, list)
    assert len(result) == 2
    assert result[0]["id"] == "1234567890"
    assert result[1]["id"] == "1475812345"
    assert result[0]["computerName"] == "test-computer-1"
    assert result[1]["computerName"] == "test-computer-2"
    assert result[0]["networkInterfaces"][0]["inet"] == "192.168.1.10"
    assert result[1]["networkInterfaces"][0]["inet"] == "10.0.0.5"


def test_get_agent_mac(mocker, requests_mock):
    """
    Given: agentId
    When: run get_status
    Then: ensures returned context details are as expected
    """

    requests_mock.get(
        "https://usea1.sentinelone.net/web/api/v2.1/agents",
        json={
            "data": [
                {
                    "computerName": "computerName_test",
                    "id": "agentId_test",
                    "networkInterfaces": [{"int_name": "int_name_test", "inet": "ip_test", "physical": "mac_test"}],
                }
            ]
        },
    )
    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-agent-mac")
    mocker.patch.object(demisto, "args", return_value={"agent_id": "1234567890"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs[0].get("agent_id") == "agentId_test"
    assert command_results.outputs[0].get("ip") == "ip_test"
    assert command_results.outputs[0].get("mac") == "mac_test"


def test_is_uam_alert_returns_true_for_node_key():
    """
    When:
        A mirrored object contains a 'node' key (UAM alert GraphQL edge).
    Then:
        _is_uam_alert returns True.
    """
    assert sentinelone_v2._is_uam_alert({"node": {"id": UAM_ALERT_ID, "status": "NEW"}}) is True


def test_is_uam_alert_returns_false_for_threat():
    """
    When:
        A mirrored object has no 'node' key (THREAT REST API response).
    Then:
        _is_uam_alert returns False.
    """
    assert sentinelone_v2._is_uam_alert({"threatInfo": {"incidentStatus": "unresolved"}}) is False


def test_to_incident_uam_alert_promotes_id():
    """
    When:
        to_incident is called with type='UAM Alert' and node.id set.
    Then:
        data['id'] is promoted to top level so XSOAR sets dbotMirrorId correctly,
        name / occurred / severity are mapped correctly.
    """
    data = {
        "node": {
            "id": UAM_ALERT_ID,
            "name": "Test Alert",
            "severity": "HIGH",
            "createdAt": "2026-02-24T11:35:23.392Z",
            "realTime": {"scope": {"account": {}, "group": {}, "site": {}}},
            "detectionTime": {"cloud": None, "kubernetes": None},
            "asset": {},
        }
    }
    incident = sentinelone_v2.to_incident("UAM Alert", data)

    assert data["id"] == UAM_ALERT_ID
    assert incident["name"] == "Sentinel One UAM Alert: Test Alert"
    assert incident["occurred"] == "2026-02-24T11:35:23.392Z"
    assert incident["severity"] == 3  # HIGH → 3


def test_get_remote_data_uam_alert_normalizes_status_and_verdict(mocker, requests_mock):
    """
    When:
        get-remote-data is called with a UUID-format incident id (UAM alert).
    Then:
        The GraphQL endpoint is called, status/analystVerdict are normalized to
        XSOAR display labels, and the mirrored object contains a 'node' key.
    """
    raw = util_load_json("test_data/uam_alert_by_id_response.json")
    requests_mock.post(GRAPHQL_URL, json=raw)

    mocker.patch.object(
        demisto,
        "params",
        return_value={**BASE_PARAMS, "close_incident": False},
    )
    mocker.patch.object(demisto, "command", return_value="get-remote-data")
    mocker.patch.object(
        demisto,
        "args",
        return_value={"id": UAM_ALERT_ID, "lastUpdate": "2026-01-01T00:00:00Z"},
    )
    mock_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    mock_results.assert_called_once()
    response = mock_results.call_args[0][0]
    mirrored_object = response.mirrored_object

    assert mirrored_object["node"]["status"] == "In progress"
    assert mirrored_object["node"]["analystVerdict"] == "True positive - Ransomware"
    assert mirrored_object["incident_type"] == "SentinelOne Incident"


def test_get_remote_data_threat_routes_to_threats_api(mocker, requests_mock):
    """
    When:
        get-remote-data is called with a numeric incident id (THREAT).
    Then:
        The threats REST API is called (not GraphQL) and the mirrored object
        has no 'node' key.
    """
    threat_response = {"data": [{"id": THREAT_ID, "threatInfo": {"incidentStatus": "unresolved"}}]}
    requests_mock.get(THREATS_URL, json=threat_response)

    mocker.patch.object(
        demisto,
        "params",
        return_value={**BASE_PARAMS, "close_incident": False},
    )
    mocker.patch.object(demisto, "command", return_value="get-remote-data")
    mocker.patch.object(
        demisto,
        "args",
        return_value={"id": THREAT_ID, "lastUpdate": "2026-01-01T00:00:00Z"},
    )
    mock_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    mock_results.assert_called_once()
    response = mock_results.call_args[0][0]
    mirrored_object = response.mirrored_object

    assert mirrored_object.get("id") == THREAT_ID
    assert "node" not in mirrored_object


def test_update_remote_system_uam_status_via_delta(mocker, requests_mock):
    """
    When:
        update-remote-system is called with sentineloneuamalertstatus in delta
        and sentineloneuamalertid in data.
    Then:
        The UAM alert status mutation is called with the correct alert ID and
        the API enum value (not the display label).
    """
    mutation_response = {"data": {"alertTriggerActions": {"actions": [{"success": [UAM_ALERT_ID], "failure": []}]}}}
    requests_mock.post(GRAPHQL_URL, json=mutation_response)

    mocker.patch.object(
        demisto,
        "params",
        return_value=BASE_PARAMS,
    )
    mocker.patch.object(demisto, "command", return_value="update-remote-system")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "remoteId": UAM_ALERT_ID,
            "incidentChanged": "true",
            "delta": {"sentineloneuamalertstatus": "Resolved"},
            "data": {"sentineloneuamalertid": UAM_ALERT_ID},
            "entries": [],
            "status": 1,
        },
    )
    mock_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    mock_results.assert_called_once()
    sent_body = requests_mock.request_history[0].json()
    # Verify the mutation was called with the API enum value
    assert "RESOLVED" in sent_body["query"] or sent_body.get("variables", {}).get("status") == "RESOLVED"


UAM_MUTATION_SUCCESS = {"data": {"alertTriggerActions": {"actions": [{"success": [{"id": UAM_ALERT_ID}], "failure": []}]}}}
UAM_MUTATION_FAILURE = {
    "data": {
        "alertTriggerActions": {
            "actions": [{"success": [], "failure": [{"id": UAM_ALERT_ID, "errorType": "X", "errorMessage": "denied"}]}]
        }
    }
}


@pytest.mark.parametrize(
    "kwargs, expected_note",
    [
        (
            {"sentinelone_uam_status": "Resolved", "closing_notes": "All done"},
            "XSOAR - Marked as resolved \nAll done",
        ),
        ({"sentinelone_uam_status": "In progress"}, "XSOAR - Updated the UAM alert status to In progress"),
        (
            {"sentinelone_uam_analyst_verdict": "True positive - Ransomware"},
            "XSOAR - Updated the UAM alert analyst verdict to True positive - Ransomware",
        ),
    ],
)
def test_update_remote_incident_uam_adds_a_note_after_a_successful_update(requests_mock, kwargs, expected_note):
    """
    Given
        - a UAM alert whose status or analyst verdict is mirrored from XSOAR, as legacy threats are
    When
        - running update_remote_incident
    Then
        - the update is sent first, then a note describing it is added to the UAM alert
        - a resolve note carries the closing notes
    """
    requests_mock.post(GRAPHQL_URL, json=UAM_MUTATION_SUCCESS)

    sentinelone_v2.update_remote_incident(_make_client(), UAM_ALERT_ID, "UAM_ALERT", **kwargs)

    assert requests_mock.call_count == 2
    note_request = requests_mock.request_history[1].json()
    assert "S1/alert/addNote" in note_request["query"]
    assert note_request["variables"] == {"alertId": UAM_ALERT_ID, "noteValue": expected_note}


def test_update_remote_incident_uam_adds_no_note_when_the_update_fails(requests_mock):
    """
    Given
        - a UAM status update that the API rejects
    When
        - running update_remote_incident
    Then
        - no note is added, as for legacy threats
    """
    requests_mock.post(GRAPHQL_URL, json=UAM_MUTATION_FAILURE)

    sentinelone_v2.update_remote_incident(_make_client(), UAM_ALERT_ID, "UAM_ALERT", sentinelone_uam_status="Resolved")

    assert requests_mock.call_count == 1


def test_update_remote_incident_uam_note_failure_does_not_break_the_mirroring(requests_mock):
    """
    Given
        - a successful verdict update followed by a note request that fails with a server error
    When
        - running update_remote_incident
    Then
        - the error is swallowed and the mirroring finishes
    """
    requests_mock.post(GRAPHQL_URL, [{"json": UAM_MUTATION_SUCCESS}, {"status_code": 500, "json": {}}])

    sentinelone_v2.update_remote_incident(
        _make_client(), UAM_ALERT_ID, "UAM_ALERT", sentinelone_uam_analyst_verdict="True positive - Ransomware"
    )

    assert requests_mock.call_count == 2


def test_update_remote_system_uam_no_change_skips_api_call(mocker, requests_mock):
    """
    When:
        update-remote-system is called with incidentChanged=false.
    Then:
        No API call is made to SentinelOne.
    """
    requests_mock.post(GRAPHQL_URL, json={})

    mocker.patch.object(
        demisto,
        "params",
        return_value=BASE_PARAMS,
    )
    mocker.patch.object(demisto, "command", return_value="update-remote-system")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "remoteId": UAM_ALERT_ID,
            "incidentChanged": "false",
            "delta": {},
            "data": {"sentineloneuamalertid": UAM_ALERT_ID},
            "entries": [],
            "status": 1,
        },
    )
    mocker.patch.object(sentinelone_v2, "return_results")

    main()

    assert requests_mock.call_count == 0


def test_get_uam_alert_by_id_uses_graphql_variables(mocker, requests_mock):
    """
    When:
        get_uam_alert_by_id is called with a UAM alert UUID.
    Then:
        POSTs to the GraphQL endpoint with variables={'id': alert_id} (not f-string),
        and returns a dict with 'node' wrapping the raw alert data.
    """
    raw = util_load_json("test_data/uam_alert_by_id_response.json")
    graphql_mock = requests_mock.post(
        GRAPHQL_URL,
        json=raw,
    )
    mocker.patch.object(demisto, "params", return_value=BASE_PARAMS)
    client = _make_client()

    result = client.get_uam_alert_by_id(UAM_ALERT_ID)

    sent_body = graphql_mock.last_request.json()
    assert sent_body.get("variables") == {"id": UAM_ALERT_ID}
    assert "alert(id: $id)" in sent_body["query"]
    assert result["node"]["id"] == UAM_ALERT_ID
    assert result["node"]["status"] == "IN_PROGRESS"


def test_update_uam_alert_status(mocker, requests_mock):
    requests_mock.post(
        GRAPHQL_URL,
        json={"data": {"alertTriggerActions": {"actions": [{"success": [{"id": UAM_ALERT_ID}], "failure": []}]}}},
    )
    mocker.patch.object(
        demisto,
        "params",
        return_value=BASE_PARAMS,
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-update-uam-alert-status")
    mocker.patch.object(demisto, "args", return_value={"alert_ids": UAM_ALERT_ID, "status": "Resolved"})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [{"ID": UAM_ALERT_ID, "Status": "Resolved", "Updated": True}]


def test_add_uam_alert_note(mocker, requests_mock):
    """
    Given
        - a UAM alert ID and a note
    When
        - running sentinelone-add-uam-alert-note
    Then
        - the AddNote mutation is sent with the alert ID and the note as variables
        - the alert is reported as updated
    """
    requests_mock.post(
        GRAPHQL_URL,
        json={
            "data": {
                "alertTriggerActions": {
                    "__typename": "ActionsTriggered",
                    "actions": [
                        {
                            "actionId": "S1/alert/addNote",
                            "alertCount": 1,
                            "success": [{"id": UAM_ALERT_ID}],
                            "failure": [],
                            "skip": [],
                        }
                    ],
                }
            }
        },
    )
    mocker.patch.object(demisto, "params", return_value=BASE_PARAMS)
    mocker.patch.object(demisto, "command", return_value="sentinelone-add-uam-alert-note")
    mocker.patch.object(demisto, "args", return_value={"alert_ids": UAM_ALERT_ID, "note": "  Confirmed as a false positive.  "})
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    body = requests_mock.last_request.json()
    assert body["variables"] == {"alertId": UAM_ALERT_ID, "noteValue": "Confirmed as a false positive."}
    assert 'id: "S1/alert/addNote"' in body["query"]

    command_results = sentinelone_v2.return_results.call_args_list[0].args[0]
    assert command_results.outputs == [{"ID": UAM_ALERT_ID, "Note": "Confirmed as a false positive.", "Updated": True}]
    assert "1 out of 1" in command_results.readable_output


def test_add_uam_alert_note_to_several_alerts_with_one_failure(requests_mock):
    """
    Given
        - two UAM alert IDs, where the API rejects the note for the second one
    When
        - running sentinelone-add-uam-alert-note
    Then
        - one mutation is sent per alert
        - only the first alert is reported as updated
    """
    requests_mock.post(
        GRAPHQL_URL,
        [
            {"json": {"data": {"alertTriggerActions": {"actions": [{"success": [{"id": "a1"}], "failure": []}]}}}},
            {
                "json": {
                    "data": {
                        "alertTriggerActions": {
                            "actions": [{"success": [], "failure": [{"id": "a2", "errorType": "X", "errorMessage": "denied"}]}]
                        }
                    }
                }
            },
        ],
    )

    result = sentinelone_v2.add_uam_alert_note(_make_client(), {"alert_ids": "a1,a2", "note": "text"})

    assert requests_mock.call_count == 2
    assert result.outputs == [
        {"ID": "a1", "Note": "text", "Updated": True},
        {"ID": "a2", "Note": "text", "Updated": False, "Error": "denied"},
    ]
    assert "1 out of 2" in result.readable_output


def test_add_uam_alert_note_reports_the_graphql_error_of_an_invalid_alert_id(requests_mock):
    """
    Given
        - an alert ID that the API rejects with HTTP 200, an "errors" list and a null alertTriggerActions
    When
        - running sentinelone-add-uam-alert-note
    Then
        - the alert is reported as not updated, with the API error message
        - the command does not raise
    """
    error_message = 'Exception while fetching data (/alertTriggerActions) : Invalid UUID: "not-a-uuid"'
    requests_mock.post(
        GRAPHQL_URL,
        json={
            "errors": [{"message": error_message, "path": ["alertTriggerActions"]}],
            "data": {"alertTriggerActions": None},
        },
    )

    result = sentinelone_v2.add_uam_alert_note(_make_client(), {"alert_ids": "not-a-uuid", "note": "text"})

    assert result.outputs == [{"ID": "not-a-uuid", "Note": "text", "Updated": False, "Error": error_message}]
    assert "No notes were added." in result.readable_output


def test_add_uam_alert_note_with_no_actions_in_the_response(requests_mock):
    """
    Given
        - a response without any triggered action
    When
        - running sentinelone-add-uam-alert-note
    Then
        - the alert is reported as not updated, without raising
    """
    requests_mock.post(GRAPHQL_URL, json={"data": {"alertTriggerActions": None}})

    result = sentinelone_v2.add_uam_alert_note(_make_client(), {"alert_ids": UAM_ALERT_ID, "note": "text"})

    assert result.outputs == [
        {"ID": UAM_ALERT_ID, "Note": "text", "Updated": False, "Error": "The API did not report that the note was added."}
    ]
    assert "No notes were added." in result.readable_output


@pytest.mark.parametrize("note", ["", "   ", None])
def test_add_uam_alert_note_rejects_an_empty_note(requests_mock, note):
    """
    Given
        - an empty or blank note
    When
        - running sentinelone-add-uam-alert-note
    Then
        - an error is raised and no request is sent
    """
    with pytest.raises(sentinelone_v2.DemistoException, match="note cannot be empty"):
        sentinelone_v2.add_uam_alert_note(_make_client(), {"alert_ids": UAM_ALERT_ID, "note": note})

    assert requests_mock.call_count == 0


def test_update_uam_alert_verdict(mocker, requests_mock):
    requests_mock.post(
        GRAPHQL_URL,
        json={"data": {"alertTriggerActions": {"actions": [{"success": [{"id": UAM_ALERT_ID}], "failure": []}]}}},
    )
    mocker.patch.object(
        demisto,
        "params",
        return_value=BASE_PARAMS,
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-update-uam-alert-verdict")
    mocker.patch.object(
        demisto, "args", return_value={"alert_ids": UAM_ALERT_ID, "analyst_verdict": "True positive - Ransomware"}
    )
    mocker.patch.object(sentinelone_v2, "return_results")
    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results = call[0].args[0]
    assert command_results.outputs == [{"ID": UAM_ALERT_ID, "AnalystVerdict": "True positive - Ransomware", "Updated": True}]


def test_export_full_threat_timeline(mocker, requests_mock):
    """
    Given
        - required argument i.e threat_id
    When
        - running sentinelone-export-full-threat-timeline command
    Then
        - returns CommandResults and a file entry with the exported timeline content
    """
    requests_mock.get(
        "https://usea1.sentinelone.net/web/api/v2.1/threats/12345/timeline",
        [
            {"json": {"data": [{"id": "evt-1"}], "pagination": {"nextCursor": "cursor-1"}}},
            {"json": {"data": [{"id": "evt-2"}], "pagination": {"nextCursor": None}}},
        ],
    )

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-export-full-threat-timeline")
    mocker.patch.object(demisto, "args", return_value={"threat_id": "12345"})
    mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results, file_result = call[0].args[0]

    assert command_results.outputs_prefix == "SentinelOne.Export.Timeline"
    assert command_results.outputs["ThreatId"] == "12345"
    assert command_results.outputs["Filename"] == "12345_timeline.json"

    assert len(requests_mock.request_history) == 2
    assert all(req.method == "GET" for req in requests_mock.request_history)


def test_export_threat_events(mocker, requests_mock):
    """
    Given
        - required argument i.e threat_id
    When
        - running sentinelone-export-threat-events command
    Then
        - returns CommandResults and a file entry with the exported events content
    """
    requests_mock.get(
        "https://usea1.sentinelone.net/web/api/v2.1/export/threats/12345/explore/events",
        json={"data": [{"id": "evt-1", "eventName": "event-1"}]},
    )

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1", "fetch_threat_rank": "4"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-export-threat-events")
    mocker.patch.object(demisto, "args", return_value={"threat_id": "12345"})
    mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = sentinelone_v2.return_results.call_args_list
    command_results, file_result = call[0].args[0]

    assert command_results.outputs_prefix == "SentinelOne.Export.Events"
    assert command_results.outputs["ThreatId"] == "12345"
    assert command_results.outputs["Filename"] == "threats_12345.json"

    assert len(requests_mock.request_history) == 1
    assert requests_mock.request_history[0].method == "GET"
    assert requests_mock.request_history[0].qs.get("format") == ["json"]
    assert requests_mock.request_history[0].qs.get("eventtypes") == ["events"]


def test_get_unified_exclusions(mocker, requests_mock):
    """
    When:
        sentinelone-get-unified-exclusions command is called with filters
    Returns:
        List of unified exclusion items with correct context outputs, and camelCase
        query parameters sent to the API (e.g. osTypes, includeChildren, not ostypes).
    """
    raw_response = util_load_json("test_data/get_unified_exclusions_raw_response.json")
    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.1/unified-exclusions", json=raw_response)

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-unified-exclusions")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "limit": "10",
            "os_types": "windows",
            "mode_type": "suppression",
            "include_children": "true",
            "include_parents": "false",
            "exclusion_name_contains": "test",
        },
    )

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert len(outputs) == 1
    assert outputs[0]["ID"] == "2543493559305834189"
    assert outputs[0]["Name"] == "test api"
    assert outputs[0]["Type"] == "path"
    assert outputs[0]["Value"] == "ffffffffffffffffffffffffffffffffffffffff"
    assert outputs[0]["OsType"] == "windows"
    assert outputs[0]["ModeType"] == "suppression"

    sent_qs = requests_mock.last_request.qs
    assert sent_qs.get("ostypes") == ["windows"]
    assert sent_qs.get("modetype") == ["suppression"]
    assert sent_qs.get("includechildren") == ["true"]
    assert sent_qs.get("includeparents") == ["false"]
    assert sent_qs.get("exclusionname__contains") == ["test"]


def test_create_unified_exclusion(mocker, requests_mock):
    """
    When:
        sentinelone-create-unified-exclusion command is called with all required fields
    Returns:
        The created unified exclusion item with correct ID and field mappings.
    """
    raw_response = util_load_json("test_data/create_unified_exclusion_raw_response.json")
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/unified-exclusions", json=raw_response)

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-create-unified-exclusion")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "exclusion_name": "test api",
            "os_type": "windows",
            "mode_type": "suppression",
            "exclusion_type": "path",
            "value": "ffffffffffffffffffffffffffffffffffffffff",
            "scope_level": "account",
            "scope_level_id": "2458673717681591681",
            "reason": "performance_issue",
            "threat_type": "EDR",
            "description": "TEST",
        },
    )

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["ID"] == "2543493559305834189"
    assert outputs["Name"] == "test api"
    assert outputs["Type"] == "path"
    assert outputs["Value"] == "ffffffffffffffffffffffffffffffffffffffff"
    assert outputs["ModeType"] == "suppression"
    assert outputs["OsType"] == "windows"
    assert outputs["ScopeName"] == "account"


def test_delete_unified_exclusions(mocker, requests_mock):
    """
    When:
        sentinelone-delete-unified-exclusions command is called with matching IDs and types
    Returns:
        Number of exclusion items successfully deleted as reported by the API.
    """
    raw_response = util_load_json("test_data/delete_unified_exclusions_raw_response.json")
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/unified-exclusions", json=raw_response)

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-delete-unified-exclusions")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "ids": "2543493559305834189",
            "exclusion_types": "path",
        },
    )

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["Affected"] == 1
    assert requests_mock.request_history[0].method == "DELETE"
    assert requests_mock.last_request.json() == {"data": {"exclusions": [{"id": "2543493559305834189", "type": "path"}]}}


def test_get_activities_multiple_types_single_param(mocker, requests_mock):
    """
    When:
        sentinelone-get-activities is called with multiple activity_types (e.g. "6,7")
    Then:
        The API request must send activityTypes as a single comma-separated query parameter,
        not as repeated query parameters (activityTypes=6&activityTypes=7).
    """
    raw_response = util_load_json("test_data/get_activities_raw_response.json")
    requests_mock.get("https://usea1.sentinelone.net/web/api/v2.1/activities", json=raw_response)

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-activities")
    mocker.patch.object(
        demisto,
        "args",
        return_value={"activity_types": "6,7"},
    )

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    assert mock_return_results.called
    sent_qs = requests_mock.last_request.qs
    assert sent_qs.get("activitytypes") == [
        "6,7"
    ], "activityTypes must be sent as a single comma-separated value, not repeated params"


def test_get_alert_with_raw_indicators(mocker, requests_mock):
    """
    When:
        sentinelone-get-alert-with-raw-indicators command is called with a valid alert ID
    Returns:
        Alert context with structured indicators, raw SDL indicators, and event search params.
    """
    raw_response = util_load_json("test_data/get_alert_with_raw_indicators_raw_response.json")
    requests_mock.post(
        "https://usea1.sentinelone.net/web/api/v2.1/unifiedalerts/graphql",
        json=raw_response,
    )

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-alert-with-raw-indicators")
    mocker.patch.object(
        demisto,
        "args",
        return_value={"alert_id": "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff"},
    )

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["ID"] == "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff"
    assert outputs["Name"] == "testd - Execution of a mounted binary in a container detected"
    assert outputs["Severity"] == "CRITICAL"
    assert outputs["Status"] == "NEW"
    assert outputs["StorylineId"] == "aaaaaaaa-bbbb-cccc-dddd-111111111111"
    assert len(outputs["Indicators"]) == 2
    assert outputs["Indicators"][0]["ID"] == "2370"
    assert outputs["Indicators"][1]["Attacks"][0]["tactic"]["uid"] == "TA0004"
    assert len(outputs["RawIndicators"]) == 2
    assert outputs["RawIndicators"][0]["indicator.name"] == "TrustedBinaryUtilityModified"
    assert outputs["EventSearchParams"]["type"] == "LOG"
    assert outputs["Asset"]["osType"] == "LINUX"
    assert outputs["Process"]["cmdLine"] == "testd --host=unix:///var/run/test.sock"
    assert requests_mock.last_request.method == "POST"
    assert "alertWithRawIndicators" in requests_mock.last_request.json()["query"]


PLATFORM_RULES_URL = f"{BASE_URL}/web/api/v2.1/detection-library/platform-rules"


def test_get_platform_rules(requests_mock):
    """
    Given:
        - A Detection Library response with one rule tagged emergingThreat and no next page.
    When:
        - Running sentinelone-get-platform-rules with an account scope.
    Then:
        - The scope and tag are sent to the API and the rule is parsed.
        - No cursor is returned, since there is no next page.
    """
    requests_mock.get(PLATFORM_RULES_URL, json=util_load_json("test_data/get_platform_rules_raw_response.json"))

    results = sentinelone_v2.get_platform_rules(
        _make_client(), {"tags": "emergingThreat", "scope_level": "account", "scope_id": "123", "limit": "10"}
    )

    qs = requests_mock.last_request.qs
    assert qs["tags"] == ["emergingthreat"]  # requests_mock lower-cases the query string
    assert qs["scopelevel"] == ["account"]
    assert qs["scopeid"] == ["123"]
    assert qs["limit"] == ["10"]

    assert len(results) == 1
    assert results[0].outputs_prefix == "SentinelOne.PlatformRule"
    assert results[0].outputs == [
        {
            "ID": "1000000000000000010",
            "Name": "Browser Launch with Suspicious Calendaromatic Command-Line Arguments",
            "Severity": "High",
            "Status": "Active",
            "Tags": ["autoDefault", "emergingThreat"],
            "Sources": ["SentinelOne"],
            "AttackSurfaces": ["Endpoint"],
            "RuleInstanceIds": ["1000000000000000012", "1000000000000000011"],
        }
    ]


def test_get_platform_rules_returns_next_page_cursor(requests_mock):
    """
    Given:
        - A Detection Library response that has a next page cursor.
    When:
        - Running sentinelone-get-platform-rules.
    Then:
        - The cursor is returned in a separate result, so the next page can be requested.
    """
    raw_response = util_load_json("test_data/get_platform_rules_raw_response.json")
    raw_response["pagination"]["nextCursor"] = "ZHVtbXktY3Vyc29y"
    requests_mock.get(PLATFORM_RULES_URL, json=raw_response)

    results = sentinelone_v2.get_platform_rules(_make_client(), {"scope_level": "global"})

    assert len(results) == 2
    assert results[1].outputs_prefix == "SentinelOne.Cursor.PlatformRule"
    assert results[1].outputs == "ZHVtbXktY3Vyc29y"


GRAPHQL_ALERTS_URL = f"{BASE_URL}/web/api/v2.1/unifiedalerts/graphql"
UAM_PARAMS = {"token": "token", "url": BASE_URL, "api_version": "2.1", "fetch_type": "None", "fetch_limit": "2"}


def _epoch_ms(iso_time: str) -> int:
    return int(datetime.fromisoformat(iso_time.replace("Z", "+00:00")).astimezone(UTC).timestamp() * 1000)


def _uam_edge(alert_id: str, created_at: str, severity: str = "CRITICAL", name: str | None = None) -> dict:
    node = {"id": alert_id, "name": name or f"Alert {alert_id}", "severity": severity, "createdAt": created_at}
    return {"node": {**node, "realTime": {}, "detectionTime": {}, "asset": {}}}


def _uam_response(edges: list, page_info: dict | None = None) -> dict:
    return {"data": {"alerts": {"totalCount": len(edges), "edges": edges, "pageInfo": page_info or {}}}}


def _run_uam_fetch(mocker, params: dict, last_run: dict) -> tuple[list, dict]:
    mocker.patch.object(demisto, "params", return_value={**UAM_PARAMS, **params})
    mocker.patch.object(demisto, "getLastRun", return_value=last_run)
    mocker.patch.object(demisto, "command", return_value="fetch-incidents")
    mock_incidents = mocker.patch.object(demisto, "incidents")
    mock_set_last_run = mocker.patch.object(demisto, "setLastRun")
    main()
    return mock_incidents.call_args[0][0], mock_set_last_run.call_args[0][0]["uam_time"]


@pytest.mark.parametrize(
    "configured, expected",
    [
        ("ALL", ["ALL"]),
        (["CLOUD", "ENDPOINT"], ["CLOUD", "ENDPOINT"]),
        ("CLOUD,ENDPOINT,CLOUD", ["CLOUD", "ENDPOINT"]),
        ("", []),
        (None, []),
    ],
)
def test_resolve_uam_view_types(configured, expected):
    """
    Given:
        - The UAM view type param as a single value (as stored before it became multi-select), a list or a comma string.
    When:
        - Resolving the view types to fetch.
    Then:
        - A deduplicated list is returned.
    """
    assert sentinelone_v2.resolve_uam_view_types(configured) == expected


def test_resolve_uam_view_types_all_with_other_type():
    """
    Given:
        - "ALL" selected together with a specific view type.
    When:
        - Resolving the view types to fetch.
    Then:
        - A configuration error is raised.
    """
    with pytest.raises(sentinelone_v2.DemistoException, match="'ALL' cannot be combined"):
        sentinelone_v2.resolve_uam_view_types(["ALL", "CLOUD"])


@pytest.mark.parametrize("command", ["fetch-incidents", "test-module"])
def test_uam_all_with_other_type_returns_error(mocker, command):
    """
    Given:
        - An instance configured with "ALL" and "IDENTITY".
    When:
        - Running fetch-incidents or test-module.
    Then:
        - The configuration error is reported with return_error instead of escaping main().
    """
    mocker.patch.object(demisto, "params", return_value={**UAM_PARAMS, "fetch_uam_alert_type": ["ALL", "IDENTITY"]})
    mocker.patch.object(demisto, "command", return_value=command)
    mocker.patch.object(demisto, "getLastRun", return_value={})
    mocker.patch.object(demisto, "error")
    mock_return_error = mocker.patch.object(sentinelone_v2, "return_error")

    main()

    assert "'ALL' cannot be combined" in mock_return_error.call_args[0][0]


def test_normalize_uam_watermarks_migrates_legacy_timestamp():
    """
    Given:
        - A last run holding one UAM timestamp shared by every view type, as stored by earlier versions.
    When:
        - Two view types are selected.
    Then:
        - Both view types start from that exact timestamp, so nothing is skipped or fetched twice.
    """
    watermarks = sentinelone_v2.normalize_uam_watermarks(1735041600000, ["CLOUD", "ENDPOINT"], "3 days")

    assert watermarks == {"CLOUD": 1735041600000, "ENDPOINT": 1735041600000}


def test_normalize_uam_watermarks_new_type_starts_from_all():
    """
    Given:
        - A stored position for "ALL" only.
    When:
        - The selection changes from "ALL" to specific view types.
    Then:
        - The new view types start from the "ALL" position, so alerts "ALL" already fetched are not fetched again.
        - The "ALL" position is removed, so it is not reused later.
    """
    watermarks = sentinelone_v2.normalize_uam_watermarks({"ALL": 123}, ["CLOUD", "STAR"], "3 days")

    assert watermarks == {"CLOUD": 123, "STAR": 123}


def test_normalize_uam_watermarks_switching_from_all_moves_old_positions_up():
    """
    Given:
        - Stored positions for "ALL" and for "CLOUD", where the "CLOUD" position is older than the "ALL" one,
          and a "STAR" position that is newer.
    When:
        - The selection changes from "ALL" to "CLOUD".
    Then:
        - "CLOUD" continues from the "ALL" position instead of its old one, so alerts "ALL" fetched are not fetched again.
        - A saved position newer than "ALL" is kept, and the "ALL" position is removed.
    """
    stored = {"ALL": 500, "CLOUD": 100, "STAR": 900}

    watermarks = sentinelone_v2.normalize_uam_watermarks(stored, ["CLOUD"], "3 days")

    assert watermarks == {"CLOUD": 500, "STAR": 900}


def test_normalize_uam_watermarks_switching_to_all_starts_from_oldest_position():
    """
    Given:
        - Stored positions for "CLOUD" and "STAR", and no position for "ALL".
    When:
        - The selection changes to "ALL".
    Then:
        - "ALL" starts from the oldest saved position, instead of the first fetch time, so no view type is skipped.
        - The other positions are kept.
    """
    watermarks = sentinelone_v2.normalize_uam_watermarks({"CLOUD": 700, "STAR": 400}, ["ALL"], "3 days")

    assert watermarks == {"CLOUD": 700, "STAR": 400, "ALL": 400}


def test_normalize_uam_watermarks_all_keeps_its_own_position():
    """
    Given:
        - A stored position for "ALL", and an older one for "CLOUD".
    When:
        - "ALL" stays selected.
    Then:
        - Nothing changes.
    """
    stored = {"ALL": 500, "CLOUD": 100}

    assert sentinelone_v2.normalize_uam_watermarks(stored, ["ALL"], "3 days") == stored


@pytest.mark.parametrize("stored_uam_time", [None, 0, {}])
def test_normalize_uam_watermarks_without_stored_position(stored_uam_time):
    """
    Given:
        - No stored UAM position: a new instance, a reset last run, or the 0 earlier versions stored while UAM was off.
    When:
        - Normalizing the positions.
    Then:
        - Every selected view type starts from the first fetch time.
    """
    first_fetch = int(dateparser.parse("3 days", settings={"TIMEZONE": "UTC"}).timestamp() * 1000)

    watermarks = sentinelone_v2.normalize_uam_watermarks(stored_uam_time, ["CLOUD", "STAR"], "3 days")

    assert abs(watermarks["CLOUD"] - first_fetch) < 60_000
    assert watermarks["STAR"] == watermarks["CLOUD"]


def test_normalize_uam_watermarks_keeps_deselected_view_type():
    """
    Given:
        - A stored position for "CLOUD", which is no longer selected.
    When:
        - Only "STAR" is selected, and later "CLOUD" is selected again.
    Then:
        - The "CLOUD" position is kept unchanged, so re-enabling it resumes where it left off.
    """
    watermarks = sentinelone_v2.normalize_uam_watermarks({"CLOUD": 999}, ["STAR"], "3 days")
    assert watermarks["CLOUD"] == 999

    assert sentinelone_v2.normalize_uam_watermarks(watermarks, ["CLOUD", "STAR"], "3 days") == watermarks


def test_fetch_uam_alerts_multiple_view_types_advance_independently(mocker, requests_mock):
    """
    Given:
        - Two view types and a fetch limit of 2: CLOUD returns a full page, ENDPOINT returns a partial page.
        - A last run holding one legacy UAM timestamp.
    When:
        - Running fetch-incidents.
    Then:
        - One GraphQL request is sent per view type.
        - CLOUD continues from its last alert next time, while ENDPOINT slides to the end of the window.
          A single shared position would have skipped CLOUD's remaining alerts.
    """
    cloud_page = _uam_response([_uam_edge("c1", "2025-12-23T12:00:00.000Z"), _uam_edge("c2", "2025-12-23T13:00:00.000Z")])
    endpoint_page = _uam_response([_uam_edge("e1", "2025-12-24T10:00:00.000Z")])

    def graphql_response(request, context):
        return cloud_page if "viewType: CLOUD" in request.json()["query"] else endpoint_page

    requests_mock.post(GRAPHQL_ALERTS_URL, json=graphql_response)
    expected_query_to = int(time.time() * 1000) - sentinelone_v2.UAM_FETCH_DELAY_MS

    incidents, uam_time = _run_uam_fetch(mocker, {"fetch_uam_alert_type": ["CLOUD", "ENDPOINT"]}, {"uam_time": 1735041600000})

    queries = [request.json()["query"] for request in requests_mock.request_history]
    assert len(queries) == 2
    assert any("viewType: CLOUD" in query for query in queries)
    assert any("viewType: ENDPOINT" in query for query in queries)
    assert len(incidents) == 3
    assert uam_time["CLOUD"] == _epoch_ms("2025-12-23T13:00:00.000Z")
    assert abs(uam_time["ENDPOINT"] - expected_query_to) < 5000


@pytest.mark.parametrize(
    "severities, expected_alert_ids",
    [
        (None, ["critical-alert", "low-alert"]),
        (["Critical"], ["critical-alert"]),
        (["critical"], ["critical-alert"]),
    ],
)
def test_fetch_uam_alerts_severity_filter(mocker, requests_mock, severities, expected_alert_ids):
    """
    Given:
        - A full page with a CRITICAL alert and a later LOW alert.
    When:
        - Running fetch-incidents with no severity filter, or with Critical in any casing.
    Then:
        - Only alerts of the selected severities become incidents, and all of them when no severity is selected.
        - The position still moves past the filtered-out LOW alert, so it is not fetched again.
    """
    requests_mock.post(
        GRAPHQL_ALERTS_URL,
        json=_uam_response(
            [
                _uam_edge("critical-alert", "2025-12-23T12:00:00.000Z", "CRITICAL"),
                _uam_edge("low-alert", "2025-12-23T13:00:00.000Z", "LOW"),
            ]
        ),
    )
    params = {"fetch_uam_alert_type": ["ALL"]}
    if severities is not None:
        params["fetch_uam_severity"] = severities

    incidents, uam_time = _run_uam_fetch(mocker, params, {"uam_time": {"ALL": 1735041600000}})

    assert [json.loads(incident["rawJSON"])["node"]["id"] for incident in incidents] == expected_alert_ids
    assert uam_time["ALL"] == _epoch_ms("2025-12-23T13:00:00.000Z")


@pytest.mark.parametrize(
    "severities, expected_filter",
    [
        (None, None),
        (["Critical"], 'fieldId: "severity" stringIn: { values: ["CRITICAL"] }'),
        (["critical", "High", "bogus"], 'fieldId: "severity" stringIn: { values: ["CRITICAL", "HIGH"] }'),
    ],
)
def test_fetch_uam_alerts_sends_severity_filter_in_query(mocker, requests_mock, severities, expected_filter):
    """
    Given:
        - A configured UAM severity filter (or none).
    When:
        - Running fetch-incidents.
    Then:
        - The selected severities, and only known ones, are sent as a severity filter in the GraphQL query.
        - No severity filter is sent when none is selected.
    """
    requests_mock.post(GRAPHQL_ALERTS_URL, json=_uam_response([]))
    params = {"fetch_uam_alert_type": ["ALL"]}
    if severities is not None:
        params["fetch_uam_severity"] = severities

    _run_uam_fetch(mocker, params, {"uam_time": {"ALL": 1735041600000}})

    query = requests_mock.request_history[0].json()["query"]
    if expected_filter:
        assert expected_filter in query
    else:
        assert 'fieldId: "severity"' not in query


def _uam_rule_alert(alert_id: str, name: str, created_at: str = "2025-12-23T12:00:00.000Z") -> dict:
    edge = _uam_edge(alert_id, created_at, "HIGH", name)
    edge["node"].update(
        {
            "status": "NEW",
            "analytics": {"uid": f"uid-{alert_id}"},
            "detectionSource": {"product": "EDR"},
            "asset": {"name": f"host-{alert_id}", "agentUuid": f"agent-{alert_id}"},
        }
    )
    return edge


def _graphql_request_bodies(requests_mock) -> list:
    return [request.json() for request in requests_mock.request_history]


def test_get_uam_alerts_by_rule_name_request_and_outputs(requests_mock):
    """
    Given:
        - An account scope, a time range, a limit, and a response with one alert of the requested rule.
    When:
        - Running sentinelone-get-uam-alerts-by-rule-name.
    Then:
        - The rule name, time range, scope and limit are sent as GraphQL variables, newest first.
        - The query asks for the same alert fields as the UAM fetch query.
        - The alert is returned with its details.
    """
    raw_response = util_load_json("test_data/get_uam_alerts_by_rule_name_raw_response.json")
    requests_mock.post(GRAPHQL_ALERTS_URL, json=raw_response)

    result = sentinelone_v2.get_uam_alerts_by_rule_name(
        _make_client(),
        {
            "rule_name": "Potential Yurei Ransomware Execution",
            "created_from": "2025-12-01T00:00:00Z",
            "created_until": "2025-12-08T00:00:00Z",
            "scope_level": "account",
            "scope_id": "100000000000000001",
            "limit": "5",
        },
    )

    assert requests_mock.call_count == 1
    body = _graphql_request_bodies(requests_mock)[0]
    assert body["variables"] == {
        "first": 5,
        "after": None,
        "scope": {"scopeType": "ACCOUNT", "scopeIds": ["100000000000000001"]},
        "sorts": [{"by": "createdAt", "order": "DESC"}],
        "filters": [
            {
                "fieldId": "createdAt",
                "dateTimeRange": {
                    "start": _epoch_ms("2025-12-01T00:00:00Z"),
                    "end": _epoch_ms("2025-12-08T00:00:00Z"),
                    "startInclusive": True,
                },
            },
            {"fieldId": "alertName", "stringIn": {"values": ["Potential Yurei Ransomware Execution"]}},
        ],
    }
    assert "".join(sentinelone_v2.UAM_ALERT_NODE_FIELDS.split()) in "".join(body["query"].split())
    assert result.outputs_prefix == "SentinelOne.UAMAlert"
    assert result.outputs == [
        {
            "ID": "00000000-0000-0000-0000-000000000001",
            "Name": "Potential Yurei Ransomware Execution",
            "Severity": "HIGH",
            "Status": "NEW",
            "AnalystVerdict": "UNDEFINED",
            "Classification": "MANUAL",
            "CreatedAt": "2026-11-30T10:41:29.274Z",
            "UpdatedAt": "2026-11-30T10:41:29.274Z",
            "DetectionProduct": "STAR",
            "AnalyticsUid": "1000000000000000002",
            "AssetName": "DUMMY-HOST-01",
            "AgentUuid": "00000000000000000000000000000001",
        }
    ]
    assert result.raw_response == [raw_response["data"]["alerts"]["edges"][0]["node"]]


def test_get_uam_alerts_by_rule_name_defaults_to_global_scope_without_time_range(requests_mock):
    """
    Given:
        - Only a rule name.
    When:
        - Running sentinelone-get-uam-alerts-by-rule-name.
    Then:
        - No scope and no creation time filter are sent, so the newest alerts of the rule are returned whatever their age.
    """
    requests_mock.post(GRAPHQL_ALERTS_URL, json=_uam_response([]))

    sentinelone_v2.get_uam_alerts_by_rule_name(_make_client(), {"rule_name": "Rule A"})

    variables = _graphql_request_bodies(requests_mock)[0]["variables"]
    assert variables["first"] == 50
    assert variables["scope"] is None
    assert variables["filters"] == [{"fieldId": "alertName", "stringIn": {"values": ["Rule A"]}}]


@pytest.mark.parametrize(
    "args, expected_time_range",
    [
        ({"created_from": "2025-12-01T00:00:00Z"}, {"start": _epoch_ms("2025-12-01T00:00:00Z"), "startInclusive": True}),
        ({"created_until": "2025-12-08T00:00:00Z"}, {"end": _epoch_ms("2025-12-08T00:00:00Z")}),
    ],
)
def test_get_uam_alerts_by_rule_name_with_only_one_end_of_the_time_range(requests_mock, args, expected_time_range):
    """
    Given:
        - Only a start time, or only an end time.
    When:
        - Running sentinelone-get-uam-alerts-by-rule-name.
    Then:
        - The creation time filter holds only the given end of the range.
    """
    requests_mock.post(GRAPHQL_ALERTS_URL, json=_uam_response([]))

    sentinelone_v2.get_uam_alerts_by_rule_name(_make_client(), {"rule_name": "Rule A", **args})

    filters = _graphql_request_bodies(requests_mock)[0]["variables"]["filters"]
    assert filters[0] == {"fieldId": "createdAt", "dateTimeRange": expected_time_range}


def test_get_uam_alerts_by_rule_name_several_rule_names(requests_mock):
    """
    Given:
        - Two rule names, and an API response with an alert of each.
    When:
        - Running sentinelone-get-uam-alerts-by-rule-name.
    Then:
        - A single request is sent with both rule names, and the alerts of both are returned.
    """
    requests_mock.post(GRAPHQL_ALERTS_URL, json=_uam_response([_uam_rule_alert("1", "Rule A"), _uam_rule_alert("2", "Rule B")]))

    result = sentinelone_v2.get_uam_alerts_by_rule_name(_make_client(), {"rule_name": "Rule A,Rule B"})

    bodies = _graphql_request_bodies(requests_mock)
    assert len(bodies) == 1
    assert {"fieldId": "alertName", "stringIn": {"values": ["Rule A", "Rule B"]}} in bodies[0]["variables"]["filters"]
    assert [alert["ID"] for alert in result.outputs] == ["1", "2"]


def test_get_uam_alerts_by_rule_name_requires_a_rule_name():
    """
    Given:
        - No rule name, or only separators.
    When:
        - Running sentinelone-get-uam-alerts-by-rule-name.
    Then:
        - An error is raised before any request is sent.
    """
    with pytest.raises(sentinelone_v2.DemistoException, match="rule_name is required"):
        sentinelone_v2.get_uam_alerts_by_rule_name(_make_client(), {"rule_name": " , "})


def test_get_uam_alerts_by_rule_name_follows_cursor_until_limit(requests_mock):
    """
    Given:
        - A limit of 3, a first page of 2 alerts with a next page, and a second page with 2 more alerts.
    When:
        - Running sentinelone-get-uam-alerts-by-rule-name.
    Then:
        - The second request continues from the cursor of the first page and asks only for the 1 alert still needed.
        - 3 alerts are returned.
    """
    first_page = _uam_response(
        [_uam_rule_alert("1", "Rule A"), _uam_rule_alert("2", "Rule A")], {"hasNextPage": True, "endCursor": "cursor-1"}
    )
    second_page = _uam_response(
        [_uam_rule_alert("3", "Rule A"), _uam_rule_alert("4", "Rule A")], {"hasNextPage": True, "endCursor": "cursor-2"}
    )
    requests_mock.post(GRAPHQL_ALERTS_URL, [{"json": first_page}, {"json": second_page}])

    result = sentinelone_v2.get_uam_alerts_by_rule_name(_make_client(), {"rule_name": "Rule A", "limit": "3"})

    bodies = _graphql_request_bodies(requests_mock)
    assert [(body["variables"]["first"], body["variables"]["after"]) for body in bodies] == [(3, None), (1, "cursor-1")]
    assert [alert["ID"] for alert in result.outputs] == ["1", "2", "3"]


@pytest.mark.parametrize("exact, expected_ids", [("false", ["1", "2", "3"]), ("true", ["1", "3"])])
def test_get_uam_alerts_by_rule_name_exact_match(requests_mock, exact, expected_ids):
    """
    Given:
        - Rule names "Rule A" and "Rule B", and a response with alerts named "Rule A", "Rule A Extra" and "Rule B".
    When:
        - Running sentinelone-get-uam-alerts-by-rule-name, with and without exact_rule_name_match.
    Then:
        - All alerts are returned by default, and only those named exactly like one of the rule names with
          exact_rule_name_match.
    """
    alerts = [_uam_rule_alert("1", "Rule A"), _uam_rule_alert("2", "Rule A Extra"), _uam_rule_alert("3", "Rule B")]
    requests_mock.post(GRAPHQL_ALERTS_URL, json=_uam_response(alerts))

    result = sentinelone_v2.get_uam_alerts_by_rule_name(
        _make_client(), {"rule_name": "Rule A,Rule B", "exact_rule_name_match": exact}
    )

    assert [alert["ID"] for alert in result.outputs] == expected_ids


def test_get_uam_alerts_by_rule_name_graphql_errors(requests_mock):
    """
    Given:
        - A GraphQL response that rejects the query with an errors list, as the API does with HTTP 200.
    When:
        - Running sentinelone-get-uam-alerts-by-rule-name.
    Then:
        - An error is raised instead of returning no alerts.
    """
    requests_mock.post(GRAPHQL_ALERTS_URL, json={"data": None, "errors": [{"message": "Unknown field alertName"}]})

    with pytest.raises(sentinelone_v2.DemistoException, match="Unknown field alertName"):
        sentinelone_v2.get_uam_alerts_by_rule_name(_make_client(), {"rule_name": "Rule A"})


@pytest.mark.parametrize(
    "scope_level, scope_id, expected",
    [
        (None, None, None),
        ("global", None, None),
        ("SITE", "1, 2", {"scopeType": "SITE", "scopeIds": ["1", "2"]}),
        ("group", "3", {"scopeType": "GROUP", "scopeIds": ["3"]}),
    ],
)
def test_build_uam_scope(scope_level, scope_id, expected):
    """
    Given:
        - A scope level and scope IDs.
    When:
        - Building the GraphQL scope selector.
    Then:
        - The global scope is left out, and other levels become an upper-case scope type with a list of IDs.
    """
    assert sentinelone_v2.build_uam_scope(scope_level, scope_id) == expected


@pytest.mark.parametrize(
    "scope_level, scope_id, message",
    [
        ("account", None, "scope_id is required"),
        ("global", "1", "must be omitted"),
        ("tenant", None, "scope_level must be one of"),
    ],
)
def test_build_uam_scope_invalid(scope_level, scope_id, message):
    """
    Given:
        - A scope level and scope ID that do not go together.
    When:
        - Building the GraphQL scope selector.
    Then:
        - An error explains what is wrong.
    """
    with pytest.raises(sentinelone_v2.DemistoException, match=message):
        sentinelone_v2.build_uam_scope(scope_level, scope_id)


def test_get_uam_alerts_by_rule_name_command_is_registered(mocker, requests_mock):
    """
    Given:
        - The sentinelone-get-uam-alerts-by-rule-name command called through main().
    When:
        - Running main().
    Then:
        - The command runs and returns the alerts.
    """
    requests_mock.post(GRAPHQL_ALERTS_URL, json=_uam_response([_uam_rule_alert("1", "Rule A")]))
    mocker.patch.object(demisto, "params", return_value={"token": "token", "url": BASE_URL, "api_version": "2.1"})
    mocker.patch.object(demisto, "command", return_value="sentinelone-get-uam-alerts-by-rule-name")
    mocker.patch.object(demisto, "args", return_value={"rule_name": "Rule A"})

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    assert [alert["ID"] for alert in mock_return_results.call_args[0][0].outputs] == ["1"]


def test_create_firewall_rule(mocker, requests_mock):
    """
    When:
        sentinelone-create-firewall-rule command is called to block remote IPs/domains
    Returns:
        The created firewall rule item with expected request payload and context output.
    """
    raw_response = {
        "data": {
            "id": "225494730938493804",
            "name": "Block Malicious IP and Domain",
            "action": "Block",
            "status": "Enabled",
            "direction": "outbound",
            "osType": "windows",
            "osTypes": ["windows", "linux"],
            "protocol": "any",
            "remoteHosts": [
                {
                    "type": "addresses",
                    "values": ["test_ip"],
                }
            ],
            "scope": "site",
            "scopeId": "225494730938493805",
            "order": 1,
            "editable": True,
            "creator": "admin",
            "creatorId": "225494730938493800",
            "createdAt": "2026-10-27T12:00:00.000000Z",
            "updatedAt": "2026-10-27T12:00:00.000000Z",
            "description": "Block suspicious indicator",
            "ruleCategory": "firewall",
        }
    }
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/firewall-control", json=raw_response)

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-create-firewall-rule")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "name": "Block Malicious IP and Domain",
            "action": "Block",
            "status": "Enabled",
            "direction": "outbound",
            "os_types": "windows,linux",
            "protocol": "any",
            "remote_host_type": "addresses",
            "remote_host_values": "test_ip",
            "site_ids": "225494730938493805",
            "description": "Block suspicious indicator",
        },
    )

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["ID"] == "225494730938493804"
    assert outputs["Name"] == "Block Malicious IP and Domain"
    assert outputs["Action"] == "Block"
    assert outputs["Status"] == "Enabled"
    assert outputs["OsTypes"] == ["windows", "linux"]
    assert outputs["RemoteHosts"] == [{"type": "addresses", "values": ["test_ip"]}]
    assert requests_mock.last_request.json() == {
        "filter": {
            "siteIds": ["225494730938493805"],
        },
        "data": {
            "name": "Block Malicious IP and Domain",
            "action": "Block",
            "status": "Enabled",
            "direction": "outbound",
            "osTypes": ["windows", "linux"],
            "protocol": "any",
            "remoteHosts": [{"type": "addresses", "values": ["test_ip"]}],
            "description": "Block suspicious indicator",
        },
    }


def test_create_firewall_rule_full_schema_and_validations(mocker, requests_mock):
    """
    When:
        sentinelone-create-firewall-rule command is called with full schema fields (fqdn, ports, application, location)
        or with missing scope / missing values
    Returns:
        Properly structured payload for full schema fields and raises DemistoException on invalid input combinations.
    """
    raw_response = {
        "data": {
            "id": "225494730938493999",
            "name": "Block Domain and Ports",
            "action": "Block",
            "status": "Enabled",
        }
    }
    requests_mock.post("https://usea1.sentinelone.net/web/api/v2.1/firewall-control", json=raw_response)

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-create-firewall-rule")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "name": "Block Domain and Ports",
            "action": "Block",
            "status": "Enabled",
            "tenant": "true",
            "remote_host_type": "fqdn",
            "remote_host_values": "malicious.example.com,bad.example.org",
            "local_host_type": "cidr",
            "local_host_values": "10.0.0.0/8",
            "remote_port_type": "ports",
            "remote_port_values": "80,443",
            "local_port_type": "any",
            "application_type": "path",
            "application_values": "C:\\bad.exe",
            "location_type": "specific",
            "location_ids": "225494730938493804",
            "tag_ids": "225494730938493915",
        },
    )

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")
    main()

    assert requests_mock.last_request.json() == {
        "filter": {
            "tenant": True,
        },
        "data": {
            "name": "Block Domain and Ports",
            "action": "Block",
            "status": "Enabled",
            "remoteHosts": [
                {"type": "fqdn", "values": ["malicious.example.com"]},
                {"type": "fqdn", "values": ["bad.example.org"]},
            ],
            "localHost": {"type": "cidr", "values": ["10.0.0.0/8"]},
            "remotePort": {"type": "ports", "values": [80, 443]},
            "application": {"type": "path", "values": ["C:\\bad.exe"]},
            "location": {"type": "specific", "values": [{"id": "225494730938493804"}]},
            "tagIds": ["225494730938493915"],
        },
    }
    assert mock_return_results.call_args_list[0].args[0].outputs["ID"] == "225494730938493999"

    client = sentinelone_v2.Client(base_url="https://usea1.sentinelone.net/web/api/v2.1/", verify=False, proxy=False, headers={})
    with pytest.raises(sentinelone_v2.DemistoException, match="You must provide a scope filter"):
        sentinelone_v2.create_firewall_rule_command(
            client,
            {"name": "Rule", "action": "Block", "status": "Enabled"},
        )
    with pytest.raises(sentinelone_v2.DemistoException, match="You must provide a scope filter"):
        sentinelone_v2.create_firewall_rule_command(
            client,
            {"name": "Rule", "action": "Block", "status": "Enabled", "tenant": "false"},
        )
    with pytest.raises(sentinelone_v2.DemistoException, match="Cannot set 'tenant' to true"):
        sentinelone_v2.create_firewall_rule_command(
            client,
            {"name": "Rule", "action": "Block", "status": "Enabled", "tenant": "true", "site_ids": "225494730938493805"},
        )
    with pytest.raises(sentinelone_v2.DemistoException, match="remote_host_values cannot be specified"):
        sentinelone_v2.create_firewall_rule_command(
            client,
            {
                "name": "Rule",
                "action": "Block",
                "status": "Enabled",
                "tenant": "true",
                "remote_host_type": "any",
                "remote_host_values": "192.168.1.1",
            },
        )
    with pytest.raises(sentinelone_v2.DemistoException, match="remote_host_values is required"):
        sentinelone_v2.create_firewall_rule_command(
            client,
            {"name": "Rule", "action": "Block", "status": "Enabled", "tenant": "true", "remote_host_type": "fqdn"},
        )
    with pytest.raises(sentinelone_v2.DemistoException, match="remote_host_values must contain exactly 2 values"):
        sentinelone_v2.create_firewall_rule_command(
            client,
            {
                "name": "Rule",
                "action": "Block",
                "status": "Enabled",
                "tenant": "true",
                "remote_host_type": "range",
                "remote_host_values": "192.168.1.1,192.168.1.10,192.168.1.20",
            },
        )
    with pytest.raises(sentinelone_v2.DemistoException, match="location_ids can only be specified"):
        sentinelone_v2.create_firewall_rule_command(
            client,
            {
                "name": "Rule",
                "action": "Block",
                "status": "Enabled",
                "tenant": "true",
                "location_type": "all",
                "location_ids": "225494730938493804",
            },
        )


@pytest.mark.parametrize(
    "affected, expected_readable_output",
    [
        (2, "Deleted 2 firewall rule(s)"),
        (0, "No firewall rules matched"),
    ],
)
def test_delete_firewall_rule(mocker, requests_mock, affected, expected_readable_output):
    """
    When:
        sentinelone-delete-firewall-rule command is called with filter parameters
    Returns:
        Number of firewall rules successfully deleted as reported by the API, a readable output reflecting that number,
        and raises DemistoException when no filter is given.
    """
    raw_response = {"data": {"affected": affected}}
    requests_mock.delete("https://usea1.sentinelone.net/web/api/v2.1/firewall-control", json=raw_response)

    mocker.patch.object(
        demisto,
        "params",
        return_value={"token": "token", "url": "https://usea1.sentinelone.net", "api_version": "2.1"},
    )
    mocker.patch.object(demisto, "command", return_value="sentinelone-delete-firewall-rule")
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "ids": "225494730938493804,225494730938493915",
            "site_ids": "225494730938493805",
            "actions": "Block",
            "statuses": "Enabled",
        },
    )

    mock_return_results = mocker.patch.object(sentinelone_v2, "return_results")

    main()

    call = mock_return_results.call_args_list
    outputs = call[0].args[0].outputs

    assert outputs["Affected"] == affected
    assert expected_readable_output in call[0].args[0].readable_output
    assert requests_mock.last_request.method == "DELETE"
    assert requests_mock.last_request.json() == {
        "filter": {
            "ids": ["225494730938493804", "225494730938493915"],
            "siteIds": ["225494730938493805"],
            "actions": ["Block"],
            "statuses": ["Enabled"],
        }
    }

    client = sentinelone_v2.Client(base_url="https://usea1.sentinelone.net/web/api/v2.1/", verify=False, proxy=False, headers={})
    with pytest.raises(sentinelone_v2.DemistoException, match="You must provide a scope filter"):
        sentinelone_v2.delete_firewall_rule_command(client, {})
    with pytest.raises(sentinelone_v2.DemistoException, match="You must provide a scope filter"):
        sentinelone_v2.delete_firewall_rule_command(client, {"tenant": "false", "ids": "225494730938493804"})
    with pytest.raises(sentinelone_v2.DemistoException, match="Cannot set 'tenant' to true"):
        sentinelone_v2.delete_firewall_rule_command(
            client,
            {"tenant": "true", "site_ids": "225494730938493805", "ids": "225494730938493804"},
        )
    with pytest.raises(sentinelone_v2.DemistoException, match="You must provide at least one rule filter parameter"):
        sentinelone_v2.delete_firewall_rule_command(client, {"tenant": "true"})
