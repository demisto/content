import json
from datetime import UTC, datetime
from pathlib import Path

import demistomock as demisto
import pytest
import yaml
from CommonServerPython import DemistoException, IncidentSeverity
from freezegun import freeze_time
from Palo_Alto_Networks_Enterprise_DLP import (
    DEFAULT_BASE_URL as DLP_URL,
    DEFAULT_AUTH_URL as AUTH_URL,
    Client,
    build_filter_clause,
    build_incident_filter,
    exemption_eligible_command,
    fetch_incidents,
    fetch_notifications,
    main,
    parse_created_date,
    parse_dlp_report,
    parse_incident_details,
    slack_bot_message_command,
    update_incident_command,
    create_incident,
    compute_next_run,
    get_start_end_time_intervals,
    _migrate_last_run,
    START_TIMESTAMP_KEY,
    LAST_IDS_KEY,
    LAST_IDS_TIMESTAMPS_KEY,
    END_TIME_BUFFER,
    FILTER_PARAMS,
    FILTER_VALUE_MAPS,
    to_xsoar_severity,
)


REPORT_DATA = {
    "txn_id": "2573778324",
    "report_id": "2573778324",
    "data_profile_id": "11995149",
    "data_profile_version": 1,
    "data_profile_name": "Credit Card Match 2",
    "type": "advanced",
    "tenant_id": "1128505801991063552",
    "fileSha": "9093980f84a22659207d6a7194fc10e22416c833044a4d23f292b3a666ee66d9",
    "file_name": "Test_file.txt",
    "file_type": "txt",
    "file_size_in_bytes": 7640,
    "extracted_file_size_in_bytes": 7649,
    "detection_time": "04/01/2022 20:21:50 UTC",
    "action": "block",
    "data_pattern_rule_1_verdict": "MATCHED",
    "data_pattern_rule_2_verdict": None,
    "scanContentRawReport": {
        "data_pattern_rule_1_results": [
            {
                "data_pattern_id": "617b1867469e8924c80baeac",
                "version": 1,
                "name": "Credit Card Number",
                "technique": "regex",
                "type": "predefined",
                "strict_detection_frequency": 2,
                "proximity_detection_frequency": 10,
                "detection_frequency": 42,
                "unique_strict_detection_frequency": 1,
                "unique_checksum_detection_frequency": 0,
                "unique_proximity_detection_frequency": 5,
                "unique_detection_frequency": 7,
                "weighted_frequency": 0,
                "score": 0.0,
                "high_confidence_frequency": 10,
                "medium_confidence_frequency": 42,
                "low_confidence_frequency": 42,
                "unique_high_confidence_frequency": 5,
                "unique_medium_confidence_frequency": 7,
                "unique_low_confidence_frequency": 7,
                "matched_confidence_level": "low",
                "state": "EVALUATED",
                "detections": [
                    {
                        "left": "mastercard ************4444 \r\n************1881\r\n*********2222\r\n***********0005\r\n",
                        "right": "Cyprus CY17 0020 0128 0000 0012 0052 7600\r\nEs",
                        "detection": "************1117",
                        "origOffSet": 1484,
                        "textLength": 0,
                    }
                ],
            }
        ],
        "data_pattern_rule_2_results": None,
        "mlResponse": {
            "sha_256_original": None,
            "sha_256_extracted": None,
            "tenant_id": None,
            "report_id": None,
            "features": None,
        },
    },
    "data_profiles": [
        {
            "name": "Test Profile",
            "id": 12345,
            "version": 1,
            "is_triggered": True,
            "data_patterns": [
                {
                    "id": "pattern_id_1",
                    "is_matched": True,
                    "confidence_level": "high",
                    "occurrence_count": 5,
                    "occurrence_operator_type": "more_than_equal_to",
                    "occurrence_low": 1,
                },
                {
                    "id": "pattern_id_2",
                    "confidence_level": "low",
                    "occurrence_operator_type": "between",
                    "occurrence_low": 1,
                    "occurrence_high": 10,
                },
            ],
        }
    ],
}

INCIDENT_JSON = {
    "incidentId": "1fd24b1e-05ff-46c1-b638-a79d284dc727",
    "userId": None,
    "tenantId": "1128505801991063552",
    "reportId": "2573778324",
    "dataProfileId": 11995149,
    "dataProfileVersion": 1,
    "action": "block",
    "channel": "ngfw",
    "filename": "Test_file.txt",
    "checksum": "9093980f84a22659207d6a7194fc10e22416c833044a4d23f292b3a666ee66d9",
    "source": "ngfw",
    "scanDate": "2022-Apr-01 20:21:50 UTC",
    "createdAt": "2022-Apr-01 20:21:50 UTC",
    "incidentDetails": "QlpoOTFBWSZTWVnl2RYAAKIfgFAFfBBEAoAKv+ffqjAA2CIpoZGjEDTIZBpgGGRpppkYTIwTQGBiSp/pTZGqe1T8qMQaaeo9Nqm3YdNAidgNoZcFEJmTIP+V1xQohhqNsWERYRnKAc3TlogFoteml94kUR+lVJzjB9uhEqOgfBMrQh34ox8qYCCQo2n9WoNceFBvtSCAfMeY7sIAvtXhGQZ7UToozWEQwedzu/MRtoFMK8+ucpSbK4O7zRnPU82E9etuWR5AtmDQF5muuAczVDMFREJd+AEsRAKqdBdyRThQkFnl2RY=",  # noqa: E501
}

CREDENTIALS = {
    "credential": "",
    "credentials": {
        "id": "",
        "locked": False,
        "modified": "0001-01-01T00:00:00Z",
        "name": "",
        "password": "",
        "sortValues": None,
        "sshkey": "",
        "sshkeyPass": "",
        "user": "",
        "vaultInstanceId": "",
        "version": 0,
        "workgroup": "",
    },
    "identifier": "",
    "password": "",
    "passwordChanged": False,
}


def test_client_init_without_credential_key():
    """
    Given:
        A UCP-reconstructed credentials object that only carries "identifier"/"password"
        and omits the "credential" key (XSUP-75518).
    When:
        The Client is initialized.
    Then:
        It does not raise KeyError and falls back to the access-token/refresh-token path.
    """
    credentials = {"identifier": "my-access-token", "password": "my-refresh-token"}
    client = Client(DLP_URL, AUTH_URL, credentials, True, False)
    assert client.access_token == "my-access-token"
    assert client.refresh_token == "my-refresh-token"


def test_update_incident(requests_mock, mocker):
    incident_id = "abcdefg12345"
    user_id = "someone@somewhere.com"
    args = {
        "incident_id": incident_id,
        "feedback": "CONFIRMED_SENSITIVE",
        "user_id": user_id,
        "region": "us",
        "report_id": "A12345",
        "dlp_channel": "ngfw",
    }

    requests_mock.post(f"{DLP_URL}public/incident-feedback/{incident_id}?feedback_type=CONFIRMED_SENSITIVE&region=us")
    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    mocker.patch.object(demisto, "results")

    results = update_incident_command(client, args).to_context()

    request = requests_mock.last_request

    assert results["Contents"] == {"feedback": "CONFIRMED_SENSITIVE", "success": True}
    assert request.text == json.dumps({"user_id": user_id, "report_id": "A12345", "service_name": "ngfw"})


def test_update_incident_with_error_details(requests_mock, mocker):
    incident_id = "abcdefg12345"
    user_id = "someone@somewhere.com"
    args = {
        "incident_id": incident_id,
        "feedback": "SEND_NOTIFICATION_FAILURE",
        "user_id": user_id,
        "region": "us",
        "report_id": "A12345",
        "dlp_channel": "ngfw",
        "error_details": "Something went wrong",
    }

    requests_mock.post(f"{DLP_URL}public/incident-feedback/{incident_id}?feedback_type=SEND_NOTIFICATION_FAILURE&region=us")
    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    mocker.patch.object(demisto, "results")

    results = update_incident_command(client, args).to_context()

    request = requests_mock.last_request

    assert results["Contents"] == {"feedback": "SEND_NOTIFICATION_FAILURE", "success": True}
    assert request.text == json.dumps(
        {"user_id": user_id, "report_id": "A12345", "service_name": "ngfw", "error_details": "Something went wrong"}
    )


@pytest.mark.parametrize(
    "region, expected_region",
    [("US", "us"), ("EU", "eu"), ("SG", "ap"), ("FR", "par"), ("CH", "sui"), ("SA", "sau"), ("ap", "ap")],
)
def test_update_incident_translates_region(requests_mock, region, expected_region):
    """
    Given:
        - An incident region as the v4 fetch stores it, or as earlier versions stored it.
    When:
        - Running the pan-dlp-update-incident command.
    Then:
        - The region is sent in lower case, translated to the region name the feedback API accepts.
    """
    requests_mock.post(f"{DLP_URL}public/incident-feedback/abc", status_code=200)
    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)

    update_incident_command(
        client, {"incident_id": "abc", "feedback": "PENDING_RESPONSE", "user_id": "user", "region": region, "dlp_channel": "ngfw"}
    )

    assert requests_mock.last_request.qs["region"] == [expected_region]


def test_update_incident_uses_incident_channel(requests_mock, mocker):
    """
    Given:
        - No dlp_channel argument, as most playbook tasks call the command.
        - An incident whose PAN DLP Channel field is prisma-access.
    When:
        - Running the pan-dlp-update-incident command.
    Then:
        - The incident channel is sent as the service name.
    """
    mocker.patch.object(demisto, "incident", return_value={"CustomFields": {"pandlpchannel": "prisma-access"}})
    requests_mock.post(f"{DLP_URL}public/incident-feedback/abc", status_code=200)
    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)

    update_incident_command(client, {"incident_id": "abc", "feedback": "PENDING_RESPONSE", "user_id": "user", "region": "us"})

    assert requests_mock.last_request.json() == {"user_id": "user", "report_id": "", "service_name": "prisma-access"}


@pytest.mark.parametrize(
    "dlp_channel, incident, expected_error",
    [
        ("saas-api", {}, "Incidents from the saas-api DLP channel do not support feedback updates"),
        ("", {"CustomFields": {}}, "The dlp_channel argument is required"),
    ],
)
def test_update_incident_invalid_channel(requests_mock, mocker, dlp_channel, incident, expected_error):
    """
    Given:
        - A channel the feedback API rejects, or no channel at all.
    When:
        - Running the pan-dlp-update-incident command.
    Then:
        - A clear error is raised and no request is sent.
    """
    mocker.patch.object(demisto, "incident", return_value=incident)
    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)

    with pytest.raises(DemistoException, match=expected_error):
        update_incident_command(
            client,
            {"incident_id": "abc", "feedback": "PENDING_RESPONSE", "user_id": "user", "region": "us", "dlp_channel": dlp_channel},
        )

    assert not requests_mock.called


def test_update_incident_rejected(requests_mock):
    """
    Given:
        - The feedback API rejects the update.
    When:
        - Running the pan-dlp-update-incident command.
    Then:
        - An error with the API message is raised instead of returning an unsuccessful result.
    """
    requests_mock.post(
        f"{DLP_URL}public/incident-feedback/abc", status_code=400, json={"error": "Wrong region field provided : xx"}
    )
    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)

    with pytest.raises(DemistoException, match="got status code 400. Wrong region field provided : xx"):
        update_incident_command(
            client,
            {"incident_id": "abc", "feedback": "PENDING_RESPONSE", "user_id": "user", "region": "xx", "dlp_channel": "ngfw"},
        )


@pytest.mark.parametrize(
    "response, expected_output",
    [
        ({"expiration_duration_in_minutes": 30}, {"feedback": "EXCEPTION_GRANTED", "success": True, "duration": "30 minutes"}),
        ({"expiration_duration_in_minutes": 120}, {"feedback": "EXCEPTION_GRANTED", "success": True, "duration": "2.0 hours"}),
        ({}, {"feedback": "EXCEPTION_GRANTED", "success": True}),
    ],
)
def test_update_incident_exemption_granted(requests_mock, response, expected_output):
    """
    Given:
        - A granted exemption, with or without an expiration duration in the response.
    When:
        - Running the pan-dlp-update-incident command.
    Then:
        - The exemption is returned under the Exemption prefix, with the duration when the API returned one.
    """
    requests_mock.post(f"{DLP_URL}public/incident-feedback/abc", status_code=200, json=response)
    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)

    result = update_incident_command(
        client,
        {
            "incident_id": "abc",
            "feedback": "EXCEPTION_GRANTED",
            "user_id": "user",
            "region": "us",
            "report_id": "123",
            "dlp_channel": "ngfw",
        },
    )

    assert result.outputs_prefix == "Exemption"
    assert result.outputs == expected_output


def test_get_dlp_report(requests_mock, mocker):
    report_id = 12345
    requests_mock.get(f"{DLP_URL}public/report/{report_id}?fetchSnippets=true", json={"id": "test"})
    mocker.patch.object(demisto, "command", return_value="pan-dlp-get-report")
    args = {"report_id": report_id, "fetch_snippets": "true"}
    params = {"credentials": CREDENTIALS}
    mocker.patch.object(demisto, "args", return_value=args)
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "results")
    main()
    results = demisto.results.call_args_list[0][0]
    assert results[0]["Contents"] == {"id": "test"}


def test_get_dlp_report_sends_service_name_header(requests_mock, mocker):
    """
    Given:
        - A service_name argument.
    When:
        - Running the pan-dlp-get-report command.
    Then:
        - Ensure the service-name header is sent, so the report is retrieved from the
          requested service rather than the prisma-access default.
    """
    report_id = 12345
    requests_mock.get(f"{DLP_URL}public/report/{report_id}?fetchSnippets=true", json={"id": "test"})
    mocker.patch.object(demisto, "command", return_value="pan-dlp-get-report")
    args = {"report_id": report_id, "fetch_snippets": "true", "service_name": "prisma-saas"}
    mocker.patch.object(demisto, "args", return_value=args)
    mocker.patch.object(demisto, "params", return_value={"credentials": CREDENTIALS})
    mocker.patch.object(demisto, "results")

    main()

    assert requests_mock.last_request.headers["service-name"] == "prisma-saas"


def test_get_dlp_report_omits_service_name_header_by_default(requests_mock, mocker):
    """
    Given:
        - No service_name argument.
    When:
        - Running the pan-dlp-get-report command.
    Then:
        - Ensure no service-name header is sent, leaving existing calls unchanged.
    """
    report_id = 12345
    requests_mock.get(f"{DLP_URL}public/report/{report_id}?fetchSnippets=true", json={"id": "test"})
    mocker.patch.object(demisto, "command", return_value="pan-dlp-get-report")
    args = {"report_id": report_id, "fetch_snippets": "true"}
    mocker.patch.object(demisto, "args", return_value=args)
    mocker.patch.object(demisto, "params", return_value={"credentials": CREDENTIALS})
    mocker.patch.object(demisto, "results")

    main()

    assert "service-name" not in requests_mock.last_request.headers


def test_parse_dlp_report(mocker):
    mocker.patch.object(demisto, "results")
    results = parse_dlp_report(REPORT_DATA).to_context()
    pattern_results = demisto.get(results["Contents"], "scanContentRawReport.data_pattern_rule_1_results", None)
    assert pattern_results is not None

    # Verify MatchedConfidenceLevel is present in DataPatternMatches
    contents = results["EntryContext"]["DLP.Report(val.DataPatternName && val.DataPatternName == obj.DataPatternName)"]
    data_pattern_matches = contents["DataPatternMatches"]
    assert len(data_pattern_matches) > 0
    assert data_pattern_matches[0]["MatchedConfidenceLevel"] == "low"

    # Verify DataProfiles is present and correctly parsed
    data_profiles = contents["DataProfiles"]
    assert len(data_profiles) == 1
    assert data_profiles[0]["Name"] == "Test Profile"
    assert data_profiles[0]["Id"] == 12345
    assert data_profiles[0]["Version"] == 1
    assert data_profiles[0]["IsTriggered"] is True
    assert len(data_profiles[0]["DataPatterns"]) == 2
    assert data_profiles[0]["DataPatterns"][0]["Id"] == "pattern_id_1"
    assert data_profiles[0]["DataPatterns"][0]["IsMatched"] is True
    assert data_profiles[0]["DataPatterns"][0]["ConfidenceLevel"] == "high"
    assert data_profiles[0]["DataPatterns"][0]["OccurrenceCount"] == 5
    assert data_profiles[0]["DataPatterns"][1]["OccurrenceOperatorType"] == "between"
    assert data_profiles[0]["DataPatterns"][1]["OccurrenceHigh"] == 10


V4_INCIDENTS_URL = "https://api.dlp.paloaltonetworks.com/v4/api/incidents"


def test_get_incidents_first_page(requests_mock):
    """
    Given:
        - A client configured with the default base URL.
    When:
        - Calling get_incidents_first_page.
    Then:
        - Ensure a POST is issued to the v4 incidents URL with a CUSTOM time range in
          milliseconds, ascending creation-date sort and the given filter expression.
    """
    mock_resp = {"rows": [], "status": "READY", "query_token": "tok-1", "total_rows": 0}
    requests_mock.post(V4_INCIDENTS_URL, json=mock_resp)

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    result, status_code = client.get_incidents_first_page(
        start_time_ms=1000, end_time_ms=2000, filter_expression="Region in ('US', 'EU')"
    )

    assert result == mock_resp
    assert status_code == 200
    assert requests_mock.last_request.url == V4_INCIDENTS_URL
    assert requests_mock.last_request.json() == {
        "time_range": "CUSTOM",
        "start_time": 1000,
        "end_time": 2000,
        "sort_by": "IncidentCreatedDate",
        "sort_order": "ASC",
        "page_size": 1000,
        "filter": "Region in ('US', 'EU')",
    }


def test_get_incidents_first_page_without_filter(requests_mock):
    """
    Given:
        - A client and no configured filters.
    When:
        - Calling get_incidents_first_page.
    Then:
        - Ensure no filter is sent, so the query covers everything the tenant can see.
    """
    requests_mock.post(V4_INCIDENTS_URL, json={"rows": [], "status": "READY"})

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    client.get_incidents_first_page(start_time_ms=1000, end_time_ms=2000, filter_expression="")

    assert "filter" not in requests_mock.last_request.json()


def test_get_incidents_first_page_with_multi_field_filter(requests_mock):
    """
    Given:
        - A filter expression combining several fields.
    When:
        - Calling get_incidents_first_page.
    Then:
        - Ensure the expression is sent through unchanged, so every configured filter reaches
          the server rather than only the first one.
    """
    filter_expression = "Region in ('US') AND Channel in ('NGFW') AND Severity in ('HIGH')"
    requests_mock.post(V4_INCIDENTS_URL, json={"rows": [], "status": "READY"})

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    client.get_incidents_first_page(start_time_ms=1000, end_time_ms=2000, filter_expression=filter_expression)

    assert requests_mock.last_request.json()["filter"] == filter_expression


def test_get_incidents_next_page(requests_mock):
    """
    Given:
        - A query token minted by a previous first-page call.
    When:
        - Calling get_incidents_next_page.
    Then:
        - Ensure a GET is issued with token, offset and pageSize on the query string.
    """
    mock_resp = {"rows": [{"incident_id": "id-1"}], "status": "READY", "total_rows": 5}
    requests_mock.get(V4_INCIDENTS_URL, json=mock_resp)

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    result, status_code = client.get_incidents_next_page("tok-1", 100, page_size=50)

    assert result == mock_resp
    assert status_code == 200
    assert requests_mock.last_request.qs == {"token": ["tok-1"], "offset": ["100"], "pagesize": ["50"]}


def test_v4_url_ignores_custom_base_path(requests_mock):
    """
    Given:
        - A base URL that is not versioned under /v1/.
    When:
        - Calling get_incidents_first_page.
    Then:
        - Ensure the v4 path is still appended to the configured host, rather than being
          derived by string replacement (which would silently no-op and fetch nothing).
    """
    requests_mock.post("https://dlp.customer.example/v4/api/incidents", json={"rows": [], "status": "READY"})

    client = Client("https://dlp.customer.example/api/", AUTH_URL, CREDENTIALS, True, False)
    client.get_incidents_first_page(start_time_ms=1000, end_time_ms=2000)

    assert requests_mock.last_request.url == "https://dlp.customer.example/v4/api/incidents"


@pytest.mark.parametrize(
    "field, values, expected",
    [
        pytest.param("Region", "us", "Region in ('US')", id="single_value_uppercased"),
        pytest.param("Region", "us, eu ,jp", "Region in ('US', 'EU', 'JP')", id="multiple_values_trimmed"),
        pytest.param("Region", "US_STG", "Region in ('US_STG')", id="underscore_allowed"),
        pytest.param("Region", "", "", id="empty_string"),
        pytest.param("Region", ["us", "eu"], "Region in ('US', 'EU')", id="list_as_sent_by_multiselect_param"),
        pytest.param("Region", [], "", id="empty_list"),
        pytest.param("Region", None, "", id="unset"),
        pytest.param("Region", "us,,eu", "Region in ('US', 'EU')", id="blank_token_skipped"),
        pytest.param("Channel", "ngfw,prisma_access", "Channel in ('NGFW', 'PRISMA_ACCESS')", id="channel_uppercased"),
        pytest.param(
            "Severity",
            "Critical,High,Medium,Low,Informational",
            "Severity in ('5', '4', '3', '2', '1')",
            id="severity_translated_to_numbers",
        ),
        pytest.param("Severity", "high", "Severity in ('4')", id="severity_label_case_insensitive"),
        pytest.param("Severity", "4", "Severity in ('4')", id="severity_stored_value_passed_through"),
        pytest.param(
            "Status",
            "New,open,under_investigation,closed",
            "Status in ('New', 'open', 'under_investigation', 'closed')",
            id="status_stored_values_kept",
        ),
        pytest.param(
            "Status",
            "new, UNDER_INVESTIGATION",
            "Status in ('New', 'under_investigation')",
            id="status_normalized_to_stored_casing",
        ),
        pytest.param("Asset", "My File.txt", "Asset in ('My File.txt')", id="free_text_kept_verbatim"),
        pytest.param("Priority", "P1,3", "Priority in ('P1', '3')", id="priority_passed_through"),
        pytest.param("Action", "block,alert,allow", "Action in ('block', 'alert', 'allow')", id="action_stored_values_kept"),
        pytest.param("Action", "Block, ALERT", "Action in ('block', 'alert')", id="action_normalized_to_lowercase"),
        pytest.param(
            "PolicyType",
            "Data in Motion,Data at Rest,Peripheral Control",
            "PolicyType in ('Data in Motion', 'Data at Rest', 'Peripheral Control')",
            id="policy_type_display_values_kept",
        ),
        pytest.param(
            "PolicyType",
            "data in motion",
            "PolicyType in ('Data in Motion')",
            id="policy_type_normalized_to_display_casing",
        ),
        pytest.param(
            "SubPolicyType", "endpoint_data_at_rest", "SubPolicyType in ('endpoint_data_at_rest')", id="sub_policy_type_verbatim"
        ),
    ],
)
def test_build_filter_clause(field, values, expected):
    """
    Given:
        - A filter configuration value, either as the list a multi-select parameter produces
          or as a comma-separated string.
    When:
        - Calling build_filter_clause.
    Then:
        - Ensure a quoted "in" clause is produced, that each value is translated to the value
          the column stores, and that an unconfigured value produces no clause.
    """
    assert build_filter_clause(field, values) == expected


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("us,'; DROP TABLE--", id="quote"),
        pytest.param("us\\eu", id="backslash"),
        pytest.param("us\neu", id="control_character"),
    ],
)
def test_build_filter_clause_rejects_unsafe_values(value):
    """
    Given:
        - A value containing a character that cannot be represented inside a quoted literal.
    When:
        - Calling build_filter_clause.
    Then:
        - Ensure it raises rather than dropping the token. Dropping every token would remove
          the clause and silently widen the query instead of narrowing it.
    """
    with pytest.raises(DemistoException, match="Invalid value"):
        build_filter_clause("Region", value)


def test_build_filter_clause_applies_region_aliases():
    """
    Given:
        - Region tokens an earlier version of the integration offered but that match no
          stored value.
    When:
        - Calling build_filter_clause.
    Then:
        - Ensure they are translated to the stored values, so upgraded instances keep
          fetching instead of silently matching nothing.
    """
    assert build_filter_clause("Region", "AP,PAR,SUI") == "Region in ('SG', 'FR', 'CH')"


def test_build_incident_filter_combines_clauses():
    """
    Given:
        - Several configured filter parameters.
    When:
        - Calling build_incident_filter.
    Then:
        - Ensure every clause appears, joined with AND in the order FILTER_PARAMS declares,
          so an incident is fetched only when it matches all of them.
    """
    params = {
        "dlp_regions": ["US"],
        "dlp_channels": "ngfw",
        "dlp_severities": "High,Critical",
        "dlp_statuses": "New",
        "dlp_priorities": "P1",
        "dlp_data_profile_ids": "11995149",
        "dlp_data_pattern_ids": "617b1867",
        "dlp_tags": "pii",
        "dlp_report_ids": "2573778324",
        "dlp_url_domains": "drive.google.com",
        "dlp_assets": "Test_file.txt",
        "dlp_actions": "block",
        "dlp_policy_types": "Data in Motion",
        "dlp_sub_policy_types": "endpoint_data_at_rest",
    }

    assert build_incident_filter(params) == (
        "Region in ('US') AND "
        "Channel in ('NGFW') AND "
        "Severity in ('4', '5') AND "
        "Status in ('New') AND "
        "Priority in ('P1') AND "
        "DataProfile in ('11995149') AND "
        "DataPattern in ('617b1867') AND "
        "Tag in ('pii') AND "
        "ReportId in ('2573778324') AND "
        "UrlDomain in ('drive.google.com') AND "
        "Asset in ('Test_file.txt') AND "
        "Action in ('block') AND "
        "PolicyType in ('Data in Motion') AND "
        "SubPolicyType in ('endpoint_data_at_rest')"
    )


@pytest.mark.parametrize(
    "params",
    [
        pytest.param({}, id="nothing_configured"),
        pytest.param({param: "" for param in FILTER_PARAMS}, id="all_cleared"),
        pytest.param({"unrelated_param": "value"}, id="only_unrelated_params"),
    ],
)
def test_build_incident_filter_empty_when_unconfigured(params):
    """
    Given:
        - An instance with no filter configured.
    When:
        - Calling build_incident_filter.
    Then:
        - Ensure an empty expression is produced, so no filter key is sent and the query
          covers everything the tenant can see.
    """
    assert build_incident_filter(params) == ""


def test_filter_params_match_yml():
    """
    Given:
        - The FILTER_PARAMS map and the integration yml.
    When:
        - Comparing the mapped parameter names against the declared configuration.
    Then:
        - Ensure every filter parameter is declared, so a map entry cannot reference a
          parameter that no instance can set.
    """
    yml_path = Path(__file__).parent / "Palo_Alto_Networks_Enterprise_DLP.yml"
    with open(yml_path) as yml_file:
        integration_yml = yaml.safe_load(yml_file)

    declared = {param["name"] for param in integration_yml["configuration"]}
    assert set(FILTER_PARAMS) <= declared


@pytest.mark.parametrize("param, field", [("dlp_severities", "Severity"), ("dlp_statuses", "Status")])
def test_translated_dropdown_options_are_mapped(param, field):
    """
    Given:
        - A filter parameter whose options are labels rather than the values the column stores.
    When:
        - Comparing the options declared in the yml against FILTER_VALUE_MAPS.
    Then:
        - Ensure every option is mapped. An unmapped option is passed through verbatim and
          matches nothing, which the server does not reject, so the fetch would silently
          return no incidents.
    """
    yml_path = Path(__file__).parent / "Palo_Alto_Networks_Enterprise_DLP.yml"
    with open(yml_path) as yml_file:
        integration_yml = yaml.safe_load(yml_file)

    options = next(config["options"] for config in integration_yml["configuration"] if config["name"] == param)

    assert options
    assert {option.lower() for option in options} <= set(FILTER_VALUE_MAPS[field])


@pytest.mark.parametrize(
    "value, expected_epoch",
    [
        pytest.param(1648844510, 1648844510, id="seconds"),
        pytest.param(1648844510000, 1648844510, id="milliseconds"),
        pytest.param(1648844510000000, 1648844510, id="microseconds"),
        pytest.param("1648844510000", 1648844510, id="numeric_string"),
        pytest.param("2022-04-01 20:21:50 UTC", 1648844510, id="date_string"),
        pytest.param(None, None, id="none"),
        pytest.param("", None, id="empty_string"),
        pytest.param("not a date", None, id="unparsable"),
    ],
)
def test_parse_created_date(value, expected_epoch):
    """
    Given:
        - A created_date value in any of the units and formats the v4 API may return.
    When:
        - Calling parse_created_date.
    Then:
        - Ensure numeric values are normalized by magnitude, strings are parsed, and
          unparsable input returns None rather than raising.
    """
    result = parse_created_date(value)

    if expected_epoch is None:
        assert result is None
    else:
        assert int(result.timestamp()) == expected_epoch


@pytest.mark.parametrize(
    "error_code",
    [(401), (403)],
)
def test_refresh_token(requests_mock, mocker, error_code):
    with pytest.raises(Exception):
        report_id = 12345
        headers1 = {"Authorization": "Bearer 123", "Content-Type": "application/json"}
        requests_mock.get(f"{DLP_URL}public/report/{report_id}?fetchSnippets=true", headers=headers1, status_code=error_code)

        requests_mock.post(f"{DLP_URL}public/oauth/refreshToken", json={"access_token": "abc"})
        credentials = (
            {
                "credential": "",
                "credentials": {
                    "id": "",
                    "locked": False,
                    "modified": "0001-01-01T00:00:00Z",
                    "name": "",
                    "password": "",
                    "sortValues": None,
                    "sshkey": "",
                    "sshkeyPass": "",
                    "user": "",
                    "vaultInstanceId": "",
                    "version": 0,
                    "workgroup": "",
                },
                "identifier": "123",
                "password": "",
                "passwordChanged": False,
            },
        )
        client = Client(DLP_URL, AUTH_URL, credentials, False, False)

        client.get_dlp_report(report_id, True)

        assert client.access_token == "abc"


def test_refresh_token_with_access_token(requests_mock, mocker):
    requests_mock.post(f"{DLP_URL}public/oauth/refreshToken", json={"access_token": "abc"})
    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    client._refresh_token()
    assert client.access_token == "abc"


def test_refresh_token_with_client_credentials(requests_mock):
    credentials = {
        "credential": "test credentials",
        "credentials": {
            "id": "test credentials",
            "locked": False,
            "name": "test credentials",
            "password": "test-pass",
            "sortValues": None,
            "sshkey": "",
            "sshkeyPass": "",
            "user": "test-user",
            "vaultInstanceId": "",
            "version": 1,
            "workgroup": "",
        },
        "identifier": "test-user",
        "password": "test-pass",
        "passwordChanged": False,
    }
    requests_mock.post(AUTH_URL, json={"access_token": "abc"})
    client = Client(DLP_URL, AUTH_URL, credentials, False, False)
    assert client.access_token == "abc"


def test_client_init_with_use_client_credentials_param(requests_mock):
    """
    Given:
        A UCP-reconstructed credentials object that only carries "identifier"/"password"
        (no "credential" key), and the use_client_credentials parameter is enabled.
    When:
        The Client is initialized.
    Then:
        It uses the client-credentials flow: use_client_credentials is True and an access
        token is fetched from the auth URL.
    """
    credentials = {"identifier": "client-id", "password": "client-secret"}
    requests_mock.post(AUTH_URL, json={"access_token": "abc"})
    client = Client(DLP_URL, AUTH_URL, credentials, False, False, use_client_credentials=True)
    assert client.use_client_credentials is True
    assert client.access_token == "abc"


def test_client_init_without_use_client_credentials_param():
    """
    Given:
        A UCP-reconstructed credentials object that only carries "identifier"/"password"
        (no "credential" key), and the use_client_credentials parameter is disabled.
    When:
        The Client is initialized.
    Then:
        It falls back to the access-token/refresh-token flow: use_client_credentials is False
        and the tokens are read from identifier/password.
    """
    credentials = {"identifier": "my-access-token", "password": "my-refresh-token"}
    client = Client(DLP_URL, AUTH_URL, credentials, True, False, use_client_credentials=False)
    assert client.use_client_credentials is False
    assert client.access_token == "my-access-token"
    assert client.refresh_token == "my-refresh-token"


@pytest.mark.parametrize(
    "error_code",
    [(401), (403)],
)
def test_handle_4xx_errors(requests_mock, mocker, error_code):
    credentials = {
        "credential": "test credentials",
        "credentials": {
            "id": "test credentials",
            "locked": False,
            "name": "test credentials",
            "password": "test-pass",
            "sortValues": None,
            "sshkey": "",
            "sshkeyPass": "",
            "user": "test-user",
            "vaultInstanceId": "",
            "version": 1,
            "workgroup": "",
        },
        "identifier": "test-user",
        "password": "test-pass",
        "passwordChanged": False,
    }
    requests_mock.post(AUTH_URL, json={"access_token": "abc"})
    client = Client(DLP_URL, AUTH_URL, credentials, False, False)
    response_mock = mocker.MagicMock()
    response_mock.status_code = error_code  # mocker.PropertyMock(return_value=error_code)
    client._handle_4xx_errors(response_mock)
    assert client.access_token == "abc"

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, False, False)
    tokens_mocker = mocker.patch.object(client, "_refresh_token")
    client._handle_4xx_errors(response_mock)
    tokens_mocker.assert_called_with()


def test_exemption_eligible(mocker):
    args = {"data_profile": "abc"}
    params = {"dlp_exemptible_list": "abc,aaa,bbb"}
    mocker.patch.object(demisto, "results")
    results = exemption_eligible_command(args, params).to_context()
    assert results["Contents"] == {"eligible": True}


def test_exemption_eligible_wildcard(mocker):
    args = {"data_profile": "abc"}
    params = {"dlp_exemptible_list": "*"}
    mocker.patch.object(demisto, "results")
    results = exemption_eligible_command(args, params).to_context()
    assert results["Contents"] == {"eligible": True}


def test_slack_bot_message(mocker):
    params = {"dlp_slack_message": "Hello $user, your file $file_name on $app_name violated $data_profile_name"}
    args = {"user": "John Doe", "file_name": "secrets.doc", "app_name": "Google Drive", "data_profile_name": "PCI"}
    mocker.patch.object(demisto, "results")
    results = slack_bot_message_command(args, params).to_context()
    assert results["Contents"] == {"message": "Hello John Doe, your file secrets.doc on Google Drive violated PCI"}


def test_parse_incident_details():
    compressed_str = "QlpoOTFBWSZTWVnl2RYAAKIfgFAFfBBEAoAKv+ffqjAA2CIpoZGjEDTIZBpgGGRpppkYTIwTQGBiSp/pTZGqe1T8qMQaaeo9Nqm3YdNAidgNoZcFEJmTIP+V1xQohhqNsWERYRnKAc3TlogFoteml94kUR+lVJzjB9uhEqOgfBMrQh34ox8qYCCQo2n9WoNceFBvtSCAfMeY7sIAvtXhGQZ7UToozWEQwedzu/MRtoFMK8+ucpSbK4O7zRnPU82E9etuWR5AtmDQF5muuAczVDMFREJd+AEsRAKqdBdyRThQkFnl2RY="  # noqa: E501
    details = parse_incident_details(compressed_str)
    assert details["app_details"] == {"name": "Microsoft OneDrive"}


def test_query_sleep_time(requests_mock):
    requests_mock.get(f"{DLP_URL}public/seconds-between-incident-notifications-pull", json=10)
    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    time = client.query_for_sleep_time()
    assert time == 10


V4_ROW = {
    "incident_id": "1fd24b1e-05ff-46c1-b638-a79d284dc727",
    "report_id": "2573778324",
    "created_date": 1648844510000,
    "action": "block",
    "control_point": "NGFW",
    "asset_name": "Test_file.txt",
    "source": "test-user@example.com",
    "source_region": "US",
    # The application the control point resolved - the App-ID on NGFW rows. This is the
    # value the v1 fetch exposed as app_details.name; see the appName assertion below.
    "destination": "openai-chatgpt",
    # The inventory API returns severity as a numeric string, 1 (Informational) to 5 (Critical).
    "severity": "4",
    "feedback_status": "PENDING_RESPONSE",
    "data_profile_id": 11995149,
    "data_profiles": [
        {"id": 11995148, "name": "Parent Profile", "version": 2, "is_parent": True},
        {"id": 11995149, "name": "Credit Card Match 2", "version": 1, "is_parent": False},
    ],
}


@pytest.mark.parametrize(
    "incident_type_input, expected_type",
    [
        (None, "Data Loss Prevention"),
        ("custom type", "custom type"),
    ],
)
def test_create_incident(incident_type_input, expected_type):
    """
    Given:
        - A v4 incident inventory row.
    When:
        - Calling `create_incident` with or without specifying an incident type.
    Then:
        - Ensure the incident is created with the correct type and that rawJSON keeps the
          v1 key names, including the nested previousNotification and incidentDetails
          shapes the incoming mapper reads.
    """
    created_at = parse_created_date(V4_ROW["created_date"])

    expected_raw = {
        "incidentId": V4_ROW["incident_id"],
        "userId": V4_ROW["source"],
        "tenantId": None,
        "reportId": V4_ROW["report_id"],
        "dataProfileId": V4_ROW["data_profile_id"],
        # The server derives data_profile_id from the last element, so name/version follow it.
        "dataProfileName": "Credit Card Match 2",
        "dataProfileVersion": 1,
        "action": V4_ROW["action"],
        "channel": "ngfw",
        "filename": V4_ROW["asset_name"],
        "checksum": None,
        "fileType": None,
        "source": V4_ROW["control_point"],
        "appId": None,
        # "destination" is the application the control point resolved, which is what the
        # v1 fetch exposed as app_details.name and what the mapper reads for the App field.
        "appName": V4_ROW["destination"],
        "createdAt": created_at.isoformat(),
        "region": V4_ROW["source_region"],
        "previousNotification": {"feedback_status": V4_ROW["feedback_status"]},
        "incidentDetails": {
            # DLP High ("4") is translated to the XSOAR scale, since the mapper copies it unchanged.
            "headers": [{"attribute_name": "severity", "attribute_value": IncidentSeverity.HIGH}],
            "app_details": {"name": V4_ROW["destination"]},
        },
    }

    # Act
    if incident_type_input is None:
        result = create_incident(V4_ROW, created_at)
    else:
        result = create_incident(V4_ROW, created_at, incident_type=incident_type_input)

    # Assert
    assert result["name"] == f"Palo Alto Networks DLP Incident {V4_ROW['incident_id']}"
    assert result["type"] == expected_type
    assert result["occurred"] == created_at.isoformat()
    assert result["rawJSON"] == json.dumps(expected_raw)
    assert result["details"] == json.dumps(expected_raw)


def test_create_incident_normalizes_channel_and_tolerates_missing_fields():
    """
    Given:
        - A sparse row whose control_point uses the underscored server form and which
          carries no data profiles.
    When:
        - Calling create_incident.
    Then:
        - Ensure the channel is normalized to the hyphenated v1 form and the profile keys
          are present but empty rather than raising. A row with no "destination" still
          carries app_details with a None name, so the incoming mapper's
          incidentDetails.app_details.name path resolves instead of erroring.
    """
    row = {"incident_id": "id-1", "control_point": "SAAS_API"}
    created_at = parse_created_date(1648844510)

    raw = json.loads(create_incident(row, created_at)["rawJSON"])

    assert raw["channel"] == "saas-api"
    assert raw["source"] == "SAAS_API"
    assert raw["dataProfileName"] is None
    assert raw["dataProfileVersion"] is None
    assert raw["previousNotification"] == {"feedback_status": None}
    assert raw["appName"] is None
    assert raw["incidentDetails"]["app_details"] == {"name": None}


@pytest.mark.parametrize(
    "dlp_severity, expected_severity",
    [
        pytest.param("5", IncidentSeverity.CRITICAL, id="critical"),
        pytest.param("4", IncidentSeverity.HIGH, id="high"),
        pytest.param("3", IncidentSeverity.MEDIUM, id="medium"),
        pytest.param("2", IncidentSeverity.LOW, id="low"),
        pytest.param("1", IncidentSeverity.INFO, id="informational"),
        pytest.param(4, IncidentSeverity.HIGH, id="integer"),
        pytest.param("High", IncidentSeverity.HIGH, id="readable_name"),
        pytest.param("INFORMATIONAL", IncidentSeverity.INFO, id="uppercase_name"),
        pytest.param("9", IncidentSeverity.UNKNOWN, id="out_of_range"),
        pytest.param(None, IncidentSeverity.UNKNOWN, id="missing"),
    ],
)
def test_to_xsoar_severity(dlp_severity, expected_severity):
    """
    Given:
        - A DLP severity, as the stored number (1-5) or its readable name.
    When:
        - Calling to_xsoar_severity.
    Then:
        - Ensure it is translated to the XSOAR scale (0.5-4), so the incoming mapper, which copies
          the value unchanged, does not raise every incident one level and push Critical out of range.
    """
    assert to_xsoar_severity(dlp_severity) == expected_severity


@pytest.mark.parametrize(
    "incident_ids_timestamps, last_run, has_new_incidents, last_queried_end_time, expected_timestamp, expected_ids",
    [
        pytest.param(
            {"id1": 1000, "id2": 2000, "id3": 2000, "id4": 1500},
            {START_TIMESTAMP_KEY: 500, LAST_IDS_TIMESTAMPS_KEY: {"old_id": 500}},
            True,
            2000,
            2000,
            {"id2", "id3"},  # Both have timestamp 2000, within buffer (look_back=0 → cutoff = 2000-30 = 1970)
            id="multiple_incidents_different_timestamps",
        ),
        pytest.param(
            {},
            {START_TIMESTAMP_KEY: 1234567890, LAST_IDS_TIMESTAMPS_KEY: {"id1": 1234567890}},
            False,
            1234567980,  # last_queried_end_time advances by one interval (90s for this test)
            1234567980,
            {"id1"},  # last_ids_timestamps preserved from last_run
            id="no_new_incidents_advances_start_timestamp",
        ),
        pytest.param(
            {"id1": 1000},
            {START_TIMESTAMP_KEY: 500, LAST_IDS_TIMESTAMPS_KEY: {}},
            True,
            1000,
            1000,
            {"id1"},
            id="single_incident",
        ),
        pytest.param(
            {"id1": 2000, "id2": 2000 - END_TIME_BUFFER, "id3": 2000 - END_TIME_BUFFER - 1, "id4": 2000 - 15},
            {START_TIMESTAMP_KEY: 500, LAST_IDS_TIMESTAMPS_KEY: {}},
            True,
            2000,
            2000,
            {"id1", "id2", "id4"},  # id3 excluded (outside buffer: 2000-30-1=1969 < 1970)
            id="buffer_window_filtering",
        ),
        pytest.param(
            {"id1": 2000, "id2": 1999, "id3": 1998, "id4": 1971, "id5": 1970, "id6": 1969},
            {START_TIMESTAMP_KEY: 500, LAST_IDS_TIMESTAMPS_KEY: {}},
            True,
            2000,
            2000,
            {"id1", "id2", "id3", "id4", "id5"},  # id6 excluded (1969 < 1970 which is 2000-30)
            id="exact_buffer_boundary",
        ),
    ],
)
def test_compute_next_run(
    incident_ids_timestamps, last_run, has_new_incidents, last_queried_end_time, expected_timestamp, expected_ids
):
    """
    Given:
        - A dictionary of incident IDs mapped to their committed timestamps.
        - A boolean indicating whether new incidents were fetched.
        - The end_time of the last queried interval.
    When:
        - Calling compute_next_run.
    Then:
        - If new incidents were fetched: returns the correct timestamp and IDs within the buffer window.
        - If no new incidents were fetched: advances start_timestamp to last_queried_end_time and
          preserves last_ids_timestamps from last_run.
    """
    result = compute_next_run(
        incident_ids_timestamps, last_run, has_new_incidents=has_new_incidents, last_queried_end_time=last_queried_end_time
    )

    assert result[START_TIMESTAMP_KEY] == expected_timestamp
    assert set(result.get(LAST_IDS_TIMESTAMPS_KEY, {}).keys()) == expected_ids


@pytest.mark.parametrize(
    "start, end, delta, expected_intervals",
    [
        pytest.param(
            0,
            900,
            300,
            [(0, 300), (300, 600), (600, 900)],
            id="even_intervals",
        ),
        pytest.param(
            0,
            1000,
            300,
            [(0, 300), (300, 600), (600, 900), (900, 1000)],
            id="uneven_intervals_capped_at_end",
        ),
        pytest.param(
            0,
            100,
            300,
            [(0, 100)],
            id="single_interval_delta_exceeds_range",
        ),
        pytest.param(
            100,
            100,
            300,
            [],
            id="empty_range",
        ),
    ],
)
def test_get_start_end_time_intervals(start, end, delta, expected_intervals):
    """
    Given:
        - Start and end timestamps with a delta.
    When:
        - Calling get_start_end_time_intervals.
    Then:
        - Ensure it returns the correct time intervals.
    """
    result = get_start_end_time_intervals(start, end, delta)

    assert result == expected_intervals


def _mock_fetch_env(mocker, last_run=None):
    """Patch the demisto side effects fetch_notifications performs."""
    mocker.patch.object(demisto, "getIntegrationContext", return_value={})
    mocker.patch.object(demisto, "getLastRun", return_value=last_run if last_run is not None else {})
    mocker.patch.object(demisto, "setIntegrationContext")


@freeze_time("2022-04-01 20:25:00 UTC")
def test_fetch_notifications_basic(requests_mock, mocker):
    """
    Given:
        - A single-page v4 inventory response with no previous last_run.
    When:
        - Calling fetch_notifications.
    Then:
        - Ensure an incident is created from the row and last_run carries the created_date
          watermark plus the ID for deduplication.
    """
    mock_resp = {"rows": [V4_ROW], "status": "READY", "query_token": "tok-1", "total_rows": 1}
    requests_mock.post(V4_INCIDENTS_URL, json=mock_resp)

    _mock_fetch_env(mocker)

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    first_fetch_timestamp = int(datetime(2022, 4, 1, 20, 23, 0, tzinfo=UTC).timestamp())

    next_run, incidents = fetch_notifications(client, "Region in ('US')", first_fetch_timestamp)

    assert len(incidents) == 1
    assert V4_ROW["incident_id"] in incidents[0]["name"]
    assert next_run == {
        START_TIMESTAMP_KEY: 1648844510,
        LAST_IDS_TIMESTAMPS_KEY: {V4_ROW["incident_id"]: 1648844510},
    }


@freeze_time("2026-04-01 20:25:00 UTC")
def test_fetch_notifications_lookback(requests_mock, mocker):
    """
    Given:
        - A last run with start_timestamp T and look_back_minutes=5.
    When:
        - Calling fetch_notifications.
    Then:
        - The POST body uses start_time = (T - 5*60) * 1000, so late-indexed incidents
          created before the watermark are re-queried.
    """
    start_timestamp = int(datetime(2026, 4, 1, 20, 23, 0, tzinfo=UTC).timestamp())  # T
    expected_effective_start_ms = (start_timestamp - 5 * 60) * 1000

    requests_mock.post(V4_INCIDENTS_URL, json={"rows": [], "status": "READY", "total_rows": 0})

    _mock_fetch_env(mocker, {START_TIMESTAMP_KEY: start_timestamp})

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    fetch_notifications(client, "Region in ('US')", first_fetch_timestamp=start_timestamp, look_back_minutes=5)

    assert requests_mock.request_history[0].json()["start_time"] == expected_effective_start_ms


@freeze_time("2026-04-01 20:25:00 UTC")
def test_fetch_notifications_advances_start_timestamp_when_no_new_incidents(requests_mock, mocker):
    """
    Given:
        - A last_run with a stale start_timestamp and an empty result set.
    When:
        - Calling fetch_notifications.
    Then:
        - Ensure start_timestamp in next_run is advanced to end_timestamp (now - buffer),
          preventing the query window from growing unboundedly on subsequent fetches.
    """
    start_timestamp = int(datetime(2026, 4, 1, 20, 23, 0, tzinfo=UTC).timestamp())

    requests_mock.post(V4_INCIDENTS_URL, json={"rows": [], "status": "READY", "total_rows": 0})

    _mock_fetch_env(mocker, {START_TIMESTAMP_KEY: start_timestamp, LAST_IDS_TIMESTAMPS_KEY: {}})

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    next_run, incidents = fetch_notifications(client, "Region in ('US')", first_fetch_timestamp=start_timestamp)

    assert incidents == []
    # start_timestamp must advance beyond the stale value — it should equal end_timestamp (now - buffer).
    assert next_run[START_TIMESTAMP_KEY] > start_timestamp


@freeze_time("2022-04-01 20:25:00 UTC")
def test_fetch_notifications_covers_all_regions_in_one_query(requests_mock, mocker):
    """
    Given:
        - Two configured regions and one incident in each.
    When:
        - Calling fetch_notifications.
    Then:
        - Ensure a single query covers both regions, so the watermark is derived from all of
          them rather than from whichever region happened to be queried last.
    """
    us_row = {**V4_ROW, "incident_id": "us-1", "source_region": "US", "created_date": 1648844510000}
    eu_row = {**V4_ROW, "incident_id": "eu-1", "source_region": "EU", "created_date": 1648844400000}
    requests_mock.post(
        V4_INCIDENTS_URL, json={"rows": [eu_row, us_row], "status": "READY", "query_token": "tok-1", "total_rows": 2}
    )

    _mock_fetch_env(mocker)

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    next_run, incidents = fetch_notifications(client, "Region in ('US', 'EU')", first_fetch_timestamp=1648844000)

    assert len(requests_mock.request_history) == 1
    assert requests_mock.request_history[0].json()["filter"] == "Region in ('US', 'EU')"
    assert {json.loads(incident["rawJSON"])["region"] for incident in incidents} == {"US", "EU"}
    # The watermark is the max across both regions, not whichever happened to be queried last.
    assert next_run[START_TIMESTAMP_KEY] == 1648844510


@freeze_time("2022-04-01 20:25:00 UTC")
def test_fetch_notifications_pages_until_empty_when_total_rows_missing(requests_mock, mocker):
    """
    Given:
        - A response whose total_rows is null, which the server may return.
    When:
        - Calling fetch_notifications.
    Then:
        - Ensure the walk degrades to paging until an empty page rather than raising or
          stopping after the first page.
    """
    page_1 = {**V4_ROW, "incident_id": "id-1"}
    page_2 = {**V4_ROW, "incident_id": "id-2"}
    requests_mock.post(V4_INCIDENTS_URL, json={"rows": [page_1], "status": "READY", "query_token": "tok-1", "total_rows": None})
    requests_mock.get(
        V4_INCIDENTS_URL,
        [
            {"json": {"rows": [page_2], "status": "READY"}},
            {"json": {"rows": [], "status": "READY"}},
        ],
    )

    _mock_fetch_env(mocker)

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    _, incidents = fetch_notifications(client, "Region in ('US')", first_fetch_timestamp=1648844000)

    assert [json.loads(incident["rawJSON"])["incidentId"] for incident in incidents] == ["id-1", "id-2"]


@freeze_time("2022-04-01 20:25:00 UTC")
def test_fetch_notifications_pending_query_holds_watermark(requests_mock, mocker):
    """
    Given:
        - A first page that is acknowledged as PENDING with no rows.
    When:
        - Calling fetch_notifications.
    Then:
        - Ensure the last run is returned unchanged, so the same window is re-queried on the
          next fetch rather than being skipped as an empty one.
    """
    requests_mock.post(V4_INCIDENTS_URL, json={"rows": [], "status": "PENDING", "query_token": "tok-1"})

    last_run = {START_TIMESTAMP_KEY: 1648844000, LAST_IDS_TIMESTAMPS_KEY: {"seen-1": 1648844000}}
    _mock_fetch_env(mocker, last_run)

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    next_run, incidents = fetch_notifications(client, "Region in ('US')", first_fetch_timestamp=1648844000)

    assert incidents == []
    assert next_run == last_run


@freeze_time("2022-04-01 20:25:00 UTC")
def test_fetch_notifications_raises_on_query_failure(requests_mock, mocker):
    """
    Given:
        - An incident query that fails with a server error.
    When:
        - Calling fetch_notifications.
    Then:
        - Ensure it raises rather than returning an empty result set, so the last run is never
          advanced past a window that was not read.
    """
    requests_mock.post(V4_INCIDENTS_URL, json={"error": "internal error"}, status_code=500)

    _mock_fetch_env(mocker, {START_TIMESTAMP_KEY: 1648844000})

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    with pytest.raises(DemistoException, match="500"):
        fetch_notifications(client, "Region in ('US')", first_fetch_timestamp=1648844000)


@freeze_time("2022-04-01 20:25:00 UTC")
def test_fetch_notifications_skips_duplicates_and_unparsable_rows(requests_mock, mocker):
    """
    Given:
        - A page containing an already-seen incident and one with an unparsable created_date.
    When:
        - Calling fetch_notifications.
    Then:
        - Ensure both are skipped and the fetch completes, rather than re-creating the
          duplicate or dying on the bad timestamp.
    """
    seen_row = {**V4_ROW, "incident_id": "seen-1"}
    bad_row = {**V4_ROW, "incident_id": "bad-1", "created_date": "not a date"}
    good_row = {**V4_ROW, "incident_id": "good-1"}
    requests_mock.post(
        V4_INCIDENTS_URL,
        json={"rows": [seen_row, bad_row, good_row], "status": "READY", "query_token": "tok-1", "total_rows": 3},
    )

    _mock_fetch_env(mocker, {START_TIMESTAMP_KEY: 1648844000, LAST_IDS_TIMESTAMPS_KEY: {"seen-1": 1648844000}})

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    _, incidents = fetch_notifications(client, "Region in ('US')", first_fetch_timestamp=1648844000)

    assert [json.loads(incident["rawJSON"])["incidentId"] for incident in incidents] == ["good-1"]


@freeze_time("2022-04-01 20:25:00 UTC")
def test_fetch_notifications_stops_at_max_fetch(requests_mock, mocker):
    """
    Given:
        - A result set larger than max_fetch.
    When:
        - Calling fetch_notifications.
    Then:
        - Ensure the walk stops at the limit and does not request a further page.
    """
    rows = [{**V4_ROW, "incident_id": f"id-{i}"} for i in range(5)]
    requests_mock.post(V4_INCIDENTS_URL, json={"rows": rows, "status": "READY", "query_token": "tok-1", "total_rows": 50})

    _mock_fetch_env(mocker)

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    _, incidents = fetch_notifications(client, "Region in ('US')", first_fetch_timestamp=1648844000, max_fetch=2)

    assert len(incidents) == 2
    assert len(requests_mock.request_history) == 1


@pytest.mark.parametrize(
    "first_page, next_page_response, expected_error",
    [
        pytest.param(
            {"query_token": "tok-1", "total_rows": 2000},
            {"json": {"error": "internal error"}, "status_code": 500},
            "status code 500",
            id="next_page_fails",
        ),
        pytest.param(
            {"total_rows": 2000},
            None,
            "No query token",
            id="token_missing_with_rows_left",
        ),
        pytest.param(
            {"query_token": "tok-1", "total_rows": 2000},
            {"json": {"rows": [], "status": "READY"}},
            "empty page",
            id="empty_page_before_total_rows",
        ),
    ],
)
@freeze_time("2022-04-01 20:25:00 UTC")
def test_fetch_notifications_raises_on_incomplete_pagination(
    requests_mock, mocker, first_page, next_page_response, expected_error
):
    """
    Given:
        - A first page holding only already-seen incidents, and a result set that reports more rows.
    When:
        - Calling fetch_notifications and paging stops before every row was read.
    Then:
        - Ensure it raises rather than returning an empty result set, so the watermark is not
          advanced past the rows that were never read.
    """
    seen_row = {**V4_ROW, "incident_id": "seen-1"}
    requests_mock.post(V4_INCIDENTS_URL, json={"rows": [seen_row], "status": "READY", **first_page})
    if next_page_response:
        requests_mock.get(V4_INCIDENTS_URL, **next_page_response)

    _mock_fetch_env(mocker, {START_TIMESTAMP_KEY: 1648844000, LAST_IDS_TIMESTAMPS_KEY: {"seen-1": 1648844000}})

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    with pytest.raises(DemistoException, match=expected_error):
        fetch_notifications(client, "Region in ('US')", first_fetch_timestamp=1648844000)


@freeze_time("2022-04-01 20:25:00 UTC")
def test_fetch_notifications_returns_collected_incidents_when_next_page_fails(requests_mock, mocker):
    """
    Given:
        - A first page with a new incident, and a next page that fails.
    When:
        - Calling fetch_notifications.
    Then:
        - Ensure the collected incident is returned and the watermark moves only to its created_date,
          so the unread rows after it are re-queried on the next fetch.
    """
    requests_mock.post(V4_INCIDENTS_URL, json={"rows": [V4_ROW], "status": "READY", "query_token": "tok-1", "total_rows": 2000})
    requests_mock.get(V4_INCIDENTS_URL, json={"error": "internal error"}, status_code=500)

    _mock_fetch_env(mocker, {START_TIMESTAMP_KEY: 1648844000})

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    next_run, incidents = fetch_notifications(client, "Region in ('US')", first_fetch_timestamp=1648844000)

    assert len(incidents) == 1
    assert next_run[START_TIMESTAMP_KEY] == 1648844510


@freeze_time("2022-04-01 20:25:00 UTC")
def test_fetch_notifications_short_page_without_token_is_complete(requests_mock, mocker):
    """
    Given:
        - A single short page of already-seen incidents with no query token and no total_rows.
    When:
        - Calling fetch_notifications.
    Then:
        - Ensure the result set is treated as fully read and the watermark advances to end_timestamp,
          rather than raising on a window that has no more rows.
    """
    seen_row = {**V4_ROW, "incident_id": "seen-1"}
    requests_mock.post(V4_INCIDENTS_URL, json={"rows": [seen_row], "status": "READY", "total_rows": None})

    _mock_fetch_env(mocker, {START_TIMESTAMP_KEY: 1648844000, LAST_IDS_TIMESTAMPS_KEY: {"seen-1": 1648844000}})

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    next_run, incidents = fetch_notifications(client, "Region in ('US')", first_fetch_timestamp=1648844000)

    assert incidents == []
    assert next_run[START_TIMESTAMP_KEY] > 1648844510
    assert len(requests_mock.request_history) == 1


@freeze_time("2022-04-01 20:25:00 UTC")
def test_fetch_incidents_builds_filter_from_params(requests_mock, mocker):
    """
    Given:
        - An instance configured with several filter parameters, the *DLP Regions*
          multi-select arriving as a list.
    When:
        - Calling fetch_incidents.
    Then:
        - Ensure every configured parameter reaches the query as one AND-joined filter
          expression, and that max_fetch is honoured.
    """
    requests_mock.post(V4_INCIDENTS_URL, json={"rows": [V4_ROW], "status": "READY", "total_rows": 1})

    _mock_fetch_env(mocker)

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    params = {
        "dlp_regions": ["US", "EU"],
        "dlp_channels": "ngfw",
        "dlp_severities": "High",
        "dlp_assets": "Test_file.txt",
        "first_fetch": "2 minutes",
        "max_fetch": "10",
    }

    _, incidents = fetch_incidents(client, params)

    assert len(incidents) == 1
    assert requests_mock.last_request.json()["filter"] == (
        "Region in ('US', 'EU') AND Channel in ('NGFW') AND Severity in ('4') AND Asset in ('Test_file.txt')"
    )


def test_fetch_incidents_without_filters_sends_no_filter(requests_mock, mocker):
    """
    Given:
        - An instance with no filter parameter configured.
    When:
        - Calling fetch_incidents.
    Then:
        - Ensure no filter is sent, so the fetch covers everything the tenant can see rather
          than being narrowed by an empty expression.
    """
    requests_mock.post(V4_INCIDENTS_URL, json={"rows": [], "status": "READY", "total_rows": 0})

    _mock_fetch_env(mocker)

    client = Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)
    fetch_incidents(client, {})

    assert "filter" not in requests_mock.last_request.json()


@pytest.mark.parametrize(
    "last_run, start_timestamp, expected",
    [
        pytest.param(
            {LAST_IDS_TIMESTAMPS_KEY: {"id1": 1000, "id2": 2000}},
            500,
            {"id1": 1000, "id2": 2000},
            id="new_schema_returned_as_is",
        ),
        pytest.param(
            {LAST_IDS_KEY: ["id1", "id2"]},
            500,
            {"id1": 500, "id2": 500},
            id="legacy_ids_seeded_with_start_timestamp",
        ),
        pytest.param(
            {},
            500,
            {},
            id="empty_last_run_returns_empty_dict",
        ),
        pytest.param(
            {LAST_IDS_KEY: []},
            500,
            {},
            id="legacy_empty_list_returns_empty_dict",
        ),
    ],
)
def test_migrate_last_run(last_run: dict, start_timestamp: int, expected: dict):
    """
    Given:
        - A last run dict in either the new (last_ids_timestamps) or legacy (last_ids) schema,
          or an empty dict.
    When:
        - Calling _migrate_last_run with a start_timestamp.
    Then:
        - New schema is returned unchanged as a plain dict copy.
        - Legacy IDs are migrated and each ID is seeded with start_timestamp.
        - Empty / missing keys produce an empty dict.
    """
    result = _migrate_last_run(last_run, start_timestamp)
    assert result == expected


# Shape of a real GET /v4/api/incidents/{id} response (DIT-91398), with anonymized values.
INCIDENT_ID = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"
INCIDENT_DETAILS_URL = f"{V4_INCIDENTS_URL}/{INCIDENT_ID}"
INCIDENT_DETAILS_ROW = {
    "id": INCIDENT_ID,
    "tsg_id": "1000000000",
    "control_point": "NGFW",
    "created_date": 1700000000000000,
    "modified_date": 1700000000000000,
    "status": "New",
    "severity": "1",
    "direction": "upload",
    "report_id": "1234567890",
    "report_date": 1700000000000000,
    "source_region": "US",
    "source": "10.0.0.1",
    "destination": "10.0.0.2",
    "url": "https://example.com/upload",
    "action": "alert",
    "asset_id": INCIDENT_ID,
    "asset_name": "document.pdf",
    "asset_hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "asset_size": 118716.0,
    "app_id": "109",
    "app_type": "web-browsing",
    "app_tags": [],
    "data_profiles": [
        {"id": "1001", "name": "Encrypted File", "version": 5},
        {"id": "1002", "is_parent": True, "name": "RFC1918 Profile", "version": 4},
    ],
    "data_patterns": [{"id": "0123456789abcdef01234567", "name": "Encrypted File Pattern", "high_confidence_frequency": 1}],
    "peripheral_info": {},
    "policy": {"policy_type": "network"},
    "device_info": {"ip": "10.0.0.1", "loggedin_users": [], "serial_number": "000000000000"},
    "endpoint_os_info": {},
    "user_id": "user@example.com",
    "exception_rule_results": [],
    "user_email": "user@example.com",
    "user_name": "Test User",
    "user_location": "HQ",
    "user_department": "Finance",
    "user_manager": "CN=Test Manager,DC=example,DC=com",
}


@pytest.fixture
def details_client(mocker):
    from CommonServerPython import ScheduledCommand

    mocker.patch.object(ScheduledCommand, "raise_error_if_not_supported")
    return Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)


def test_get_incident_details_ready(requests_mock, details_client):
    """
    Given:
        - The per-incident endpoint returns a READY response with one row.
    When:
        - Running pan-dlp-get-incident-details.
    Then:
        - The full row is returned under DLP.Incident keyed on id.
        - The human-readable table holds the main fields, with the data profile names comma-joined.
    """
    from Palo_Alto_Networks_Enterprise_DLP import get_incident_details_command

    response = {
        "status": "READY",
        "status_description": "Query results are ready.",
        "total_rows": 1,
        "rows": [INCIDENT_DETAILS_ROW],
    }
    requests_mock.get(INCIDENT_DETAILS_URL, json=response)

    result = get_incident_details_command({"incident_id": INCIDENT_ID}, details_client)

    assert requests_mock.last_request.url == INCIDENT_DETAILS_URL
    assert result.outputs_prefix == "DLP.Incident"
    assert result.outputs_key_field == "id"
    assert result.outputs == INCIDENT_DETAILS_ROW
    assert result.raw_response == response
    assert result.scheduled_command is None
    assert f"DLP Incident {INCIDENT_ID}" in result.readable_output
    assert "Encrypted File, RFC1918 Profile" in result.readable_output
    assert "10.0.0.2" in result.readable_output


def test_get_incident_details_uses_custom_server_host(requests_mock, mocker):
    """
    Given:
        - A Server URL with a custom host and path.
    When:
        - Running pan-dlp-get-incident-details.
    Then:
        - The request goes to /v4/api/incidents/{id} on the configured host.
    """
    from CommonServerPython import ScheduledCommand
    from Palo_Alto_Networks_Enterprise_DLP import get_incident_details_command

    mocker.patch.object(ScheduledCommand, "raise_error_if_not_supported")
    client = Client("https://dlp.customer.example/custom/v1/", AUTH_URL, CREDENTIALS, True, False)
    url = f"https://dlp.customer.example/v4/api/incidents/{INCIDENT_ID}"
    requests_mock.get(url, json={"status": "READY", "rows": [INCIDENT_DETAILS_ROW]})

    get_incident_details_command({"incident_id": INCIDENT_ID}, client)

    assert requests_mock.last_request.url == url


@pytest.mark.parametrize(
    "status_code, response",
    [
        (200, {"status": "READY", "status_description": "Query results are ready.", "total_rows": 0, "rows": []}),
        (400, {}),
        (404, {}),
    ],
)
def test_get_incident_details_not_found(requests_mock, details_client, status_code, response):
    """
    Given:
        - The per-incident endpoint returns READY with no rows, or HTTP 400.
    When:
        - Running pan-dlp-get-incident-details.
    Then:
        - A "not found" error is raised.
    """
    from Palo_Alto_Networks_Enterprise_DLP import get_incident_details_command

    requests_mock.get(INCIDENT_DETAILS_URL, status_code=status_code, json=response)
    requests_mock.post(f"{DLP_URL}public/oauth/refreshToken", json={"access_token": "abc"})

    with pytest.raises(DemistoException, match=f"Incident {INCIDENT_ID} was not found."):
        get_incident_details_command({"incident_id": INCIDENT_ID}, details_client)


def test_get_incident_details_server_error(requests_mock, details_client):
    """
    Given:
        - The per-incident endpoint returns HTTP 500.
    When:
        - Running pan-dlp-get-incident-details.
    Then:
        - An error with the status code and the API error message is raised.
    """
    from Palo_Alto_Networks_Enterprise_DLP import get_incident_details_command

    requests_mock.get(INCIDENT_DETAILS_URL, status_code=500, json={"error": "Internal error"})

    with pytest.raises(DemistoException, match="got status code 500. Internal error"):
        get_incident_details_command({"incident_id": INCIDENT_ID}, details_client)


def test_get_incident_details_pending_schedules_next_poll(requests_mock, details_client):
    """
    Given:
        - The per-incident endpoint returns PENDING with no rows, and polling is enabled.
    When:
        - Running pan-dlp-get-incident-details.
    Then:
        - A scheduled command is returned to poll again, with the same incident ID.
    """
    from Palo_Alto_Networks_Enterprise_DLP import get_incident_details_command

    requests_mock.get(INCIDENT_DETAILS_URL, json={"status": "PENDING", "rows": []})

    result = get_incident_details_command({"incident_id": INCIDENT_ID, "polling": "true"}, details_client)

    assert result.scheduled_command is not None
    assert result.scheduled_command._args["incident_id"] == INCIDENT_ID
    assert result.scheduled_command._args["hide_polling_output"] is True
    assert result.outputs is None


def test_get_incident_details_pending_without_polling(requests_mock, details_client):
    """
    Given:
        - The per-incident endpoint returns PENDING with no rows, and polling is disabled.
    When:
        - Running pan-dlp-get-incident-details.
    Then:
        - A "not ready yet" error is raised instead of scheduling a poll.
    """
    from Palo_Alto_Networks_Enterprise_DLP import get_incident_details_command

    requests_mock.get(INCIDENT_DETAILS_URL, json={"status": "PENDING", "rows": []})

    with pytest.raises(DemistoException, match=f"Incident {INCIDENT_ID} details are not ready yet. Retry the command."):
        get_incident_details_command({"incident_id": INCIDENT_ID, "polling": "false"}, details_client)


def test_get_incident_details_via_main(requests_mock, mocker):
    """
    Given:
        - The pan-dlp-get-incident-details command is called.
    When:
        - Running main.
    Then:
        - The command is dispatched and the incident is returned to the War Room.
    """
    from CommonServerPython import ScheduledCommand

    mocker.patch.object(ScheduledCommand, "raise_error_if_not_supported")
    requests_mock.get(INCIDENT_DETAILS_URL, json={"status": "READY", "rows": [INCIDENT_DETAILS_ROW]})
    mocker.patch.object(demisto, "command", return_value="pan-dlp-get-incident-details")
    mocker.patch.object(demisto, "args", return_value={"incident_id": INCIDENT_ID})
    mocker.patch.object(demisto, "params", return_value={"credentials": CREDENTIALS})
    mocker.patch.object(demisto, "results")

    main()

    results = demisto.results.call_args_list[0][0]
    assert results[0]["EntryContext"]["DLP.Incident(val.id && val.id == obj.id)"] == INCIDENT_DETAILS_ROW


def test_get_incident_details_pending_polls_by_default(requests_mock, details_client):
    """
    Given:
        - The per-incident endpoint returns PENDING with no rows, and the polling argument is not passed.
    When:
        - Running pan-dlp-get-incident-details.
    Then:
        - The command polls, since polling defaults to true.
    """
    from Palo_Alto_Networks_Enterprise_DLP import get_incident_details_command

    requests_mock.get(INCIDENT_DETAILS_URL, json={"status": "PENDING", "rows": []})

    result = get_incident_details_command({"incident_id": INCIDENT_ID}, details_client)

    assert result.scheduled_command is not None


@pytest.mark.parametrize(
    "status_code, response, expected_error",
    [
        (200, {"status": "FAILED", "status_description": "Query failed."}, "got query status FAILED. Query failed."),
        (204, None, "got query status None. Could not determine the error reason."),
    ],
)
def test_get_incident_details_unexpected_status(requests_mock, details_client, status_code, response, expected_error):
    """
    Given:
        - The per-incident endpoint returns no rows with a status other than READY or PENDING, or an empty body.
    When:
        - Running pan-dlp-get-incident-details.
    Then:
        - An error with the query status is raised, not a "not found" error.
    """
    from Palo_Alto_Networks_Enterprise_DLP import get_incident_details_command

    if response is None:
        requests_mock.get(INCIDENT_DETAILS_URL, status_code=status_code)
    else:
        requests_mock.get(INCIDENT_DETAILS_URL, status_code=status_code, json=response)

    with pytest.raises(DemistoException, match=expected_error):
        get_incident_details_command({"incident_id": INCIDENT_ID}, details_client)


def test_get_incident_details_polling_interval_and_timeout(requests_mock, mocker):
    """
    Given:
        - Custom interval_in_seconds and timeout_in_seconds arguments.
    When:
        - Running pan-dlp-get-incident-details and the incident details are PENDING.
    Then:
        - The scheduled command uses the configured interval and timeout.
    """
    import importlib

    from CommonServerPython import ScheduledCommand

    dlp_module = importlib.import_module("Palo_Alto_Networks_Enterprise_DLP")

    mocker.patch.object(ScheduledCommand, "raise_error_if_not_supported")
    requests_mock.get(INCIDENT_DETAILS_URL, json={"status": "PENDING", "rows": []})
    args = {"incident_id": INCIDENT_ID, "interval_in_seconds": "45", "timeout_in_seconds": "900"}
    # The polling decorator reads the interval and timeout when the module is loaded, as it is on every run.
    args_mock = mocker.patch.object(demisto, "args", return_value=args)
    try:
        dlp_module = importlib.reload(dlp_module)
        client = dlp_module.Client(DLP_URL, AUTH_URL, CREDENTIALS, True, False)

        result = dlp_module.get_incident_details_command(dict(args), client)

        assert result.scheduled_command._next_run == "45"
        assert result.scheduled_command._timeout == "900"
    finally:
        args_mock.return_value = {}
        importlib.reload(dlp_module)
