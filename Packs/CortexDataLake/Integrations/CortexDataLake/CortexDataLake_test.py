import base64
import pytest
import json
import re
import requests
from datetime import datetime, timedelta
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlsplit

from pytest_mock import MockerFixture
from CommonServerPython import parse_date_range, DemistoException, urljoin
from CortexDataLake import (
    AUTH_MODE_OPROXY,
    AUTH_MODE_SCM,
    FIRST_FAILURE_TIME_CONST,
    LAST_FAILURE_TIME_CONST,
    LEGACY_COMMERCIAL_TOKEN_URL,
    IS_FEDRAMP_CONST,
    LEGACY_FEDRAMP_TOKEN_URL,
    MIGRATED_SLS_URL_BY_ORIGINAL_URL,
    SCM_GATEWAY_FEDERAL_URL,
    SCM_GATEWAY_URL,
)

SLS_TEST_API_URL = "https://api.test.paloaltonetworks.com"

HUMAN_READABLE_TIME_FROM_EPOCH_TIME_TEST_CASES = [
    (1582210145000000, False, "2020-02-20T14:49:05"),
    (1582210145000000, True, "2020-02-20T14:49:05Z"),
]

QUERY_TIMESTAMPS_TEST_CASES = [
    (
        {"start_time": "2018-04-26 00:00:00", "end_time": "2020-04-26 00:00:00"},
        ("2018-04-26 00:00:00", "2020-04-26 00:00:00"),
        "Only start time and end time",
    ),
    ({"time_range": "1 days"}, "1 days", "Only time range"),
    (
        {"start_time": "2018-04-26 00:00:00", "end_time": "2020-04-26 00:00:00", "time_range": "1 days"},
        "1 days",
        "Both start/end time and time range",
    ),
]


def load_test_data(json_path):
    with open(json_path) as f:
        return json.load(f)


@pytest.mark.parametrize("epoch_time, utc_time, expected_response", HUMAN_READABLE_TIME_FROM_EPOCH_TIME_TEST_CASES)
def test_human_readable_time_from_epoch_time(epoch_time, utc_time, expected_response):
    from CortexDataLake import human_readable_time_from_epoch_time

    assert human_readable_time_from_epoch_time(epoch_time, utc_time=utc_time) == expected_response


@pytest.mark.parametrize("args, expected_response, test_case", QUERY_TIMESTAMPS_TEST_CASES)
def test_query_timestamp(args, expected_response, test_case):
    from CortexDataLake import query_timestamp

    if expected_response == "1 days":
        expected_start, expected_end = parse_date_range(expected_response)
        expected_start = expected_start.replace(microsecond=0)
        expected_end = expected_end.replace(microsecond=0)
        generated_start, generated_end = query_timestamp(args)
        generated_start = generated_start
        generated_end = generated_end
        assert (generated_start, generated_end) == (expected_start, expected_end), f"Failed: {test_case}"
    else:
        generated_start, generated_end = query_timestamp(args)
        assert (str(generated_start), str(generated_end)) == expected_response, f"Failed: {test_case}"


def test_parse_tree_by_root_to_leaf_paths():
    from CortexDataLake import parse_tree_by_root_to_leaf_paths

    root = "a"
    body = {"b": 2, "c": 3, "d": {"e": 5, "f": 6, "g": {"h": 8, "i": 9}}}
    expected_output = {"a.b": 2, "a.c": 3, "a.d.e": 5, "a.d.f": 6, "a.d.g.h": 8, "a.d.g.i": 9}
    assert expected_output == parse_tree_by_root_to_leaf_paths(root, body)


def test_build_where_clause():
    from CortexDataLake import build_where_clause

    test_cases = [
        ({"query": "Test"}, "Test"),
        ({"rule": "rule"}, '(rule_matched = "rule")'),
        ({"rule": "rule,another_rule"}, '(rule_matched = "rule" OR rule_matched = "another_rule")'),
        ({"rule": "rule", "from_zone": "UTC"}, '(rule_matched = "rule") AND (from_zone = "UTC")'),
        (
            {
                "source_ip": "ip1,ip2",
                "dest_ip": "ip3,ip4",
                "rule_matched": "rule1",
                "from_zone": "UTC,UTC2",
                "dest_port": "555,666",
                "action": "allow,unknown",
                "file_sha_256": "hash1,hash2",
                "file_name": "name1,name2",
            },
            '(source_ip.value = "ip1" OR source_ip.value = "ip2") '
            'AND (dest_ip.value = "ip3" OR dest_ip.value = "ip4") '
            'AND (rule_matched = "rule1") '
            'AND (from_zone = "UTC" OR from_zone = "UTC2") '
            'AND (action.value = "allow" OR action.value = "unknown") '
            'AND (file_sha_256 = "hash1" OR file_sha_256 = "hash2") '
            'AND (file_name = "name1" OR file_name = "name2") '
            "AND (dest_port = 555 OR dest_port = 666)",
        ),
        ({"source_ip": "ip1", "non_relevant_arg": "value"}, '(source_ip.value = "ip1")'),
    ]
    for args, expected_result in test_cases:
        assert build_where_clause(args) == expected_result


def test_build_where_clause_ip_port():
    from CortexDataLake import build_where_clause

    test_cases = [
        ({"query": "Test"}, "Test"),
        (
            {"ip": "ip1,ip2", "port": "555,888"},
            '(source_ip.value = "ip1" OR dest_ip.value = "ip1" OR '
            'source_ip.value = "ip2" OR dest_ip.value = "ip2") '
            "AND (source_port = 555 OR dest_port = 555 OR source_port = 888 OR dest_port = 888)",
        ),
        ({"source_ip": "ip1", "non_relevant_arg": "value"}, '(source_ip.value = "ip1")'),
    ]
    for args, expected_result in test_cases:
        assert build_where_clause(args) == expected_result


def test_prepare_fetch_incidents_query():
    from CortexDataLake import prepare_fetch_incidents_query

    timestamp = "2020-02-20T16:49:05"
    firewall_subtype = ["attack", "url"]
    fetch_fields = "*"
    firewall_severity = ["Critical", "High"]
    table_name = "firewall.threat"
    fetch_limit = 10
    expected_response = (
        "SELECT * FROM `firewall.threat` WHERE "
        'time_generated Between TIMESTAMP("2020-02-20T16:49:05") '
        "AND CURRENT_TIMESTAMP AND"
        ' (sub_type.value = "attack" OR sub_type.value = "url") AND'
        ' (vendor_severity.value = "Critical" OR vendor_severity.value = "High") '
        "ORDER BY time_generated ASC "
        "LIMIT 10"
    )
    assert expected_response == prepare_fetch_incidents_query(
        timestamp, firewall_severity, table_name, firewall_subtype, fetch_fields, fetch_limit
    )

    # Assert that an exception is raised in case the fetch filter_query and fetch subtype/severity are given:
    filter_query = "dest_port = 54321 AND session_id = 97425"
    try:
        prepare_fetch_incidents_query(
            timestamp, firewall_severity, table_name, firewall_subtype, fetch_fields, fetch_limit, filter_query
        )
    except DemistoException as e:
        assert "Fetch Filter parameter cannot be used with Subtype/Severity parameters" in str(e)

    # Given the fetch filter_query and no fetch subtype/severity filters, assert the returned response is as expected:
    firewall_severity = []
    firewall_subtype = []
    expected_response = (
        "SELECT * FROM `firewall.threat` WHERE "
        'time_generated Between TIMESTAMP("2020-02-20T16:49:05") '
        "AND CURRENT_TIMESTAMP AND"
        " dest_port = 54321 AND session_id = 97425 "
        "ORDER BY time_generated ASC "
        "LIMIT 10"
    )
    assert expected_response == prepare_fetch_incidents_query(
        timestamp, firewall_severity, table_name, firewall_subtype, fetch_fields, fetch_limit, filter_query
    )


MILLISECONDS_HUMAN_READABLE_TIME_FROM_EPOCH_TIME_TEST_CASES = [
    (1582017903000000, "2020-02-18T09:25:03.001Z"),
    (1582027208002000, "2020-02-18T12:00:08.003Z"),
]


@pytest.mark.parametrize("epoch_time, expected_response", MILLISECONDS_HUMAN_READABLE_TIME_FROM_EPOCH_TIME_TEST_CASES)
def test_epoch_to_timestamp_and_add_milli(epoch_time, expected_response):
    from CortexDataLake import epoch_to_timestamp_and_add_milli

    assert epoch_to_timestamp_and_add_milli(epoch_time) == expected_response


def test_get_table_name():
    from CortexDataLake import get_table_name

    query = 'SELECT pcap FROM `firewall.threat` WHERE is_packet_capture = true  AND severity = "Critical" LIMIT 10'
    assert get_table_name(query) == "firewall.threat"
    query = "Wrongly formmated query"
    assert get_table_name(query) == "Unrecognized table name"


def test_query_logs_command_transform_results_1():
    """
    Given:
        - a list of CDL query results
    When
        - running query_logs_command function
    Then
        - if transform_results is not specified, CDL query results are mapped into the CDL common context (test 1)
        - if transform_results is set to false, CDL query results are returned unaltered (test 2)
    """
    from CortexDataLake import query_logs_command

    cdl_records = load_test_data("./test_data/test_query_logs_command_transform_results_original.json")
    cdl_records_xform = load_test_data("./test_data/test_query_logs_command_transform_results_xformed.json")

    class MockClient:
        def query_loggings(self, query, page_number=None, page_size=None):
            return cdl_records, []

    # test 1, with no transform_results options, should transform to common context
    results_xform = query_logs_command({"limit": "1", "query": "SELECT * FROM `firewall.traffic`"}, MockClient()).to_context()[
        "EntryContext"
    ]
    assert results_xform == {"CDL.Logging": cdl_records_xform}

    # test 2, with transform_results options, should transform to common context
    results_noxform = query_logs_command(
        {"limit": "1", "query": "SELECT * FROM `firewall.traffic`", "transform_results": "false"}, MockClient()
    ).to_context()["EntryContext"]
    assert results_noxform == {"CDL.Logging": cdl_records}


def test_query_logs_sls_command_transform_results_1():
    """
    Given:
        - a list of SLS query results
    When
        - running query_logs_sls_command function
    Then
        - if transform_results is not specified, SLS query results are mapped into the SLS common context (test 1)
        - if transform_results is set to false, SLS query results are returned unaltered (test 2)
    """
    from CortexDataLake import query_logs_sls_command

    cdl_records = load_test_data("./test_data/test_query_logs_sls_command_transform_results_original.json")
    cdl_records_xform = load_test_data("./test_data/test_query_logs_sls_command_transform_results_xformed.json")

    class MockClient:
        def query_loggings(self, query, page_number=None, page_size=None):
            return cdl_records, []

    # test 1, with no transform_results options, should transform to common context
    results_xform = query_logs_sls_command(
        {"limit": "1", "query": "SELECT * FROM `firewall.traffic`"}, MockClient()
    ).to_context()["EntryContext"]
    assert results_xform == {"SLS.Logging": cdl_records_xform}

    # test 2, with transform_results options, should transform to common context
    results_noxform = query_logs_sls_command(
        {"limit": "1", "query": "SELECT * FROM `firewall.traffic`", "transform_results": "false"}, MockClient()
    ).to_context()["EntryContext"]
    assert results_noxform == {"SLS.Logging": cdl_records}


def test_query_logs_command_transform_sysmtem_logs():
    """
    Given:
        - a list of CDL query results from the log.system table.
    When
        - running query_logs_command function
    Then
        - the CDL query results from the log.system table should be transformed to the system log context format.
    """
    from CortexDataLake import query_logs_command

    cdl_records = load_test_data("./test_data/test_query_logs_command_transform_results_system_logs.json")
    cdl_records_xform = load_test_data("./test_data/test_query_logs_command_transform_results_system_logs_xformed.json")

    class MockClient:
        def query_loggings(self, query, page_number=None, page_size=None):
            return cdl_records, []

    results_xform = query_logs_command({"limit": "1", "query": "SELECT * FROM `log.system`"}, MockClient()).to_context()[
        "EntryContext"
    ]

    assert results_xform == {"CDL.Logging": cdl_records_xform}


def test_query_logs_sls_command_transform_sysmtem_logs():
    """
    Given:
        - a list of SLS query results from the log.system table.
    When
        - running query_logs_sls_command function
    Then
        - the SLS query results from the log.system table should be transformed to the system log context format.
    """
    from CortexDataLake import query_logs_sls_command

    cdl_records = load_test_data("./test_data/test_query_logs_sls_command_transform_results_system_logs.json")
    cdl_records_xform = load_test_data("./test_data/test_query_logs_sls_command_transform_results_system_logs_xformed.json")

    class MockClient:
        def query_loggings(self, query, page_number=None, page_size=None):
            return cdl_records, []

    results_xform = query_logs_sls_command({"limit": "1", "query": "SELECT * FROM `log.system`"}, MockClient()).to_context()[
        "EntryContext"
    ]

    assert results_xform == {"SLS.Logging": cdl_records_xform}


def test_query_gp_logs_command():
    """
    Given:
        - a list of CDL query results from the firewall.globalprotect table.
    When
        - running query_gp_logs_command function
    Then
        - the CDL query results from the firewall.globalprotect table should be transformed to the GP log context format.
    """
    from CortexDataLake import query_gp_logs_command

    cdl_records = load_test_data("./test_data/test_query_logs_command_transform_results_gp_logs.json")
    cdl_records_xform = load_test_data("./test_data/test_query_logs_command_transform_results_gp_logs_xformed.json")

    class MockClient:
        def query_loggings(self, query, page_number=None, page_size=None):
            return cdl_records, []

    results_xform = query_gp_logs_command({"limit": "1", "start_time": "1970-01-01 00:00:00"}, MockClient()).to_context()[
        "EntryContext"
    ]

    assert results_xform == {"CDL.Logging.GlobalProtect": cdl_records_xform}


def test_query_gp_logs_sls_command():
    """
    Given:
        - a list of SLS query results from the firewall.globalprotect table.
    When
        - running query_gp_logs_sls_command function
    Then
        - the SLS query results from the firewall.globalprotect table should be transformed to the GP log context format.
    """
    from CortexDataLake import query_gp_logs_sls_command

    cdl_records = load_test_data("./test_data/test_query_logs_sls_command_transform_results_gp_logs.json")
    cdl_records_xform = load_test_data("./test_data/test_query_logs_sls_command_transform_results_gp_logs_xformed.json")

    class MockClient:
        def query_loggings(self, query, page_number=None, page_size=None):
            return cdl_records, []

    results_xform = query_gp_logs_sls_command({"limit": "1", "start_time": "1970-01-01 00:00:00"}, MockClient()).to_context()[
        "EntryContext"
    ]

    assert results_xform == {"SLS.Logging.GlobalProtect": cdl_records_xform}


class TestPagination:
    """
    A class to test the pagination mechanism in the Cortex Data Lake integration
    """

    args = {"page_size": "10", "page": "2", "limit": "10", "fields": "all", "start_time": "1970-01-01 00:00:00"}

    class MockClient:
        def query_loggings(self, query, page_number=None, page_size=None):
            assert "LIMIT" not in query
            assert page_number is not None
            return [], []

    @pytest.mark.parametrize(
        "command_function",
        [
            "query_logs_command",
            "get_critical_logs_command",
            "get_social_applications_command",
            "search_by_file_hash_command",
            "query_threat_logs_command",
            "query_url_logs_command",
            "query_file_data_command",
            "query_gp_logs_command",
        ],
    )
    def test_command_pagination(self, command_function):
        """
        Given:
            - A query to fetch data from the Cortex Data Lake
            - A page size of 10
            - A page number of 2
        When
            - Running any command function that involves pagination
        Then
            - Validate that the query is built correctly without the LIMIT value, and the page number is set
        """
        command = getattr(__import__("CortexDataLake"), command_function)
        command(self.args, self.MockClient())

    def test_build_query(self):
        """
        Given:
            - A query to fetch data from the Cortex Data Lake
            - A page size of 10
            - A page number of 2
        When
            - Building the query to fetch data from the Cortex Data Lake
        Then
            - Validate that the query is built correctly without the LIMIT value
        """
        from CortexDataLake import build_query

        fields, query = build_query(self.args, "firewall.traffic")
        assert "LIMIT" not in query


class TestBackoffStrategy:
    """A class to test the backoff strategy mechanism"""

    @pytest.mark.parametrize(
        "integration_context, exception",
        [
            (
                {
                    FIRST_FAILURE_TIME_CONST: (datetime.utcnow() - timedelta(minutes=30)).isoformat(),
                    LAST_FAILURE_TIME_CONST: datetime.utcnow().isoformat(),
                },
                True,
            ),
            (
                {
                    FIRST_FAILURE_TIME_CONST: (datetime.utcnow() - timedelta(hours=3)).isoformat(),
                    LAST_FAILURE_TIME_CONST: (datetime.utcnow() - timedelta(minutes=3)).isoformat(),
                },
                True,
            ),
            (
                {
                    FIRST_FAILURE_TIME_CONST: (datetime.utcnow() - timedelta(hours=48)).isoformat(),
                    LAST_FAILURE_TIME_CONST: (datetime.utcnow() - timedelta(minutes=30)).isoformat(),
                },
                True,
            ),
            (
                {
                    FIRST_FAILURE_TIME_CONST: (datetime.utcnow() - timedelta(minutes=30)).isoformat(),
                    LAST_FAILURE_TIME_CONST: (datetime.utcnow() - timedelta(minutes=1)).isoformat(),
                },
                False,
            ),
            (
                {
                    FIRST_FAILURE_TIME_CONST: (datetime.utcnow() - timedelta(hours=3)).isoformat(),
                    LAST_FAILURE_TIME_CONST: (datetime.utcnow() - timedelta(minutes=10)).isoformat(),
                },
                False,
            ),
            (
                {
                    FIRST_FAILURE_TIME_CONST: (datetime.utcnow() - timedelta(hours=48)).isoformat(),
                    LAST_FAILURE_TIME_CONST: (datetime.utcnow() - timedelta(minutes=60)).isoformat(),
                },
                False,
            ),
            ({}, False),
        ],
    )
    def test_backoff_strategy(self, integration_context, exception):
        """
        Given:
            - An integration context that represents a try to fetch in the 1st hour & 1st minute window
            - An integration context that represents a try to fetch in the first 48 hours & 10 minutes window
            - An integration context that represents a try to fetch after 48 hours & 60 minutes window
            - An integration context that represents a try to fetch in the 1st hour & after 1st minute window
            - An integration context that represents a try to fetch in the first 48 hours & after 10 minutes window
            - An integration context that represents a try to fetch after 48 hours & after 60 minutes window
            - An integration context that represents the first time the integration has failed to fetch the access token
        When
            - Checking whether to allow access token fetching or failing the integration
        Then
            - Validate that a DemistoException is being raised
            - Validate that a DemistoException is being raised
            - Validate that a DemistoException is being raised
            - Validate that no DemistoException is being raised
            - Validate that no DemistoException is being raised
            - Validate that no DemistoException is being raised
            - Validate that no DemistoException is being raised
        """
        from CortexDataLake import Client

        if exception:
            with pytest.raises(DemistoException):
                Client._backoff_strategy(integration_context)
        else:
            Client._backoff_strategy(integration_context)

    @pytest.mark.parametrize(
        "integration_context",
        [
            ({}),
            (
                {
                    FIRST_FAILURE_TIME_CONST: datetime(2020, 12, 10, 11, 27, 55, 764401).isoformat(),
                    LAST_FAILURE_TIME_CONST: (datetime(2020, 12, 10, 11, 27, 55, 764401) + timedelta(minutes=1)).isoformat(),
                }
            ),
        ],
    )
    def test_cache_failure_times(self, integration_context):
        """
        Given:
            - An empty integration context
            - An integration context with first failure data & last failure data
        When
            - Caching the failure times in the integration context
        Then
            - Validate that both first failure data & last failure data are in the integration context and have the
            same data
            - Validate that both first failure data & last failure data are in the integration context and have
            different data

        """
        from CortexDataLake import Client

        updated_ic = Client._cache_failure_times(integration_context.copy())
        assert FIRST_FAILURE_TIME_CONST in updated_ic
        assert LAST_FAILURE_TIME_CONST in updated_ic
        if integration_context:
            assert updated_ic[LAST_FAILURE_TIME_CONST] != updated_ic[FIRST_FAILURE_TIME_CONST]
        else:
            assert updated_ic[LAST_FAILURE_TIME_CONST] == updated_ic[FIRST_FAILURE_TIME_CONST]

    @pytest.mark.parametrize(
        "exc, res", [("Error in API call [400] - $REASON", True), ("Error in API call [403] - $REASON", False)]
    )
    def test_is_bad_request_error(self, exc, res):
        """
        Given:
            - An exception message of status 400
            - An exception message of status 403
        When
            - Checking if the exception message is of status code 400
        Then
            - Validate that there's a match with the BAD_REQUEST_REGEX regex
            - Validate that there's no match with the BAD_REQUEST_REGEX regex
        """
        from CortexDataLake import BAD_REQUEST_REGEX

        ans = re.match(BAD_REQUEST_REGEX, exc)
        if res:
            assert ans is not None
        else:
            assert ans is None


@pytest.mark.parametrize(
    "configured_reg_id_url, auth_mode, mock_is_fedramp_return_value, expected_result",
    [
        pytest.param(
            "test_id_std",
            AUTH_MODE_OPROXY,
            False,
            (LEGACY_COMMERCIAL_TOKEN_URL, "test_id_std"),
            id="oproxy auth mode, standard tenant, no URL in registration ID - legacy commercial URL",
        ),
        pytest.param(
            "test_id_fr",
            AUTH_MODE_OPROXY,
            True,
            (LEGACY_FEDRAMP_TOKEN_URL, "test_id_fr"),
            id="oproxy auth mode, FedRAMP tenant, no URL in registration ID - legacy FedRAMP URL",
        ),
        pytest.param(
            "test_id_scm_std",
            AUTH_MODE_SCM,
            False,
            (SCM_GATEWAY_URL, "test_id_scm_std"),
            id="SCM auth mode, standard tenant, no URL in registration ID - SCM gateway URL",
        ),
        pytest.param(
            "test_id_scm_fr",
            AUTH_MODE_SCM,
            True,
            (SCM_GATEWAY_FEDERAL_URL, "test_id_scm_fr"),
            id="SCM auth mode, FedRAMP tenant, no URL in registration ID - SCM federal gateway URL",
        ),
        pytest.param(
            "test_id_custom@https://custom.test.com/api",
            AUTH_MODE_OPROXY,
            True,
            ("https://custom.test.com/api", "test_id_custom"),
            id="oproxy auth mode, URL in registration ID - configured URL overrides inference",
        ),
        pytest.param(
            "test_id_custom_scm@https://custom.test.com/api",
            AUTH_MODE_SCM,
            False,
            ("https://custom.test.com/api", "test_id_custom_scm"),
            id="SCM auth mode, URL in registration ID - configured URL overrides inference",
        ),
    ],
)
def test_extract_client_args(
    mocker: MockerFixture,
    configured_reg_id_url: str,
    auth_mode: str,
    mock_is_fedramp_return_value: bool,
    expected_result: tuple,
):
    """
    Given:
        - Configured "Registration ID" param value and the authentication mode in use.
    When:
        - Calling `extract_client_args`.
    Then:
        - Assert returned token retrieval URL and registration ID are as expected.
    """
    from CortexDataLake import extract_client_args

    mocker.patch("CortexDataLake.is_fedramp_tenant", return_value=mock_is_fedramp_return_value)
    result = extract_client_args(configured_reg_id_url, auth_mode)
    assert result == expected_result


@pytest.mark.parametrize(
    "configured_reg_id_url, auth_mode, mock_is_fedramp_return_value, expected_result",
    [
        pytest.param(
            "test_id_fr",
            AUTH_MODE_OPROXY,
            True,
            (LEGACY_COMMERCIAL_TOKEN_URL, "test_id_fr"),
            id="oproxy auth mode, FedRAMP tenant - legacy commercial URL",
        ),
        pytest.param(
            "test_id_scm_fr",
            AUTH_MODE_SCM,
            True,
            (SCM_GATEWAY_URL, "test_id_scm_fr"),
            id="SCM auth mode, FedRAMP tenant - SCM commercial gateway URL",
        ),
        pytest.param(
            "test_id_scm_std",
            AUTH_MODE_SCM,
            False,
            (SCM_GATEWAY_URL, "test_id_scm_std"),
            id="SCM auth mode, standard tenant - no effect, SCM commercial gateway URL",
        ),
        pytest.param(
            "test_id_custom@https://custom.test.com/api",
            AUTH_MODE_SCM,
            True,
            ("https://custom.test.com/api", "test_id_custom"),
            id="SCM auth mode, URL in registration ID - configured URL takes precedence",
        ),
    ],
)
def test_extract_client_args_use_commercial_gateway(
    mocker: MockerFixture,
    configured_reg_id_url: str,
    auth_mode: str,
    mock_is_fedramp_return_value: bool,
    expected_result: tuple,
):
    """
    Given:
        - Configured "Registration ID" param value, the authentication mode in use, and "Use commercial gateway" enabled.
    When:
        - Calling `extract_client_args`.
    Then:
        - Assert the commercial token retrieval URL is used, unless a URL is configured in the "Registration ID".
    """
    from CortexDataLake import extract_client_args

    mocker.patch("CortexDataLake.is_fedramp_tenant", return_value=mock_is_fedramp_return_value)
    result = extract_client_args(configured_reg_id_url, auth_mode, use_commercial_gateway=True)
    assert result == expected_result


@pytest.mark.parametrize(
    "license_field_url, integration_context, expected_is_fedramp",
    [
        pytest.param(
            "https://tenant1.paloaltonetworks.com",
            {IS_FEDRAMP_CONST: False},
            False,
            id="Standard tenant with 'https' scheme and integration context",
        ),
        pytest.param(
            "https://tenant1.paloaltonetworks.com",
            {},
            False,
            id="Standard tenant with 'https' scheme and no integration context",
        ),
        pytest.param(
            "tenant2.paloaltonetworks.com",
            {},
            False,
            id="Standard tenant without 'https' scheme and no integration context",
        ),
        pytest.param(
            "https://fr-tenant1.federal.paloaltonetworks.com",
            {IS_FEDRAMP_CONST: True},
            True,
            id="FedRAMP tenant with 'https' scheme and integration context",
        ),
        pytest.param(
            "https://fr-tenant1.federal.paloaltonetworks.com",
            {},
            True,
            id="FedRAMP tenant with 'https' scheme and no integration context",
        ),
        pytest.param(
            "fr-tenant2.federal.paloaltonetworks.com",
            {},
            True,
            id="FedRAMP tenant without 'https' scheme and no integration context",
        ),
    ],
)
def test_is_fedramp_tenant(
    mocker: MockerFixture,
    integration_context,
    license_field_url: str,
    expected_is_fedramp: bool,
):
    """
    Given:
        - The integration context and the domain name from `demisto.getLicenseCustomField`.
    When:
        - Calling `is_fedramp_tenant`.
    Then:
        - Assert function calls are as expected and returned FedRAMP status is correct.
    """
    from CortexDataLake import demisto, is_fedramp_tenant

    mock_get_integration_context = mocker.patch.object(demisto, "getIntegrationContext", return_value=integration_context)
    mock_set_integration_context = mocker.patch.object(demisto, "setIntegrationContext")
    mocker_get_license_custom_field = mocker.patch.object(demisto, "getLicenseCustomField", return_value=license_field_url)
    is_cached = IS_FEDRAMP_CONST in integration_context

    is_fedramp = is_fedramp_tenant()

    assert mock_get_integration_context.call_count == 1
    assert mocker_get_license_custom_field.call_count == 0 if is_cached else 1
    assert mock_set_integration_context.call_count == 0 if is_cached else 1
    assert is_fedramp == expected_is_fedramp


@pytest.mark.parametrize("original_url, migrated_url", list(MIGRATED_SLS_URL_BY_ORIGINAL_URL.items()))
def test_map_to_migrated_url_maps_listed_urls(original_url, migrated_url):
    """
    Given:
        - A pre-migration SLS URL that exists in the migration mapping table.
    When:
        - Calling map_to_migrated_url.
    Then:
        - The corresponding migrated URL is returned.
    """
    from CortexDataLake import map_to_migrated_url

    assert map_to_migrated_url(original_url) == migrated_url


@pytest.mark.parametrize(
    "unmapped_url",
    [
        "https://api.unknown.cdl.paloaltonetworks.com",
        "https://api.us1.prd.strata.logging.paloaltonetworks.com",  # already migrated
        "https://example.com",
        "api.de1.ew3.cdl.paloaltonetworks.com",  # no scheme -> not an exact match, passthrough
    ],
)
def test_map_to_migrated_url_passthrough_for_unlisted_url(unmapped_url):
    """
    Given:
        - A URL that is not present (as an exact whole URL) in the migration mapping table.
    When:
        - Calling map_to_migrated_url.
    Then:
        - The original URL is returned unchanged.
    """
    from CortexDataLake import map_to_migrated_url

    assert map_to_migrated_url(unmapped_url) == unmapped_url


def test_build_connectivity_test_query_is_time_bounded():
    """
    Given:
        - No arguments.
    When:
        - Calling build_connectivity_test_query.
    Then:
        - The query targets firewall.traffic, is bounded to the last hour by time_generated, and is limited to 1 row.
    """
    from CortexDataLake import build_connectivity_test_query

    query = build_connectivity_test_query()

    match = re.fullmatch(
        r'SELECT \* FROM `firewall\.traffic` WHERE time_generated BETWEEN TIMESTAMP\("(.+)"\) AND CURRENT_TIMESTAMP LIMIT 1',
        query,
    )
    assert match
    start_time = datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S")
    expected_start, _ = parse_date_range("1 hour")
    assert abs(expected_start - start_time) < timedelta(minutes=1)


def test_is_url_reachable_uses_connectivity_test_query(mocker):
    """
    Given:
        - A candidate URL whose query job creation responds successfully.
    When:
        - Calling Client._is_url_reachable.
    Then:
        - The probe query is the time-bounded connectivity test query, sent to the candidate URL with the given token.
    """
    from CortexDataLake import Client

    mocker.patch("CortexDataLake.build_connectivity_test_query", return_value="BOUNDED QUERY")
    client = mocker.Mock(spec=Client)
    client.create_query_job = mocker.Mock(return_value={"jobId": "job-1"})

    url = "https://api.us.cdl.paloaltonetworks.com"
    assert Client._is_url_reachable(client, url, "test-token") is True
    client.create_query_job.assert_called_once_with(query="BOUNDED QUERY", url=url, access_token="test-token")


@pytest.mark.parametrize("status_code", [200, 201])
def test_is_url_reachable_returns_true_on_success_status(sls_client, requests_mock, status_code):
    """
    Given:
        - A candidate URL whose query job creation responds with a success status and a JSON body.
    When:
        - Calling Client._is_url_reachable.
    Then:
        - True is returned.
    """
    url = "https://api.de1.ew3.cdl.paloaltonetworks.com"
    create_job = requests_mock.post(f"{url}/query/v2/jobs", status_code=status_code, json={"jobId": "job-1"})

    assert sls_client._is_url_reachable(url, "test-token") is True
    assert create_job.called_once


def test_is_url_reachable_returns_false_on_non_json_success_body(sls_client, requests_mock):
    """
    Given:
        - A candidate URL that answers with a 200 and a body that is not JSON.
    When:
        - Calling Client._is_url_reachable.
    Then:
        - False is returned.
    """
    url = "https://api.de1.ew3.cdl.paloaltonetworks.com"
    create_job = requests_mock.post(f"{url}/query/v2/jobs", status_code=200, text="<html></html>")

    assert sls_client._is_url_reachable(url, "test-token") is False
    assert create_job.called_once


@pytest.mark.parametrize("status_code", [400, 403, 404, 500, 503])
def test_is_url_reachable_returns_false_on_error_status(sls_client, requests_mock, status_code):
    """
    Given:
        - A candidate URL whose query job creation responds with an error HTTP status (>= 400),
          e.g. a decommissioned host.
    When:
        - Calling Client._is_url_reachable.
    Then:
        - False is returned.
    """
    url = "https://api.de1.ew3.cdl.paloaltonetworks.com"
    create_job = requests_mock.post(f"{url}/query/v2/jobs", status_code=status_code, json={"errors": [{"message": "error"}]})

    assert sls_client._is_url_reachable(url, "test-token") is False
    assert create_job.called_once


@pytest.mark.parametrize(
    "raised_exception",
    [
        Exception("timeout"),
        ConnectionError("connection refused"),
        DemistoException("Failed to reach Strata Logging Service. Please verify connectivity."),
    ],
)
def test_is_url_reachable_returns_false_on_error(mocker, raised_exception):
    """
    Given:
        - A candidate URL whose query job creation raises an error (e.g. timeout / connection error).
    When:
        - Calling Client._is_url_reachable.
    Then:
        - False is returned.
    """
    from CortexDataLake import Client

    client = mocker.Mock(spec=Client)
    client.create_query_job = mocker.Mock(side_effect=raised_exception)

    assert Client._is_url_reachable(client, "https://api.de1.ew3.cdl.paloaltonetworks.com", "test-token") is False


def test_resolve_reachable_api_url_keeps_url_when_reachable(mocker):
    """
    Given:
        - An oproxy api_url that is reachable.
    When:
        - Calling Client._resolve_reachable_api_url.
    Then:
        - The original URL is returned unchanged, the probe is authenticated with the access token,
          and no mapping is attempted.
    """
    from CortexDataLake import Client

    client = mocker.Mock(spec=Client)
    client._is_url_reachable = mocker.Mock(return_value=True)
    mock_map = mocker.patch("CortexDataLake.map_to_migrated_url")

    original_url = "https://api.de1.ew3.cdl.paloaltonetworks.com"
    access_token = "test-token"
    result = Client._resolve_reachable_api_url(client, original_url, access_token)

    assert result == original_url
    client._is_url_reachable.assert_called_once_with(original_url, access_token)
    mock_map.assert_not_called()


def test_resolve_reachable_api_url_maps_url_when_unreachable(mocker):
    """
    Given:
        - An oproxy api_url that is unreachable (a decommissioned host) and exists in the migration table.
    When:
        - Calling Client._resolve_reachable_api_url.
    Then:
        - The migrated URL is returned so it can be persisted to the integration context.
    """
    from CortexDataLake import Client

    client = mocker.Mock(spec=Client)
    client._is_url_reachable = mocker.Mock(return_value=False)

    original_url = "https://api.de1.ew3.cdl.paloaltonetworks.com"
    migrated_url = "https://read-api.de1.prd.strata.logging.paloaltonetworks.com"

    result = Client._resolve_reachable_api_url(client, original_url, "test-token")

    assert result == migrated_url


def test_resolve_reachable_api_url_returns_unmapped_url_when_unreachable(mocker):
    """
    Given:
        - An oproxy api_url with no migration mapping that is unreachable.
    When:
        - Calling Client._resolve_reachable_api_url.
    Then:
        - The original URL is returned unchanged (map_to_migrated_url has no entry for it).
    """
    from CortexDataLake import Client

    client = mocker.Mock(spec=Client)
    client._is_url_reachable = mocker.Mock(return_value=False)

    original_url = "https://api.unknown.cdl.paloaltonetworks.com"
    result = Client._resolve_reachable_api_url(client, original_url, "test-token")

    assert result == original_url


@pytest.fixture
def sls_client(mocker: MockerFixture):
    """A Client pointed at SLS_TEST_API_URL, holding a still-valid cached access token so no authorization request is made."""
    import time

    return _build_scm_client(
        mocker,
        integration_context={
            "access_token": "test-token",
            "expires_in": int(time.time()) + 3600,
            "api_url": SLS_TEST_API_URL,
            "instance_id": "1234",
            "auth_mode": AUTH_MODE_SCM,
        },
    )


class TestQueryLoggings:
    """Tests Client.query_loggings end to end: a successful query sends the expected requests, and failures from the
    SLS Query API surface as short, human-readable DemistoExceptions (keeping low-level details in the debug log only).

    These run the real query_loggings against a mocked HTTP layer, so they cover the whole chain:
    create_query_job -> _get_job_result_pages -> _poll_job_results.
    """

    QUERY = "SELECT * FROM `firewall.traffic` limit 1"

    @pytest.fixture(autouse=True)
    def _set_instance_id(self, sls_client):
        """query_loggings prefixes table names with the instance id, which is normally set during authentication."""
        sls_client.instance_id = "1234"

    def test_sends_expected_requests_and_returns_records(self, sls_client, requests_mock):
        """
        Given:
            - A query job that is created successfully and is DONE on the first poll.
        When:
            - Calling Client.query_loggings.
        Then:
            - Both requests carry the expected headers, body and URL parameters, and the records are returned.
        """
        create_job = requests_mock.post(f"{SLS_TEST_API_URL}/query/v2/jobs", status_code=201, json={"jobId": "job-1"})
        get_results = requests_mock.get(
            f"{SLS_TEST_API_URL}/query/v2/jobResults/job-1",
            json={"state": "DONE", "page": {"result": {"data": [{"a": 1}]}}},
        )

        records, _ = sls_client.query_loggings(self.QUERY)

        assert records == [{"a": 1}]
        assert create_job.last_request.headers["Authorization"] == "Bearer test-token"
        assert create_job.last_request.json() == {
            "params": {"query": "SELECT * FROM `1234.firewall.traffic` limit 1", "language": "csql"}
        }
        assert get_results.last_request.headers["Authorization"] == "Bearer test-token"
        # Parsed from the URL because requests_mock's `qs` lower-cases the query string.
        sent_params = parse_qs(urlsplit(get_results.last_request.url).query)
        assert sent_params == {"maxWait": ["2000"], "resultFormat": ["valuesDictionary"]}

    @pytest.mark.parametrize(
        "raised_exception",
        [requests.exceptions.ConnectionError, requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout],
    )
    def test_raises_readable_error_on_transport_failure(self, sls_client, requests_mock, raised_exception):
        """
        Given:
            - A transport-level failure (connection error or timeout) when creating the query job.
        When:
            - Calling Client.query_loggings.
        Then:
            - A short, human-readable DemistoException about connectivity is raised (no raw traceback in the message).
        """
        requests_mock.post(f"{SLS_TEST_API_URL}/query/v2/jobs", exc=raised_exception)

        with pytest.raises(DemistoException) as exc_info:
            sls_client.query_loggings(self.QUERY)

        message = str(exc_info.value)
        assert "Failed to reach Strata Logging Service" in message
        assert "Traceback" not in message

    def test_raises_readable_error_on_non_json_error_body(self, sls_client, requests_mock):
        """
        Given:
            - Invalid credentials, so the API responds with a non-2xx, empty/non-JSON body when creating the query job.
        When:
            - Calling Client.query_loggings.
        Then:
            - A short, human-readable authentication DemistoException is raised, without a raw JSON-decoding message.
        """
        requests_mock.post(f"{SLS_TEST_API_URL}/query/v2/jobs", status_code=401, text="")

        with pytest.raises(DemistoException) as exc_info:
            sls_client.query_loggings(self.QUERY)

        message = str(exc_info.value)
        assert "Failed to authenticate to Strata Logging Service" in message
        assert "Expecting value" not in message

    def test_raises_server_error_message_on_http_error_with_json_body(self, sls_client, requests_mock):
        """
        Given:
            - The API rejects the query with a 403 and a JSON error body when creating the query job.
        When:
            - Calling Client.query_loggings.
        Then:
            - A DemistoException carrying the status code and the server's message is raised.
        """
        requests_mock.post(f"{SLS_TEST_API_URL}/query/v2/jobs", status_code=403, json={"errors": [{"message": "forbidden"}]})

        with pytest.raises(DemistoException, match=re.escape("[403] - forbidden")):
            sls_client.query_loggings(self.QUERY)

    def test_raises_readable_error_when_fetching_results_fails(self, sls_client, requests_mock):
        """
        Given:
            - The query job is created successfully, but fetching its results fails with a 500 and a JSON error body.
        When:
            - Calling Client.query_loggings.
        Then:
            - A DemistoException carrying the status code and the server's message is raised.
        """
        requests_mock.post(f"{SLS_TEST_API_URL}/query/v2/jobs", status_code=201, json={"jobId": "job-1"})
        requests_mock.get(
            f"{SLS_TEST_API_URL}/query/v2/jobResults/job-1",
            status_code=500,
            json={"errors": [{"message": "Internal error"}]},
        )

        with pytest.raises(DemistoException, match=re.escape("[500] - Internal error")):
            sls_client.query_loggings(self.QUERY)


def _fake_sls_response(status_code: int, body=None, json_error: bool = False) -> MagicMock:
    """Builds a stand-in for a requests.Response. With json_error=True, .json() fails the way a non-JSON body does."""
    response = MagicMock()
    response.status_code = status_code
    response.ok = status_code < 400
    if json_error:
        response.json.side_effect = ValueError("Expecting value")
    else:
        response.json.return_value = body
    return response


class TestSlsHttpRequest:
    @pytest.mark.parametrize(
        "failure",
        [
            pytest.param(DemistoException("connection broke"), id="DemistoException"),
            pytest.param(requests.exceptions.ReadTimeout("timed out"), id="ReadTimeout"),
        ],
    )
    def test_transport_failures_are_converted_to_connectivity_error(self, sls_client, mocker: MockerFixture, failure):
        """
        Given:
            - _http_request fails with a DemistoException, or with a requests ReadTimeout (which _http_request does
              not wrap).
        When:
            - Calling Client._sls_http_request.
        Then:
            - A DemistoException carrying the short connectivity message is raised.
        """
        mocker.patch.object(sls_client, "_http_request", side_effect=failure)

        with pytest.raises(DemistoException) as exc_info:
            sls_client._sls_http_request(method="GET", full_url=f"{SLS_TEST_API_URL}/x")

        assert "Failed to reach Strata Logging Service" in str(exc_info.value)

    def test_returns_json_body_on_success(self, sls_client, requests_mock):
        """
        Given:
            - The API answers with a 200 and a JSON body.
        When:
            - Calling Client._sls_http_request.
        Then:
            - The parsed body is returned.
        """
        requests_mock.get(f"{SLS_TEST_API_URL}/x", status_code=200, json={"a": 1})

        assert sls_client._sls_http_request(method="GET", full_url=f"{SLS_TEST_API_URL}/x") == {"a": 1}

    def test_raises_query_error_on_error_status(self, sls_client, requests_mock):
        """
        Given:
            - The API answers with a 500 and a JSON error body.
        When:
            - Calling Client._sls_http_request.
        Then:
            - A DemistoException carrying the status code and the server's message is raised, and not the
              connectivity message.
        """
        requests_mock.get(f"{SLS_TEST_API_URL}/x", status_code=500, json={"errors": [{"message": "Internal error"}]})

        with pytest.raises(DemistoException, match=re.escape("[500] - Internal error")):
            sls_client._sls_http_request(method="GET", full_url=f"{SLS_TEST_API_URL}/x")


class TestParseSlsResponse:
    def test_returns_body_on_success(self):
        """
        Given:
            - A 200 response with a JSON body.
        When:
            - Calling Client._parse_sls_response.
        Then:
            - The parsed body is returned.
        """
        from CortexDataLake import Client

        assert Client._parse_sls_response(_fake_sls_response(200, {"jobId": "j1"})) == {"jobId": "j1"}

    def test_non_json_body_raises_auth_error(self):
        """
        Given:
            - A response whose body is not JSON.
        When:
            - Calling Client._parse_sls_response.
        Then:
            - The short authentication error is raised, without the raw JSON-decoding message.
        """
        from CortexDataLake import Client

        with pytest.raises(DemistoException) as exc_info:
            Client._parse_sls_response(_fake_sls_response(401, json_error=True))

        assert "Failed to authenticate to Strata Logging Service" in str(exc_info.value)
        assert "Expecting value" not in str(exc_info.value)

    @pytest.mark.parametrize("status_code", [400, 401, 403, 500])
    def test_error_status_with_json_body_raises_server_message(self, status_code):
        """
        Given:
            - A response with an error status and a JSON error body.
        When:
            - Calling Client._parse_sls_response.
        Then:
            - The status code and the server's message are in the raised error.
        """
        from CortexDataLake import Client

        response = _fake_sls_response(status_code, {"errors": [{"message": "bad thing"}]})

        with pytest.raises(DemistoException, match=re.escape(f"[{status_code}] - bad thing")):
            Client._parse_sls_response(response)


class TestPollJobResults:
    JOB_ID = "job-1"
    PARAMS = {"maxWait": 2000}

    @pytest.fixture(autouse=True)
    def _no_sleep(self, mocker: MockerFixture):
        """Polling sleeps between attempts. Keep the tests fast."""
        mocker.patch("CortexDataLake.time.sleep")

    def test_returns_body_when_job_is_done(self, sls_client, mocker: MockerFixture):
        """
        Given:
            - A job that is RUNNING on the first poll and PENDING on the second, then DONE.
        When:
            - Calling Client._poll_job_results.
        Then:
            - The DONE body is returned after exactly three polls.
        """
        done_body = {"state": "DONE", "page": {"result": {"data": [{"a": 1}]}}}
        get_mock = mocker.patch.object(
            sls_client,
            "get_job_results",
            side_effect=[{"state": "RUNNING"}, {"state": "PENDING"}, done_body],
        )

        assert sls_client._poll_job_results(self.JOB_ID, self.PARAMS) == done_body
        assert get_mock.call_count == 3

    def test_failed_job_raises_server_message(self, sls_client, mocker: MockerFixture):
        """
        Given:
            - A job that reports the FAILED state with an error message.
        When:
            - Calling Client._poll_job_results.
        Then:
            - A DemistoException naming the job and carrying the server's message is raised, without the HTTP status.
        """
        body = {"state": "FAILED", "errors": [{"message": "syntax error"}]}
        mocker.patch.object(sls_client, "get_job_results", return_value=body)

        with pytest.raises(DemistoException) as exc_info:
            sls_client._poll_job_results(self.JOB_ID, self.PARAMS)

        assert str(exc_info.value) == "Strata Logging Service query job job-1 failed: syntax error"

    @pytest.mark.parametrize("body", [{"state": "WEIRD"}, {}])
    def test_unknown_or_missing_state_raises(self, sls_client, mocker: MockerFixture, body):
        """
        Given:
            - A response with an unrecognized state, or with no state at all.
        When:
            - Calling Client._poll_job_results.
        Then:
            - A DemistoException about an unexpected state is raised, and not a KeyError.
        """
        mocker.patch.object(sls_client, "get_job_results", return_value=body)

        with pytest.raises(DemistoException, match="unexpected job state"):
            sls_client._poll_job_results(self.JOB_ID, self.PARAMS)

    def test_raises_when_job_never_finishes(self, sls_client, mocker: MockerFixture):
        """
        Given:
            - A job that stays RUNNING, and a polling limit of 3.
        When:
            - Calling Client._poll_job_results.
        Then:
            - A DemistoException is raised after exactly 3 polls.
        """
        sls_client.max_result_polls = 3
        get_mock = mocker.patch.object(sls_client, "get_job_results", return_value={"state": "RUNNING"})

        with pytest.raises(DemistoException, match="did not complete after 3 polls.*Maximum result polls per page"):
            sls_client._poll_job_results(self.JOB_ID, self.PARAMS)

        assert get_mock.call_count == 3

    def test_http_error_while_polling_raises(self, sls_client, requests_mock):
        """
        Given:
            - A poll that gets a 500 with a JSON error body.
        When:
            - Calling Client._poll_job_results.
        Then:
            - The error is raised right away, without further polls.
        """
        get_results = requests_mock.get(
            f"{SLS_TEST_API_URL}/query/v2/jobResults/{self.JOB_ID}",
            status_code=500,
            json={"errors": [{"message": "Internal error"}]},
        )

        with pytest.raises(DemistoException, match=re.escape("[500] - Internal error")):
            sls_client._poll_job_results(self.JOB_ID, self.PARAMS)

        assert get_results.call_count == 1

    def test_has_no_limit_when_unset(self, sls_client, mocker: MockerFixture):
        """
        Given:
            - A client without a polling limit, and a job that finishes only after 100 polls.
        When:
            - Calling Client._poll_job_results.
        Then:
            - Polling continues until the job is DONE.
        """
        mocker.patch("CortexDataLake.time.sleep")
        responses = [{"state": "RUNNING"}] * 100 + [{"state": "DONE"}]
        get_mock = mocker.patch.object(sls_client, "get_job_results", side_effect=responses)

        assert sls_client.max_result_polls is None
        assert sls_client._poll_job_results(self.JOB_ID, self.PARAMS) == {"state": "DONE"}
        assert get_mock.call_count == 101


class TestGetJobResultPages:
    """The old SDK sent pageNumber together with pageCursor, and SLS rejected the second request (the former
    "KeyError: 'state'" workaround). The two paging modes must never mix."""

    JOB_ID = "job-1"

    def test_page_mode_requests_only_the_given_page_and_ignores_cursor(self, sls_client, mocker: MockerFixture):
        """
        Given:
            - A page_number, and a response that carries a pageCursor.
        When:
            - Calling Client._get_job_result_pages.
        Then:
            - Exactly one request is made, with pageNumber and pageSize and without pageCursor.
        """
        page = {"state": "DONE", "page": {"pageCursor": "next", "result": {"data": [{"a": 1}]}}}
        poll_mock = mocker.patch.object(sls_client, "_poll_job_results", return_value=page)

        result = sls_client._get_job_result_pages(self.JOB_ID, page_number=2, page_size=10)

        assert result == [page]
        poll_mock.assert_called_once()
        params = poll_mock.call_args.args[1]
        assert params["pageNumber"] == 2
        assert params["pageSize"] == 10
        assert "pageCursor" not in params

    def test_cursor_mode_follows_cursors_without_page_number(self, sls_client, mocker: MockerFixture):
        """
        Given:
            - No page_number, and a job whose first two pages carry a pageCursor and whose third does not.
        When:
            - Calling Client._get_job_result_pages.
        Then:
            - All three pages are returned in order, the cursor is sent from the second request on,
              and no request carries pageNumber or pageSize.
        """
        pages = [
            {"state": "DONE", "page": {"pageCursor": "c1"}},
            {"state": "DONE", "page": {"pageCursor": "c2"}},
            {"state": "DONE", "page": {}},
        ]
        poll_mock = mocker.patch.object(sls_client, "_poll_job_results", side_effect=pages)

        result = sls_client._get_job_result_pages(self.JOB_ID)

        assert result == pages
        sent_params = [call.args[1] for call in poll_mock.call_args_list]
        assert "pageCursor" not in sent_params[0]
        assert sent_params[1]["pageCursor"] == "c1"
        assert sent_params[2]["pageCursor"] == "c2"
        for params in sent_params:
            assert "pageNumber" not in params
            assert "pageSize" not in params


class TestQueryLoggingsOrchestration:
    """Tests the logic of Client.query_loggings itself. The two steps it orchestrates, creating the job and fetching
    its result pages, are patched since they have their own tests. The pure helper add_instance_id_to_query runs
    for real."""

    QUERY = "SELECT * FROM `firewall.traffic` limit 1"

    @pytest.fixture
    def mocks(self, sls_client, mocker: MockerFixture):
        """Patches the two orchestrated steps. The job creation answers with a valid response holding jobId job-1,
        and the result pages default to a single page with one record."""
        sls_client.instance_id = "1234"
        create_job_mock = mocker.patch.object(sls_client, "create_query_job", return_value={"jobId": "job-1"})
        pages_mock = mocker.patch.object(
            sls_client,
            "_get_job_result_pages",
            return_value=[{"state": "DONE", "page": {"result": {"data": [{"a": 1}]}}}],
        )
        return create_job_mock, pages_mock

    def test_adds_instance_id_to_the_query_and_passes_the_job_id_on(self, sls_client, mocks):
        """
        Given:
            - A client with instance id 1234, and a job creation that answers with the jobId job-1.
        When:
            - Calling Client.query_loggings.
        Then:
            - The job is created with the instance id in the table name, and the job id is used to fetch the results.
        """
        create_job_mock, pages_mock = mocks

        sls_client.query_loggings(self.QUERY)

        create_job_mock.assert_called_once_with(query="SELECT * FROM `1234.firewall.traffic` limit 1")
        assert pages_mock.call_args.kwargs["job_id"] == "job-1"

    @pytest.mark.parametrize(
        "page_number, page_size, expected_page_number, expected_page_size",
        [
            ("2", "10", 2, 10),  # page mode, with a size
            ("2", None, 2, 50),  # page mode, size defaults to 50
            (None, "10", None, None),  # cursor mode, the size is ignored
            (None, None, None, None),  # cursor mode
        ],
    )
    def test_paging_arguments(self, sls_client, mocks, page_number, page_size, expected_page_number, expected_page_size):
        """
        Given:
            - Combinations of page_number and page_size, given as strings the way command arguments are.
        When:
            - Calling Client.query_loggings.
        Then:
            - They are converted to numbers, page_size defaults to 50 only when a page_number is given,
              and no page_size is sent when fetching all the pages.
        """
        _, pages_mock = mocks

        sls_client.query_loggings(self.QUERY, page_number=page_number, page_size=page_size)

        assert pages_mock.call_args.kwargs["page_number"] == expected_page_number
        assert pages_mock.call_args.kwargs["page_size"] == expected_page_size

    def test_flattens_records_across_pages_and_returns_raw_pages(self, sls_client, mocks):
        """
        Given:
            - Three result pages: two with records, and one without any data.
        When:
            - Calling Client.query_loggings.
        Then:
            - The records of all pages are returned in order as a flat list, followed by the raw pages, in a tuple.
        """
        _, pages_mock = mocks
        raw_pages = [
            {"state": "DONE", "page": {"result": {"data": [{"a": 1}, {"a": 2}]}}},
            {"state": "DONE", "page": {"result": {"data": []}}},
            {"state": "DONE", "page": {"result": {"data": [{"a": 3}]}}},
        ]
        pages_mock.return_value = raw_pages

        records, raw_results = sls_client.query_loggings(self.QUERY)

        assert records == [{"a": 1}, {"a": 2}, {"a": 3}]
        assert raw_results == raw_pages

    def test_page_without_result_section_yields_no_records(self, sls_client, mocks):
        """
        Given:
            - A DONE page that has no "result" section.
        When:
            - Calling Client.query_loggings.
        Then:
            - No records are returned and nothing is raised.
        """
        _, pages_mock = mocks
        pages_mock.return_value = [{"state": "DONE", "page": {}}, {"state": "DONE"}]

        records, _ = sls_client.query_loggings(self.QUERY)

        assert records == []

    @pytest.mark.parametrize("body", [{}, {"jobId": None}, {"jobId": ""}])
    def test_missing_job_id_raises_readable_error(self, sls_client, mocks, body):
        """
        Given:
            - A successful job creation whose response has no jobId, or an empty one.
        When:
            - Calling Client.query_loggings.
        Then:
            - A readable DemistoException is raised, and no results are fetched.
        """
        create_job_mock, pages_mock = mocks
        create_job_mock.return_value = body

        with pytest.raises(DemistoException, match="did not return a job ID"):
            sls_client.query_loggings(self.QUERY)

        pages_mock.assert_not_called()

    def test_failed_job_creation_stops_before_fetching_results(self, sls_client, mocks):
        """
        Given:
            - A job creation that raises.
        When:
            - Calling Client.query_loggings.
        Then:
            - The error is propagated, and no results are fetched.
        """
        create_job_mock, pages_mock = mocks
        create_job_mock.side_effect = DemistoException("job creation failed")

        with pytest.raises(DemistoException, match="job creation failed"):
            sls_client.query_loggings(self.QUERY)

        pages_mock.assert_not_called()


class TestExtractSlsErrorMessage:
    @pytest.mark.parametrize(
        "body, expected",
        [
            (
                {
                    "jobId": "dummy-job-id",
                    "state": "FAILED",
                    "errors": [{"message": "first dummy message", "context": "dummyContext"}],
                },
                "first dummy message",
            ),
            (
                {
                    "jobId": "dummy-job-id",
                    "state": "FAILED",
                    "errors": [
                        {"message": "first dummy message", "context": "dummyContext"},
                        {"message": "second dummy message", "context": "dummyContext"},
                    ],
                },
                "first dummy message | second dummy message",
            ),
            ([{"message": "top level"}], "top level"),
            ({"errors": [{"no_message": 1}]}, str({"errors": [{"no_message": 1}]})),
            ({"unexpected": "shape"}, str({"unexpected": "shape"})),
            ("plain text", "plain text"),
        ],
    )
    def test_extract_sls_error_message(self, body, expected):
        """
        Given:
            - Error bodies in the shapes SLS returns, and in shapes it should not, but might.
        When:
            - Calling extract_sls_error_message.
        Then:
            - The messages are joined when found, and the body is returned as a string otherwise.
        """
        from CortexDataLake import extract_sls_error_message

        assert extract_sls_error_message(body) == expected


# A valid base64-encoded 32-byte AES-GCM encryption key used across the SCM tests.
VALID_SCM_ENC_KEY_B64 = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
SCM_CLIENT_SECRET = "super-secret-client-secret"  # guardrails-disable-line
SCM_REGISTRATION_ID = "reg-id-123"


def _build_scm_client(
    mocker: MockerFixture,
    integration_context: dict | None = None,
    token_retrieval_url: str = SCM_GATEWAY_URL,
):
    """Constructs a Client in SCM auth mode with demisto context mocked so __init__ performs no network I/O.

    The integration_context passed here is what demisto.getIntegrationContext() returns during __init__.
    Callers that want to exercise a real authorize path should pass an empty/mismatched context AND mock
    the relevant authorize method (or Client._http_request) before calling.
    """
    from CortexDataLake import AUTH_MODE_SCM, demisto

    mocker.patch.object(
        demisto, "getIntegrationContext", return_value=integration_context if integration_context is not None else {}
    )
    mocker.patch.object(demisto, "setIntegrationContext")
    from CortexDataLake import Client

    return Client(
        token_retrieval_url=token_retrieval_url,
        registration_id=SCM_REGISTRATION_ID,
        use_ssl=True,
        proxy=False,
        refresh_token=None,
        enc_key=VALID_SCM_ENC_KEY_B64,
        client_secret=SCM_CLIENT_SECRET,
        auth_mode=AUTH_MODE_SCM,
    )


def _decrypt_scm_signature(signature_b64: str, enc_key_b64: str) -> dict:
    """Decrypts a base64 (gcm_nonce + ciphertext) SCM signature and returns the recovered JSON plaintext."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    raw = base64.b64decode(signature_b64)
    gcm_nonce, ciphertext = raw[:12], raw[12:]
    key = base64.b64decode(enc_key_b64)
    plaintext = AESGCM(key).decrypt(gcm_nonce, ciphertext, None)
    return json.loads(plaintext.decode("utf-8"))


def test_build_scm_signature_round_trip():
    """
    Given:
        - A known base64-encoded 32-byte AES-GCM encryption key, a client secret, and a timestamp.
    When:
        - Calling build_scm_signature and decrypting the produced blob (first 12 bytes = gcm nonce).
    Then:
        - The recovered JSON contains the expected client_secret and timestamp.
        - The recovered anti-replay nonce, once base64-decoded, is between 12 and 24 bytes.
    """
    from CortexDataLake import build_scm_signature

    timestamp = 1_700_000_000
    signature = build_scm_signature(VALID_SCM_ENC_KEY_B64, SCM_CLIENT_SECRET, timestamp)

    recovered = _decrypt_scm_signature(signature, VALID_SCM_ENC_KEY_B64)

    assert recovered["client_secret"] == SCM_CLIENT_SECRET
    assert recovered["timestamp"] == timestamp
    decoded_nonce = base64.b64decode(recovered["nonce"])
    assert 12 <= len(decoded_nonce) <= 24


@pytest.mark.parametrize(
    "raw_key_len",
    [
        pytest.param(31, id="31-byte key is rejected"),
        pytest.param(33, id="33-byte key is rejected"),
    ],
)
def test_build_scm_signature_invalid_key_length(raw_key_len: int):
    """
    Given:
        - A base64-encoded encryption key whose decoded length is not exactly 32 bytes.
    When:
        - Calling build_scm_signature.
    Then:
        - A DemistoException is raised (invalid encryption key length).
    """
    from CortexDataLake import build_scm_signature

    bad_key_b64 = base64.b64encode(b"x" * raw_key_len).decode("ascii")
    with pytest.raises(DemistoException):
        build_scm_signature(bad_key_b64, SCM_CLIENT_SECRET, 1_700_000_000)


def test_build_scm_request_body_binds_inner_and_outer_timestamp(mocker: MockerFixture):
    """
    Given:
        - A frozen time source so int(time.time()) is deterministic.
    When:
        - Calling build_scm_request_body.
    Then:
        - The returned body carries registration_id, timestamp and signature.
        - The outer body timestamp equals the inner signed timestamp (verified by decrypting the signature).
    """
    from CortexDataLake import build_scm_request_body

    frozen_ts = 1_712_345_678
    mocker.patch("CortexDataLake.time.time", return_value=frozen_ts + 0.9)

    body = build_scm_request_body(SCM_REGISTRATION_ID, VALID_SCM_ENC_KEY_B64, SCM_CLIENT_SECRET)

    assert body["registration_id"] == SCM_REGISTRATION_ID
    assert body["timestamp"] == frozen_ts
    assert "signature" in body

    recovered = _decrypt_scm_signature(body["signature"], VALID_SCM_ENC_KEY_B64)
    assert recovered["timestamp"] == body["timestamp"]


def test_scm_authorize_success(mocker: MockerFixture):
    """
    Given:
        - A commercial tenant and a mocked SCM POST returning access_token, expires_in and token_type.
    When:
        - Constructing a Client in SCM mode (which triggers _scm_authorize via _set_access_token).
    Then:
        - The client's access_token, api_url (DEFAULT_API_URL) and instance_id default are set correctly.
        - The POST is made to the SCM token path relative to the client's base URL,
          with a body containing registration_id/timestamp/signature.
    """
    from CortexDataLake import (
        AUTH_MODE_SCM,
        DEFAULT_API_URL,
        EXPIRES_IN,
        REFRESH_TOKEN_CONST,
        SCM_TOKEN_PATH,
        SECONDS_30,
        demisto,
    )

    mocker.patch("CortexDataLake.is_fedramp_tenant", return_value=False)
    # Freeze time so the persisted EXPIRES_IN (now + expires_in - SECONDS_30) is deterministic.
    frozen_now = 1_000_000
    mocker.patch("CortexDataLake.time.time", return_value=frozen_now)
    # _scm_authorize calls _http_request(..., resp_type="response") and then reads the raw response
    # object's .text/.json()/.status_code/.headers/.url/.history attributes. Return a response-like
    # MagicMock exposing exactly those attributes rather than a plain dict.
    success_body = {"access_token": "scm-access-token", "expires_in": 3599, "token_type": "Bearer"}
    success_text = json.dumps(success_body)
    scm_response = MagicMock()
    scm_response.status_code = 200
    scm_response.headers = {"Content-Type": "application/json", "Content-Length": str(len(success_text))}
    scm_response.text = success_text
    scm_response.url = urljoin(SCM_GATEWAY_URL, SCM_TOKEN_PATH)
    scm_response.history = []
    scm_response.json.return_value = success_body
    http_mock = mocker.patch(
        "CortexDataLake.Client._http_request",
        return_value=scm_response,
    )

    client = _build_scm_client(mocker, integration_context={}, token_retrieval_url=SCM_GATEWAY_URL)

    assert client.access_token == "scm-access-token"
    assert client.api_url == DEFAULT_API_URL
    assert client.instance_id == ""
    assert client.auth_mode == AUTH_MODE_SCM

    assert http_mock.call_count == 1
    _, call_kwargs = http_mock.call_args
    # The token URL is now composed by BaseClient from the client's base URL plus the SCM token path.
    assert client._base_url == SCM_GATEWAY_URL
    assert call_kwargs["method"] == "POST"
    assert call_kwargs["url_suffix"] == SCM_TOKEN_PATH
    posted_body = call_kwargs["json_data"]
    assert posted_body["registration_id"] == SCM_REGISTRATION_ID
    assert "timestamp" in posted_body
    assert "signature" in posted_body

    # The SCM POST must send a clean header set: no inherited OProxy Authorization or X-Content-* headers.
    sent_headers = call_kwargs["headers"]
    assert "Authorization" not in sent_headers
    assert not any(key.lower().startswith("x-content-") for key in sent_headers)
    assert sent_headers == {"Content-Type": "application/json", "Accept": "application/json"}

    # _scm_authorize returns refresh_token=None and expires_in=3599; verify via the persisted context:
    # EXPIRES_IN is stored as now + expires_in - SECONDS_30 and no refresh token is written when None.
    written_context = demisto.setIntegrationContext.call_args[0][0]
    assert written_context[EXPIRES_IN] == frozen_now + 3599 - SECONDS_30
    assert REFRESH_TOKEN_CONST not in written_context


def test_set_access_token_routes_to_scm_when_no_stored_token(mocker: MockerFixture):
    """
    Given:
        - An empty integration context and auth_mode=SCM.
    When:
        - Constructing a Client (which calls _set_access_token).
    Then:
        - _scm_authorize is used (not _oproxy_authorize) and the written context records AUTH_MODE_CONST=scm.
    """
    from CortexDataLake import AUTH_MODE_CONST, AUTH_MODE_SCM, Client, demisto

    mocker.patch.object(demisto, "getIntegrationContext", return_value={})
    set_context_mock = mocker.patch.object(demisto, "setIntegrationContext")
    scm_mock = mocker.patch.object(Client, "_scm_authorize", return_value=("tok", "https://api.example", "", None, 3600))
    oproxy_mock = mocker.patch.object(Client, "_oproxy_authorize")

    Client(
        token_retrieval_url=SCM_GATEWAY_URL,
        registration_id=SCM_REGISTRATION_ID,
        use_ssl=True,
        proxy=False,
        refresh_token=None,
        enc_key=VALID_SCM_ENC_KEY_B64,
        client_secret=SCM_CLIENT_SECRET,
        auth_mode=AUTH_MODE_SCM,
    )

    assert scm_mock.call_count == 1
    assert oproxy_mock.call_count == 0
    assert set_context_mock.call_count == 1
    written_context = set_context_mock.call_args[0][0]
    assert written_context[AUTH_MODE_CONST] == AUTH_MODE_SCM


def test_set_access_token_reauth_when_stored_auth_mode_differs(mocker: MockerFixture):
    """
    Given:
        - A stored, still-valid access token stamped with auth_mode=oproxy, but the client uses auth_mode=SCM.
    When:
        - Constructing a Client in SCM mode.
    Then:
        - The stored token is not reused (mode mismatch) and re-authentication via _scm_authorize occurs,
          verifying switch-to-new-auth invalidation.
    """
    from CortexDataLake import (
        ACCESS_TOKEN_CONST,
        AUTH_MODE_CONST,
        AUTH_MODE_OPROXY,
        AUTH_MODE_SCM,
        EXPIRES_IN,
        Client,
        demisto,
    )

    stale_but_valid_context = {
        ACCESS_TOKEN_CONST: "old-oproxy-token",
        EXPIRES_IN: int(datetime.utcnow().timestamp()) + 100_000,  # not yet expired
        AUTH_MODE_CONST: AUTH_MODE_OPROXY,
    }
    mocker.patch.object(demisto, "getIntegrationContext", return_value=stale_but_valid_context)
    mocker.patch.object(demisto, "setIntegrationContext")
    scm_mock = mocker.patch.object(
        Client, "_scm_authorize", return_value=("new-scm-token", "https://api.example", "", None, 3600)
    )
    oproxy_mock = mocker.patch.object(Client, "_oproxy_authorize")

    client = Client(
        token_retrieval_url=SCM_GATEWAY_URL,
        registration_id=SCM_REGISTRATION_ID,
        use_ssl=True,
        proxy=False,
        refresh_token=None,
        enc_key=VALID_SCM_ENC_KEY_B64,
        client_secret=SCM_CLIENT_SECRET,
        auth_mode=AUTH_MODE_SCM,
    )

    assert scm_mock.call_count == 1
    assert oproxy_mock.call_count == 0
    assert client.access_token == "new-scm-token"


def test_set_access_token_oproxy_regression(mocker: MockerFixture):
    """
    Given:
        - An empty integration context and the default auth_mode=oproxy.
    When:
        - Constructing a Client (which calls _set_access_token).
    Then:
        - The legacy path is unaffected: _oproxy_authorize is used (not _scm_authorize).
    """
    from CortexDataLake import AUTH_MODE_CONST, AUTH_MODE_OPROXY, Client, demisto

    mocker.patch.object(demisto, "getIntegrationContext", return_value={})
    set_context_mock = mocker.patch.object(demisto, "setIntegrationContext")
    oproxy_mock = mocker.patch.object(
        Client,
        "_oproxy_authorize",
        return_value=("oproxy-tok", "https://api.example.com", "instance-1", "refresh-tok", 3600),
    )
    scm_mock = mocker.patch.object(Client, "_scm_authorize")

    client = Client(
        token_retrieval_url="https://oproxy.demisto.ninja",  # guardrails-disable-line
        registration_id=SCM_REGISTRATION_ID,
        use_ssl=True,
        proxy=False,
        refresh_token=None,
        enc_key=VALID_SCM_ENC_KEY_B64,
        auth_mode=AUTH_MODE_OPROXY,
    )

    assert oproxy_mock.call_count == 1
    assert scm_mock.call_count == 0
    assert client.access_token == "oproxy-tok"
    written_context = set_context_mock.call_args[0][0]
    assert written_context[AUTH_MODE_CONST] == AUTH_MODE_OPROXY


def test_set_access_token_legacy_oproxy_token_reused(mocker: MockerFixture):
    """
    Given:
        - A pre-upgrade integration context holding a valid, unexpired access_token but NO AUTH_MODE_CONST key
          (the stamp did not exist before the upgrade), and the client is in OProxy mode (no client_secret).
    When:
        - Constructing a Client (which calls _set_access_token).
    Then:
        - The absent stamp defaults to OProxy, so the stored token is reused: neither _oproxy_authorize nor
          _scm_authorize is called (no manual OProxy token refresh is triggered) and the context is not rewritten.
    """
    from CortexDataLake import (
        ACCESS_TOKEN_CONST,
        API_URL_CONST,
        AUTH_MODE_OPROXY,
        EXPIRES_IN,
        INSTANCE_ID_CONST,
        Client,
        demisto,
    )

    legacy_context = {
        ACCESS_TOKEN_CONST: "legacy-oproxy-token",
        EXPIRES_IN: int(datetime.utcnow().timestamp()) + 100_000,  # not yet expired
        API_URL_CONST: "https://api.example.com",
        INSTANCE_ID_CONST: "instance-legacy",
        # NOTE: no AUTH_MODE_CONST key simulates a pre-upgrade context.
    }
    mocker.patch.object(demisto, "getIntegrationContext", return_value=legacy_context)
    set_context_mock = mocker.patch.object(demisto, "setIntegrationContext")
    oproxy_mock = mocker.patch.object(Client, "_oproxy_authorize")
    scm_mock = mocker.patch.object(Client, "_scm_authorize")

    client = Client(
        token_retrieval_url="https://oproxy.demisto.ninja",  # guardrails-disable-line
        registration_id=SCM_REGISTRATION_ID,
        use_ssl=True,
        proxy=False,
        refresh_token=None,
        enc_key=VALID_SCM_ENC_KEY_B64,
        auth_mode=AUTH_MODE_OPROXY,
    )

    assert oproxy_mock.call_count == 0
    assert scm_mock.call_count == 0
    assert set_context_mock.call_count == 0
    assert client.access_token == "legacy-oproxy-token"


def _credentials_params(reg_id=None, enc_key=None, refresh_token=None, client_secret=None) -> dict:
    """Builds a demisto.params() dict in the credentials-object shape read by main()."""
    return {
        "credentials_reg_id": {"password": reg_id},
        "credentials_auth_key": {"password": enc_key},
        "credentials_refresh_token": {"password": refresh_token},
        "credentials_client_secret": {"password": client_secret},
    }


@pytest.mark.parametrize(
    "params, expected_error",
    [
        pytest.param(
            _credentials_params(reg_id=SCM_REGISTRATION_ID, refresh_token="a-refresh-token"),
            "Encryption Key must be provided.",
            id="Missing encryption key",
        ),
        pytest.param(
            _credentials_params(enc_key=VALID_SCM_ENC_KEY_B64, refresh_token="a-refresh-token"),
            "Registration ID must be provided.",
            id="Missing registration ID",
        ),
        pytest.param(
            _credentials_params(reg_id=SCM_REGISTRATION_ID, enc_key=VALID_SCM_ENC_KEY_B64),
            "Either an Authentication Token or a Client Secret must be provided, but not both.",
            id="Neither refresh token nor client secret",
        ),
        pytest.param(
            _credentials_params(
                reg_id=SCM_REGISTRATION_ID,
                enc_key=VALID_SCM_ENC_KEY_B64,
                refresh_token="a-refresh-token",
                client_secret=SCM_CLIENT_SECRET,
            ),
            "Either an Authentication Token or a Client Secret must be provided, but not both.",
            id="Both refresh token and client secret",
        ),
        pytest.param(
            _credentials_params(
                reg_id=SCM_REGISTRATION_ID,
                enc_key=VALID_SCM_ENC_KEY_B64,
                refresh_token="a-refresh-token",
            ),
            None,
            id="Valid OProxy credentials",
        ),
        pytest.param(
            _credentials_params(
                reg_id=SCM_REGISTRATION_ID,
                enc_key=VALID_SCM_ENC_KEY_B64,
                client_secret=SCM_CLIENT_SECRET,
            ),
            None,
            id="Valid SCM credentials",
        ),
    ],
)
def test_main_credentials_validation(mocker: MockerFixture, params: dict, expected_error: str | None):
    """
    Given:
        - A demisto.params() mapping with a combination of registration ID, encryption key,
          authentication (refresh) token and client secret.
    When:
        - Running main() with the 'test-module' command, with Client construction and test_module mocked.
    Then:
        - Invalid combinations raise a DemistoException with the expected message and never reach test_module.
        - Valid combinations pass validation and invoke test_module exactly once.
    """
    from CortexDataLake import demisto, main

    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch("CortexDataLake.extract_client_args", return_value=("https://token.example.com", SCM_REGISTRATION_ID))
    client_mock = mocker.patch("CortexDataLake.Client")
    test_module_mock = mocker.patch("CortexDataLake.test_module")

    if expected_error:
        with pytest.raises(DemistoException, match=re.escape(expected_error)):
            main()
        assert client_mock.call_count == 0
        assert test_module_mock.call_count == 0
    else:
        main()
        assert client_mock.call_count == 1
        assert test_module_mock.call_count == 1


@pytest.mark.parametrize("status_code", [200, 400])
def test_get_access_token_does_not_leave_retry_policy_on_session(
    sls_client, mocker: MockerFixture, requests_mock, status_code: int
):
    """
    Given:
        - A client whose token request defines a retry policy for 400 responses.
    When:
        - Requesting an access token, both successfully and with a 400 failure.
    Then:
        - The session's original HTTPS adapter is restored, so SLS query requests are not retried.
    """
    mocker.patch("CortexDataLake.get_encrypted", return_value="encrypted-token")
    mocker.patch("CortexDataLake.demisto.error")
    requests_mock.post(re.compile("/cdl-token$"), status_code=status_code, json={})
    original_adapter = sls_client._session.adapters["https://"]

    if status_code == 200:
        sls_client._get_access_token()
    else:
        with pytest.raises(DemistoException):
            sls_client._get_access_token()

    assert sls_client._session.adapters["https://"] is original_adapter


@pytest.mark.parametrize("value, expected", [(None, None), ("", None), ("1", 1), ("60", 60)])
def test_parse_max_result_polls_accepts_empty_or_positive_values(value, expected):
    """
    Given:
        - An empty, missing or positive parameter value.
    When:
        - Parsing the maximum result polls parameter.
    Then:
        - Empty and missing values mean no limit, and positive values are returned as numbers.
    """
    from CortexDataLake import parse_max_result_polls

    assert parse_max_result_polls(value) == expected


@pytest.mark.parametrize("value", ["0", "-1", 0])
def test_parse_max_result_polls_rejects_non_positive_values(value):
    """
    Given:
        - A zero or negative parameter value.
    When:
        - Parsing the maximum result polls parameter.
    Then:
        - A clear error naming the parameter is raised.
    """
    from CortexDataLake import parse_max_result_polls

    with pytest.raises(DemistoException, match="'Maximum result polls per page' must be a positive number"):
        parse_max_result_polls(value)


@pytest.mark.parametrize("param_value, expected", [(None, None), ("", None), ("7", 7)])
def test_main_passes_max_result_polls_to_client(mocker: MockerFixture, param_value, expected):
    """
    Given:
        - Instance parameters with a missing, empty or set polling limit.
    When:
        - Running main().
    Then:
        - The Client receives that limit, with no default applied in code.
    """
    from CortexDataLake import demisto, main

    params = _credentials_params(reg_id="reg", enc_key="key", refresh_token="token")
    if param_value is not None:
        params["max_result_polls"] = param_value
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch("CortexDataLake.extract_client_args", return_value=("https://token.example.com", "reg"))
    client_mock = mocker.patch("CortexDataLake.Client")
    mocker.patch("CortexDataLake.test_module")

    main()

    assert client_mock.call_args.kwargs["max_result_polls"] == expected


@pytest.mark.parametrize("param_value", ["0", "-1"])
def test_main_rejects_non_positive_max_result_polls(mocker: MockerFixture, param_value):
    """
    Given:
        - Instance parameters with a zero or negative polling limit.
    When:
        - Running main().
    Then:
        - A clear error is raised and no Client is constructed.
    """
    from CortexDataLake import demisto, main

    params = _credentials_params(reg_id="reg", enc_key="key", refresh_token="token")
    params["max_result_polls"] = param_value
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch("CortexDataLake.extract_client_args", return_value=("https://token.example.com", "reg"))
    client_mock = mocker.patch("CortexDataLake.Client")

    with pytest.raises(DemistoException, match="'Maximum result polls per page' must be a positive number"):
        main()

    client_mock.assert_not_called()
