import json

import GreyNoiseIndicator
import pytest

TEST_MODULE_DATA = [
    ("true_key", {"message": "pong", "expiration": "2025-12-31", "offering": "enterprise"}, 200, "ok"),
    ("dummy_key", "forbidden", 401, "Unauthenticated. Check the configured API Key."),
    ("dummy_key", "", 429, "API Rate limit hit. Try after sometime."),
    (
        "dummy_key",
        "Dummy message",
        405,
        "Failed to execute  command.\n Error: Dummy message",
    ),
    (
        "dummy_key",
        "Dummy message",
        505,
        "The server encountered an internal error for GreyNoise and was unable to complete your request.",
    ),
]

GET_IP_REPUTATION_SCORE_DATA = [
    ("unknown", 0),
    ("suspicious", 2),
    ("benign", 1),
    ("malicious", 3),
    ("dummy", 0),
]

GET_IP_TAG_NAMES_DATA = [([], []), ([{"name": "Mirai"}], ["Mirai"])]

FORMAT_TIMESTAMP_DATA = [
    ("2023-11-23", "2023-11-23T00:00:00Z"),
    ("2026-12-04T16:17:19Z", "2026-12-04T16:17:19Z"),
    ("", ""),
]

FORMAT_INDICATOR_DATA = [
    (
        {
            "ip": "1.2.3.4",
            "internet_scanner_intelligence": {
                "last_seen": "2000-01-01",
                "first_seen": "1911-12-12",
                "tags": [],
                "classification": "benign",
                "metadata": {"source_country": "US"},
            },
        },
        "GREEN",
        {
            "Type": "IP",
            "Value": "1.2.3.4",
            "fields": {
                "firstseenbysource": "1911-12-12T00:00:00Z",
                "geocountry": "US",
                "geolocation": "",
                "lastseenbysource": "2000-01-01T00:00:00Z",
                "tags": "INTERNET SCANNER",
                "trafficlightprotocol": "GREEN",
            },
            "rawJSON": {
                "ip": "1.2.3.4",
                "internet_scanner_intelligence": {
                    "classification": "benign",
                    "first_seen": "1911-12-12",
                    "last_seen": "2000-01-01",
                    "metadata": {"source_country": "US"},
                    "tags": [],
                },
            },
            "score": 1,
        },
    ),
    (
        {
            "ip": "1.2.3.4",
            "internet_scanner_intelligence": {
                "last_seen": "2000-01-01",
                "first_seen": "1911-12-12",
                "tags": [{"name": "Mirai"}],
                "classification": "benign",
                "metadata": {"source_country": "US"},
            },
        },
        "GREEN",
        {
            "Type": "IP",
            "Value": "1.2.3.4",
            "fields": {
                "firstseenbysource": "1911-12-12T00:00:00Z",
                "geocountry": "US",
                "geolocation": "",
                "lastseenbysource": "2000-01-01T00:00:00Z",
                "tags": "INTERNET SCANNER,Mirai",
                "trafficlightprotocol": "GREEN",
            },
            "rawJSON": {
                "ip": "1.2.3.4",
                "internet_scanner_intelligence": {
                    "classification": "benign",
                    "first_seen": "1911-12-12",
                    "last_seen": "2000-01-01",
                    "metadata": {"source_country": "US"},
                    "tags": [{"name": "Mirai"}],
                },
            },
            "score": 1,
        },
    ),
]

BUILD_FEED_QUERY_DATA = [
    ("Malicious", "last_seen_malicious:1d classification:malicious"),
    ("Suspicious", "last_seen_suspicious:1d classification:suspicious"),
    ("Benign", "last_seen_benign:1d classification:benign"),
    (
        "Malicious + Suspicious",
        "(last_seen_malicious:1d classification:malicious) OR (last_seen_suspicious:1d classification:suspicious)",
    ),
    (
        "Benign + Malicious",
        "(last_seen_benign:1d classification:benign) OR (last_seen_malicious:1d classification:malicious)",
    ),
    (
        "Benign + Malicious + Suspicious",
        "(last_seen_benign:1d classification:benign) OR (last_seen_malicious:1d classification:malicious) "
        "OR (last_seen_suspicious:1d classification:suspicious)",
    ),
    ("All", "last_seen:1d"),
    ("", ""),
]

MALICIOUS_QUERY = "last_seen_malicious:1d classification:malicious"
MALICIOUS_SUSPICIOUS_QUERY = BUILD_FEED_QUERY_DATA[3][1]

# (params, expected query). A custom query replaces the feed type, the scope applies to both.
GET_FEED_QUERY_DATA = [
    # Pre-built query, default and empty scope leave it unchanged.
    ({"greynoiseFeedType": "Malicious"}, MALICIOUS_QUERY),
    ({"greynoiseFeedType": "Malicious", "greynoiseFeedScope": ["greynoise"]}, MALICIOUS_QUERY),
    ({"greynoiseFeedType": "Malicious", "greynoiseFeedScope": []}, MALICIOUS_QUERY),
    # Other scopes add workspace labels, always in greynoise, community, personal order.
    (
        {"greynoiseFeedType": "Malicious", "greynoiseFeedScope": ["community"]},
        f"({MALICIOUS_QUERY} AND (workspace_label:community))",
    ),
    (
        {"greynoiseFeedType": "Malicious", "greynoiseFeedScope": ["personal", "greynoise"]},
        f"({MALICIOUS_QUERY} AND (workspace_label:greynoise OR workspace_label:personal))",
    ),
    (
        {"greynoiseFeedType": "Malicious", "greynoiseFeedScope": ["Personal", "Community", "GreyNoise"]},
        f"({MALICIOUS_QUERY} AND (workspace_label:greynoise OR workspace_label:community OR workspace_label:personal))",
    ),
    # A comma separated string is accepted as well as a list.
    (
        {"greynoiseFeedType": "Malicious", "greynoiseFeedScope": "community, personal"},
        f"({MALICIOUS_QUERY} AND (workspace_label:community OR workspace_label:personal))",
    ),
    # A query with OR is grouped before the scope is added.
    (
        {"greynoiseFeedType": "Malicious + Suspicious", "greynoiseFeedScope": ["community"]},
        f"(({MALICIOUS_SUSPICIOUS_QUERY}) AND (workspace_label:community))",
    ),
    # A custom query replaces the pre-built selection and is used as entered, the scope is ignored.
    ({"greynoiseFeedType": "Malicious", "greynoiseCustomQuery": "tags:Mirai last_seen:7d"}, "tags:Mirai last_seen:7d"),
    (
        {"greynoiseFeedType": "Malicious", "greynoiseCustomQuery": "  tags:Mirai  ", "greynoiseFeedScope": ["greynoise"]},
        "tags:Mirai",
    ),
    (
        {"greynoiseFeedType": "Malicious", "greynoiseCustomQuery": "tags:Mirai", "greynoiseFeedScope": ["community", "personal"]},
        "tags:Mirai",
    ),
    (
        {
            "greynoiseFeedType": "Malicious",
            "greynoiseCustomQuery": "tags:Mirai or tags:Mozi",
            "greynoiseFeedScope": ["community"],
        },
        "tags:Mirai or tags:Mozi",
    ),
    # Even an invalid scope is not checked when a custom query is used.
    (
        {"greynoiseFeedType": "Malicious", "greynoiseCustomQuery": "tags:Mirai", "greynoiseFeedScope": ["everything"]},
        "tags:Mirai",
    ),
    # An empty or blank custom query falls back to the pre-built selection, and the scope applies again.
    (
        {"greynoiseFeedType": "Malicious", "greynoiseCustomQuery": "  ", "greynoiseFeedScope": ["community"]},
        f"({MALICIOUS_QUERY} AND (workspace_label:community))",
    ),
    # An empty or blank custom query falls back to the pre-built selection.
    ({"greynoiseFeedType": "Malicious", "greynoiseCustomQuery": ""}, MALICIOUS_QUERY),
    ({"greynoiseFeedType": "Malicious", "greynoiseCustomQuery": "   "}, MALICIOUS_QUERY),
    ({"greynoiseFeedType": "Malicious", "greynoiseCustomQuery": None}, MALICIOUS_QUERY),
]

VALID_CSV = (
    "ip,classification,first_seen,last_seen,tags,source_country,latitude,longitude\n"
    "1.1.1.1,unknown,2024-01-28T00:00:00Z,2024-01-30T08:15:00Z,,United States,37.774929,-122.419416\n"
    "2.2.2.2,malicious,2024-01-28T10:00:00Z,2024-01-30T11:30:00Z,"
    '"Mirai;Siemens S7 CPU Connection Request (rack 0 - slot 1, S7 TSAP)",Germany,52.374,\n'
)

CSV_ROW_1 = {
    "ip": "1.1.1.1",
    "classification": "unknown",
    "first_seen": "2024-01-28T00:00:00Z",
    "last_seen": "2024-01-30T08:15:00Z",
    "tags": "",
    "source_country": "United States",
    "latitude": "37.774929",
    "longitude": "-122.419416",
}

CSV_ROW_2 = {
    "ip": "2.2.2.2",
    "classification": "malicious",
    "first_seen": "2024-01-28T10:00:00Z",
    "last_seen": "2024-01-30T11:30:00Z",
    "tags": "Mirai;Siemens S7 CPU Connection Request (rack 0 - slot 1, S7 TSAP)",
    "source_country": "Germany",
    "latitude": "52.374",
    "longitude": "",
}

COMMAND_OUTPUT = [
    {
        "Type": "IP",
        "Value": "1.1.1.1",
        "fields": {
            "firstseenbysource": "2024-01-28T00:00:00Z",
            "geocountry": "United States",
            "geolocation": "37.774929,-122.419416",
            "lastseenbysource": "2024-01-30T08:15:00Z",
            "tags": "INTERNET SCANNER",
            "trafficlightprotocol": None,
        },
        "rawJSON": CSV_ROW_1,
        "score": 0,
    },
    {
        "Type": "IP",
        "Value": "2.2.2.2",
        "fields": {
            "firstseenbysource": "2024-01-28T10:00:00Z",
            "geocountry": "Germany",
            "geolocation": "",
            "lastseenbysource": "2024-01-30T11:30:00Z",
            "tags": "INTERNET SCANNER,Mirai,Siemens S7 CPU Connection Request (rack 0 - slot 1, S7 TSAP)",
            "trafficlightprotocol": None,
        },
        "rawJSON": CSV_ROW_2,
        "score": 3,
    },
]


def file_result(status="ok", retry_after=None):
    return GreyNoiseIndicator.FileResult(status=status, row_count=2, total_count=2, truncated=False, retry_after=retry_after)


def serve_csv(body, results=None):
    """Return a gnql_file stand-in that writes ``body`` to the output path on an ok result."""
    queue = list(results or [file_result()])
    calls = []

    def _gnql_file(query, output, **kwargs):
        calls.append({"query": query, **kwargs})
        result = queue.pop(0)
        if result.status == "ok":
            with open(output, "w", encoding="utf-8") as f:
                f.write(body)
        return result

    _gnql_file.calls = calls
    return _gnql_file


class DummyResponse:
    """
    Dummy Response object of requests.response for unit testing.
    """

    def __init__(self, headers, text, status_code):
        self.headers = headers
        self.text = text
        self.status_code = status_code

    def json(self):
        """
        Dummy json method.
        """
        return json.loads(self.text)


@pytest.mark.parametrize("api_key, api_response, status_code, expected_output", TEST_MODULE_DATA)
def test_test_module(api_key, api_response, status_code, expected_output, mocker):
    """
    Tests test_module for GreyNoise integration.
    """
    api_config = GreyNoiseIndicator.APIConfig(api_key, "dummy_server", 10, "proxy", False, "dummy_integration")
    client = GreyNoiseIndicator.Client(api_config)
    if isinstance(api_key, str) and api_key == "true_key":
        mocker.patch("greynoise.GreyNoise._request", return_value=api_response)
        fake = serve_csv(VALID_CSV)
        mocker.patch.object(client, "gnql_file", side_effect=fake)
        response = GreyNoiseIndicator.test_module(client, {"greynoiseFeedType": "Malicious"})
        assert response == expected_output
    else:
        dummy_response = DummyResponse({}, api_response, status_code)
        mocker.patch("requests.Session.get", return_value=dummy_response)
        with pytest.raises(Exception) as err:
            _ = GreyNoiseIndicator.test_module(client, {"greynoiseFeedType": "Malicious"})
        assert str(err.value) == expected_output


def test_test_module_downloads_one_row_of_configured_query(mocker):
    """
    test_module checks the API key, then requests one row of the feed file for the configured query.
    """
    client = new_client()
    mocker.patch.object(client, "test_connection", return_value={"message": "pong"})
    fake = serve_csv(VALID_CSV)
    mocker.patch.object(client, "gnql_file", side_effect=fake)
    params = {"greynoiseFeedType": "Malicious", "greynoiseCustomQuery": "tags:Mirai", "greynoiseFeedScope": ["community"]}
    assert GreyNoiseIndicator.test_module(client, params) == "ok"
    assert len(fake.calls) == 1
    assert fake.calls[0]["query"] == "tags:Mirai"
    assert fake.calls[0]["limit"] == GreyNoiseIndicator.TEST_MODULE_ROW_LIMIT
    assert fake.calls[0]["profile"] == GreyNoiseIndicator.FEED_PROFILE


def test_test_module_skips_download_when_api_key_fails(mocker):
    """
    test_module does not request the feed file when the API key check fails.
    """
    client = new_client()
    mocker.patch.object(client, "test_connection", side_effect=GreyNoiseIndicator.exceptions.RequestFailure(401, "forbidden"))
    gnql_file = mocker.patch.object(client, "gnql_file")
    with pytest.raises(Exception) as err:
        GreyNoiseIndicator.test_module(client, {"greynoiseFeedType": "Malicious"})
    assert str(err.value) == "Unauthenticated. Check the configured API Key."
    gnql_file.assert_not_called()


def test_test_module_feed_file_provisioning_passes(mocker):
    """
    test_module passes when GreyNoise accepted the query and is still building the file, without waiting.
    """
    client = new_client()
    mocker.patch.object(client, "test_connection", return_value={"message": "pong"})
    fake = serve_csv(VALID_CSV, [file_result("provisioning", retry_after=600)])
    mocker.patch.object(client, "gnql_file", side_effect=fake)
    sleep = mocker.patch.object(GreyNoiseIndicator.time, "sleep")
    assert GreyNoiseIndicator.test_module(client, {"greynoiseFeedType": "Malicious"}) == "ok"
    assert len(fake.calls) == 1
    sleep.assert_not_called()


def test_test_module_feed_file_unexpected_status(mocker):
    """
    test_module fails when the API answers the feed file request with a status that is neither ok nor provisioning.
    """
    client = new_client()
    mocker.patch.object(client, "test_connection", return_value={"message": "pong"})
    mocker.patch.object(client, "gnql_file", side_effect=serve_csv(VALID_CSV, [file_result("error")]))
    with pytest.raises(Exception) as err:
        GreyNoiseIndicator.test_module(client, {"greynoiseFeedType": "Malicious"})
    assert "Invalid response from GreyNoise. Response: error" in str(err.value)


def test_test_module_feed_file_api_error(mocker):
    """
    test_module reports an API error from the feed file request, such as a query the API rejects.
    """
    client = new_client()
    mocker.patch.object(client, "test_connection", return_value={"message": "pong"})
    mocker.patch.object(client, "gnql_file", side_effect=GreyNoiseIndicator.exceptions.RequestFailure(400, "bad query"))
    with pytest.raises(Exception) as err:
        GreyNoiseIndicator.test_module(client, {"greynoiseFeedType": "Malicious", "greynoiseCustomQuery": "((("})
    assert "bad query" in str(err.value)


@pytest.mark.parametrize("input_data, expected_output", GET_IP_REPUTATION_SCORE_DATA)
def test_get_ip_reputation_score(input_data, expected_output):
    """
    Tests various combinations of GreyNoise classification data.
    """
    response = GreyNoiseIndicator.get_ip_reputation_score(input_data)
    assert response == expected_output


@pytest.mark.parametrize("input_data, expected_output", GET_IP_TAG_NAMES_DATA)
def test_get_ip_tag_names(input_data, expected_output):
    """
    Tests various combinations of GreyNoise classification data.
    """
    response = GreyNoiseIndicator.get_ip_tag_names(input_data)
    assert response == expected_output


@pytest.mark.parametrize("input_data, expected_output", FORMAT_TIMESTAMP_DATA)
def test_format_timestamp(input_data, expected_output):
    """
    Tests various combinations of GreyNoise classification data.
    """
    response = GreyNoiseIndicator.format_timestamp(input_data)
    assert response == expected_output


@pytest.mark.parametrize("input_data, tlp_color, expected_output", FORMAT_INDICATOR_DATA)
def test_format_indicator(input_data, tlp_color, expected_output):
    """
    Tests various combinations of GreyNoise classification data.
    """
    response = GreyNoiseIndicator.format_indicator(input_data, tlp_color)
    assert response == expected_output


@pytest.mark.parametrize("input_data, expected_output", BUILD_FEED_QUERY_DATA)
def test_build_feed_query(input_data, expected_output):
    """
    Tests various combinations of GreyNoise classification data.
    """
    response = GreyNoiseIndicator.build_feed_query(input_data)
    assert response == expected_output


@pytest.mark.parametrize("params, expected_output", GET_FEED_QUERY_DATA)
def test_get_feed_query(params, expected_output):
    """
    A custom query replaces the pre-built feed type, and the query scope applies to either.
    """
    assert GreyNoiseIndicator.get_feed_query(params) == expected_output


def test_get_feed_query_invalid_scope():
    """
    A scope that is not greynoise, community or personal raises and names the value.
    """
    with pytest.raises(GreyNoiseIndicator.DemistoException) as err:
        GreyNoiseIndicator.get_feed_query({"greynoiseFeedType": "Malicious", "greynoiseFeedScope": ["community", "everything"]})
    assert "Invalid Query Scope value(s): everything." in str(err.value)


def new_client():
    api_config = GreyNoiseIndicator.APIConfig("true_api_key", "dummy_server", 10, "proxy", False, "dummy_integration")
    return GreyNoiseIndicator.Client(api_config)


def test_get_indicators_command(mocker):
    """
    get_indicators_command downloads at most 25 rows of the feed file and formats them.
    """
    client = new_client()
    fake = serve_csv(VALID_CSV)
    mocker.patch.object(client, "gnql_file", side_effect=fake)
    response = GreyNoiseIndicator.get_indicators_command(client, {"greynoiseFeedType": "Malicious"})
    assert response.raw_response == COMMAND_OUTPUT
    assert fake.calls[0]["query"] == MALICIOUS_QUERY
    assert fake.calls[0]["limit"] == GreyNoiseIndicator.GET_INDICATORS_LIMIT
    assert fake.calls[0]["profile"] == GreyNoiseIndicator.FEED_PROFILE
    assert fake.calls[0]["format"] == "csv"


def test_get_indicators_command_custom_query_ignores_scope(mocker):
    """
    get_indicators_command requests the custom query as entered, not the feed type query, and ignores the scope.
    """
    client = new_client()
    fake = serve_csv(VALID_CSV)
    mocker.patch.object(client, "gnql_file", side_effect=fake)
    params = {"greynoiseFeedType": "Malicious", "greynoiseCustomQuery": "tags:Mirai", "greynoiseFeedScope": ["community"]}
    GreyNoiseIndicator.get_indicators_command(client, params)
    assert fake.calls[0]["query"] == "tags:Mirai"


def test_fetch_indicators_command_custom_query_ignores_scope(mocker):
    """
    fetch_indicators_command requests the custom query as entered, not the feed type query, and ignores the scope.
    """
    client = new_client()
    fake = serve_csv(VALID_CSV)
    mocker.patch.object(client, "gnql_file", side_effect=fake)
    params = {
        "greynoiseFeedType": "Malicious",
        "greynoiseCustomQuery": "tags:Mirai",
        "greynoiseFeedScope": ["greynoise", "personal"],
    }
    assert GreyNoiseIndicator.fetch_indicators_command(client, params) == COMMAND_OUTPUT
    assert fake.calls[0]["query"] == "tags:Mirai"


def test_fetch_indicators_command(mocker):
    """
    fetch_indicators_command downloads the whole feed file with no row limit.
    """
    client = new_client()
    fake = serve_csv(VALID_CSV)
    mocker.patch.object(client, "gnql_file", side_effect=fake)
    response = GreyNoiseIndicator.fetch_indicators_command(client, {})
    assert response == COMMAND_OUTPUT
    assert fake.calls[0]["limit"] is None


def test_fetch_indicators_waits_for_provisioning(mocker):
    """
    A provisioning (202) answer is retried after Retry-After until the file is ready.
    """
    client = new_client()
    fake = serve_csv(VALID_CSV, [file_result("provisioning", retry_after=5), file_result()])
    mocker.patch.object(client, "gnql_file", side_effect=fake)
    sleep = mocker.patch.object(GreyNoiseIndicator.time, "sleep")
    response = GreyNoiseIndicator.fetch_indicators(client, {})
    assert response == COMMAND_OUTPUT
    sleep.assert_called_once_with(5)


def test_fetch_indicators_provisioning_timeout(mocker):
    """
    A file still provisioning past the wait limit raises instead of returning no indicators.
    """
    client = new_client()
    fake = serve_csv(VALID_CSV, [file_result("provisioning", retry_after=600)])
    mocker.patch.object(client, "gnql_file", side_effect=fake)
    with pytest.raises(Exception) as err:
        GreyNoiseIndicator.fetch_indicators(client, {})
    assert "still building the feed file" in str(err.value)


def test_fetch_indicators_provisioning_attempt_limit(mocker):
    """
    Short Retry-After values cannot keep the wait going: it stops after PROVISIONING_MAX_ATTEMPTS requests.
    """
    client = new_client()
    attempts = GreyNoiseIndicator.PROVISIONING_MAX_ATTEMPTS
    fake = serve_csv(VALID_CSV, [file_result("provisioning", retry_after=1) for _ in range(attempts + 1)])
    mocker.patch.object(client, "gnql_file", side_effect=fake)
    sleep = mocker.patch.object(GreyNoiseIndicator.time, "sleep")
    with pytest.raises(Exception) as err:
        GreyNoiseIndicator.fetch_indicators(client, {})
    assert "still building the feed file" in str(err.value)
    assert len(fake.calls) == attempts
    assert sleep.call_count == attempts - 1


def test_fetch_indicators_missing_columns(mocker):
    """
    A file whose profile lacks a required column raises and names the column.
    """
    client = new_client()
    mocker.patch.object(
        client, "gnql_file", side_effect=serve_csv("source.ip,classification,first_seen,last_seen\n1.1.1.1,benign,,\n")
    )
    with pytest.raises(Exception) as err:
        GreyNoiseIndicator.fetch_indicators(client, {})
    assert "missing the columns: ip, tags." in str(err.value)


@pytest.mark.parametrize(
    "status_code, expected_output",
    [
        (401, "Unauthenticated. Check the configured API Key."),
        (429, "API Rate limit hit. Try after sometime."),
        (500, "The server encountered an internal error for GreyNoise and was unable to complete your request."),
    ],
)
def test_fetch_indicators_api_errors(status_code, expected_output, mocker):
    """
    API errors from the file endpoint are reported with the integration's messages.
    """
    client = new_client()
    mocker.patch.object(client, "gnql_file", side_effect=GreyNoiseIndicator.exceptions.RequestFailure(status_code, "error"))
    with pytest.raises(Exception) as err:
        GreyNoiseIndicator.fetch_indicators(client, {})
    assert str(err.value) == expected_output
