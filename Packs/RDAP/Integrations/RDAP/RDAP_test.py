import pytest
import demistomock as demisto
from CommonServerPython import *
from CommonServerUserPython import *
from RDAP import RDAPClient, parse_ip_response, parse_domain_response, build_results


@pytest.fixture
def client():
    return RDAPClient(base_url="https://rdap.org", verify=False)


def test_parse_domain_response():
    indicator = "example.com"
    response = {
        "events": [
            {"eventAction": "registration", "eventDate": "2021-01-01"},
            {"eventAction": "expiration", "eventDate": "2022-01-01"},
            {"eventAction": "last changed", "eventDate": "2021-06-01"},
        ],
        "secureDNS": {"delegationSigned": True},
    }
    domain, context, readable_output = parse_domain_response(indicator, response)

    assert domain.creation_date == "2021-01-01"
    assert domain.expiration_date == "2022-01-01"

    assert context == {
        "Value": indicator,
        "IndicatorType": "Domain",
        "RegistrationDate": "2021-01-01",
        "ExpirationDate": "2022-01-01",
        "LastChangedDate": "2021-06-01",
        "SecureDNS": "True",
    }

    assert readable_output == tableToMarkdown(
        f"RDAP Information for {indicator}",
        [
            {"Field": "Registration Date", "Value": "2021-01-01"},
            {"Field": "Expiration Date", "Value": "2022-01-01"},
            {"Field": "Secure DNS", "Value": True},
        ],
    )


def test_parse_ip_response():
    indicator = "8.8.8.8"
    response = {
        "ipVersion": "v4",
        "country": "US",
        "remarks": [{"title": "description", "description": ["Google Public DNS"]}],
        "entities": [
            {
                "roles": ["abuse"],
                "vcardArray": [
                    "vcard",
                    [
                        [
                            "adr",
                            {"label": "1600 Amphitheatre Parkway, Mountain View, CA, 94043, US"},
                            "text",
                            ["", "", "", "", "", "", ""],
                        ],
                        ["fn", {}, "text", "Google LLC"],
                        ["email", {}, "text", "abuse@google.com"],
                        ["tel", {}, "uri", "+15559876543"],
                    ],
                ],
            }
        ],
    }

    ip, context, readable_output = parse_ip_response(indicator, response)

    assert ip.ip_type == "IP"
    assert ip.geo_country == "US"
    assert ip.description == "Google Public DNS"
    assert ip.registrar_abuse_address == "1600 Amphitheatre Parkway, Mountain View, CA, 94043, US"
    assert ip.registrar_abuse_name == "Google LLC"

    assert context == {
        "Value": indicator,
        "IndicatorType": "IP",
        "RegistrarAbuseAddress": "1600 Amphitheatre Parkway, Mountain View, CA, 94043, US",
        "RegistrarAbuseName": "Google LLC",
        "RegistrarAbuseEmail": "abuse@google.com",
    }

    assert readable_output == tableToMarkdown(
        f"RDAP Information for {indicator}",
        [
            {"Field": "Abuse Address", "Value": "1600 Amphitheatre Parkway, Mountain View, CA, 94043, US"},
            {"Field": "Abuse Name", "Value": "Google LLC"},
            {"Field": "Abuse Email", "Value": "abuse@google.com"},
        ],
    )


def test_build_results(mocker):
    # Create mock client
    mock_client = mocker.Mock(reliability=DBotScoreReliability.A)
    mock_client.rdap_query.return_value = {
        "ipVersion": "v4",
        "country": "US",
        "remarks": [{"title": "description", "description": ["Test IP"]}],
        "entities": [
            {
                "roles": ["abuse"],
                "vcardArray": [
                    "vcard",
                    [
                        ["adr", {"label": "123 Test St, Test City, TC, 12345, US"}, "text", ["", "", "", "", "", "", ""]],
                        ["fn", {}, "text", "Test Corp"],
                        ["email", {}, "text", "abuse@test.com"],
                        ["tel", {}, "uri", "+15551234567"],
                    ],
                ],
            }
        ],
    }

    # Test basic functionality
    indicators = ["192.168.1.1", "192.168.0.1"]
    results = build_results(
        client=mock_client, parse_command=parse_ip_response, indicators=indicators, outputs_prefix="IP", command="ip"
    )

    # Verify results
    assert len(results) == 2
    assert mock_client.rdap_query.call_count == 2
    assert mock_client.rdap_query.call_args_list[0][1] == {"indicator_type": "ip", "value": "192.168.1.1"}
    assert mock_client.rdap_query.call_args_list[1][1] == {"indicator_type": "ip", "value": "192.168.0.1"}

    # Verify command results structure
    for i, result in enumerate(results):
        assert result.outputs_prefix == "RDAP.IP"
        assert result.outputs_key_field == "IP"
        assert result.outputs["Value"] == indicators[i]
        assert result.outputs["IndicatorType"] == "IP"
        assert result.indicator.ip == indicators[i]

    # Test handling of 404 errors
    mock_client.rdap_query.side_effect = DemistoException("Not found", res=mocker.Mock(status_code=404))

    results = build_results(
        client=mock_client, parse_command=parse_ip_response, indicators=["192.168.0.1"], outputs_prefix="IP", command="ip"
    )

    assert len(results) == 1
    assert "Indicator Not Found" in results[0].readable_output

    # Test handling of other errors
    mock_error_response = mocker.Mock()
    mock_error_response.status_code = 500
    mock_error = DemistoException("Server error", res=mock_error_response)
    mock_client.rdap_query.side_effect = mock_error

    with pytest.raises(DemistoException) as excinfo:
        build_results(
            client=mock_client, parse_command=parse_ip_response, indicators=["192.168.0.1"], outputs_prefix="IP", command="ip"
        )

    # Verify that the exception raised is the same one we created
    assert excinfo.value == mock_error
    assert excinfo.value.res.status_code == 500


def test_main(mocker):
    import RDAP

    mocker.patch.object(demisto, "args", return_value={"domain": "example.com"})
    mocker.patch.object(demisto, "command", return_value="domain")
    mocker.patch.object(demisto, "results")
    mocker.patch.object(
        RDAPClient,
        "rdap_query",
        return_value={
            "events": [
                {"eventAction": "registration", "eventDate": "2021-01-01"},
                {"eventAction": "expiration", "eventDate": "2022-01-01"},
                {"eventAction": "last changed", "eventDate": "2021-06-01"},
            ],
            "secureDNS": {"delegationSigned": True},
        },
    )

    RDAP.main()

    assert demisto.results.called
    demisto.results.reset_mock()

    # Test 404 response
    mocker.patch.object(demisto, "args", return_value={"domain": "nonexistent.com"})
    mocker.patch.object(RDAPClient, "rdap_query", side_effect=DemistoException("Not found", res=mocker.Mock(status_code=404)))

    RDAP.main()

    assert demisto.results.called
    result = demisto.results.call_args[0][0]
    assert "Indicator Not Found" in result["HumanReadable"]


# Trimmed from the real response of https://rdap.arin.net/registry/ip/8.8.8.8.
ARIN_ADDRESS = "1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States"
ARIN_RESPONSE = {
    "handle": "NET-8-8-8-0-2",
    "ipVersion": "v4",
    "name": "GOGL",
    "entities": [
        {
            "handle": "GOGL",
            "roles": ["registrant"],
            "vcardArray": [
                "vcard",
                [
                    ["version", {}, "text", "4.0"],
                    ["fn", {}, "text", "Google LLC"],
                    ["adr", {"label": ARIN_ADDRESS}, "text", ["", "", "", "", "", "", ""]],
                    ["kind", {}, "text", "org"],
                ],
            ],
            "entities": [
                {
                    "handle": "ABUSE5250-ARIN",
                    "roles": ["abuse"],
                    "vcardArray": [
                        "vcard",
                        [
                            ["version", {}, "text", "4.0"],
                            ["adr", {"label": ARIN_ADDRESS}, "text", ["", "", "", "", "", "", ""]],
                            ["fn", {}, "text", "Abuse"],
                            ["org", {}, "text", "Google Inc."],
                            ["kind", {}, "text", "group"],
                            ["email", {}, "text", "network-abuse@google.com"],
                            ["tel", {"type": ["work", "voice"]}, "text", "+1-650-253-0000"],
                        ],
                    ],
                }
            ],
        }
    ],
}


def test_parse_ip_response_nested_abuse_entity():
    """
    Given: An ARIN response, where the abuse contact is nested inside the registrant entity.
    When: Parsing the IP response.
    Then: The abuse details come from the nested contact and the organization name from the registrant.
    """
    ip, context, readable_output = parse_ip_response("8.8.8.8", ARIN_RESPONSE)

    assert context == {
        "Value": "8.8.8.8",
        "IndicatorType": "IP",
        "RegistrarAbuseAddress": ARIN_ADDRESS,
        "RegistrarAbuseName": "Abuse",
        "RegistrarAbuseEmail": "network-abuse@google.com",
    }
    assert ip.registrar_abuse_phone == "+1-650-253-0000"
    assert ip.organization_name == "Google LLC"
    assert "network-abuse@google.com" in readable_output


def test_parse_ip_response_prefers_top_level_abuse_entity():
    """
    Given: A response with a nested abuse contact followed by a top-level one that has no address label.
    When: Parsing the IP response.
    Then: The top-level abuse contact is used and the missing label does not fail the command.
    """
    top_level = {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Top"], ["adr", {}, "text", [""]]]]}

    ip, context, _ = parse_ip_response("8.8.8.8", {"entities": [*ARIN_RESPONSE["entities"], top_level]})

    assert context["RegistrarAbuseName"] == "Top"
    assert context["RegistrarAbuseAddress"] == ""
    assert ip.organization_name == "Top"


def test_parse_ip_response_without_abuse_entity():
    """
    Given: A response whose only entity is a registrant.
    When: Parsing the IP response.
    Then: The abuse fields are empty.
    """
    _, context, _ = parse_ip_response("8.8.8.8", {"entities": [{"roles": ["registrant"]}]})

    assert context["RegistrarAbuseName"] is None
    assert context["RegistrarAbuseEmail"] is None


@pytest.mark.parametrize(
    "command, parse_command, response",
    [
        ("ip", parse_ip_response, ARIN_RESPONSE),
        ("domain", parse_domain_response, {"handle": "H", "events": [], "secureDNS": {"delegationSigned": True}}),
    ],
)
def test_build_results_returns_full_raw_response(client, requests_mock, command, parse_command, response):
    """
    Given: An RDAP server response.
    When: Building the command results.
    Then: The raw response is the full server response and not the parsed context.
    """
    requests_mock.get(f"https://rdap.org/{command}/value", json=response)

    results = build_results(client, parse_command, ["value"], "Prefix", command)

    assert results[0].to_context()["Contents"] == response


def test_build_results_http_404(client, requests_mock):
    """
    Given: An RDAP server that returns HTTP 404 with an empty body.
    When: Building the command results through the real HTTP client.
    Then: A "not found" result is returned instead of an error.
    """
    requests_mock.get("https://rdap.org/ip/192.0.2.1", status_code=404)

    results = build_results(client, parse_ip_response, ["192.0.2.1"], "IP", "ip")

    assert "Indicator Not Found" in results[0].readable_output


def test_main_uses_instance_params(mocker, requests_mock):
    """
    Given: An instance with a custom base URL, certificate, proxy URL and reliability configuration.
    When: Running the ip command.
    Then: The request and the DBot score use the configured values.
    """
    import RDAP

    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "base_url": "https://rdap.example.com",
            "insecure": True,
            "proxy": True,
            "proxy_url": "http://proxy.example.com:1080",
            "integrationReliability": "C - Fairly reliable",
        },
    )
    mocker.patch.object(demisto, "args", return_value={"ip": "8.8.8.8"})
    mocker.patch.object(demisto, "command", return_value="ip")
    results = mocker.patch.object(demisto, "results")
    request = requests_mock.get("https://rdap.example.com/ip/8.8.8.8", json=ARIN_RESPONSE)

    RDAP.main()

    assert request.last_request.verify is False
    assert request.last_request.proxies["https"] == "http://proxy.example.com:1080"
    dbot_score = results.call_args[0][0]["EntryContext"][Common.DBotScore.get_context_path()]
    assert dbot_score[0]["Reliability"] == "C - Fairly reliable"
