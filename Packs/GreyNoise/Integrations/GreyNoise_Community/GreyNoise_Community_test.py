import json

import demistomock as demisto
import GreyNoise_Community
import pytest
from test_data.input_data import (  # type: ignore
    get_ip_context_data_data,
    get_ip_reputation_score_data,
    ip_reputation_command_data,
    real_api_sample_business_service,
    real_api_sample_null_found,
    test_module_data,
    get_ip_tag_names_data,
    valid_ip_response,
    valid_ip_response_expected,
    community_dataset_forbidden_response,
)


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


@pytest.mark.parametrize("input_data, expected_output", get_ip_reputation_score_data)
def test_get_ip_reputation_score(input_data, expected_output):
    """
    Tests various combinations of GreyNoise classification data.
    """
    response = GreyNoise_Community.get_ip_reputation_score(input_data)
    assert response == expected_output


@pytest.mark.parametrize("api_key, api_response, status_code, expected_output", test_module_data)
def test_test_module(api_key, api_response, status_code, expected_output, mocker):
    """
    Tests test_module for GreyNoise integration.
    """
    api_config = GreyNoise_Community.APIConfig(api_key, "dummy_server", 10, "proxy", False, "dummy_integration")
    client = GreyNoise_Community.Client(api_config)
    if isinstance(api_key, str) and api_key == "true_key":
        dummy_response = DummyResponse({"Content-Type": "application/json"}, json.dumps(api_response), status_code)
        mocker.patch("requests.Session.get", return_value=dummy_response)
        response = GreyNoise_Community.test_module(client)
        assert response == expected_output
    else:
        dummy_response = DummyResponse({}, api_response, status_code)
        mocker.patch("requests.Session.get", return_value=dummy_response)
        with pytest.raises(Exception) as err:
            _ = GreyNoise_Community.test_module(client)
        assert str(err.value) == expected_output


@pytest.mark.parametrize(
    "args, test_scenario, api_response, status_code, expected_output",
    ip_reputation_command_data,
)
def test_ip_reputation_command(args, test_scenario, api_response, status_code, expected_output, mocker):
    """
    Tests various combinations of vald and invalid responses for IPReputation command.
    """
    api_config = GreyNoise_Community.APIConfig(
        api_key="true_api_key",
        api_server="dummy_server",
        cache_ttl=10,
        proxy="proxy",
        use_cache=False,
        integration_name="dummy_integration",
    )
    client = GreyNoise_Community.Client(api_config)
    dummy_response = DummyResponse({"Content-Type": "application/json"}, json.dumps(api_response), status_code)
    reliability = "B - Usually reliable"
    if test_scenario == "positive":
        mocker.patch("requests.Session.get", return_value=dummy_response)
        response = GreyNoise_Community.ip_reputation_command(client, args, reliability)
        assert response[0].outputs == expected_output
    else:
        mocker.patch("requests.Session.get", return_value=dummy_response)
        with pytest.raises(Exception) as err:
            _ = GreyNoise_Community.ip_reputation_command(client, args, reliability)
        assert str(err.value) == expected_output


@pytest.mark.parametrize("input_data, expected_output", get_ip_context_data_data)
def test_get_ip_context_data(input_data, expected_output):
    """
    Tests get_ip_context_data function.
    """
    response = GreyNoise_Community.get_ip_context_data(input_data)
    assert response == expected_output


@pytest.mark.parametrize("input_data, expected_output", get_ip_tag_names_data)
def test_get_ip_tag_names(input_data, expected_output):
    """
    Tests get_ip_tag_names function.
    """
    response = GreyNoise_Community.get_ip_tag_names(input_data)
    assert response == expected_output


def test_main_success(mocker):
    """
    When main function called test function should call.
    """
    import GreyNoise_Community

    mocker.patch.object(demisto, "params", return_value={"api_key": "abc123"})
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(GreyNoise_Community, "test_module", return_value="ok")
    GreyNoise_Community.main()
    assert GreyNoise_Community.test_module.called


def test_ip_reputation_command_real_null_found_response(mocker):
    """
    Business service intelligence with found=null means the data is not included
    in the current license.
    """
    api_config = GreyNoise_Community.APIConfig(
        api_key="true_api_key",
        api_server="dummy_server",
        cache_ttl=10,
        proxy="proxy",
        use_cache=False,
        integration_name="dummy_integration",
    )
    client = GreyNoise_Community.Client(api_config)
    dummy_response = DummyResponse({"Content-Type": "application/json"}, json.dumps(real_api_sample_null_found), 200)
    mocker.patch("requests.Session.get", return_value=dummy_response)

    response = GreyNoise_Community.ip_reputation_command(client, {"ip": "1.2.3.4"}, "B - Usually reliable")

    assert len(response) == 1
    assert response[0].outputs["address"] == "1.2.3.4"
    assert (
        response[0].outputs["business_service_intelligence"]["business_service_status"]
        == GreyNoise_Community.BUSINESS_SERVICE_LICENSE_MESSAGE
    )
    assert response[0].outputs["business_service_intelligence"]["found"] is None
    assert GreyNoise_Community.BUSINESS_SERVICE_LICENSE_MESSAGE in response[0].readable_output
    assert "Not Associated with a Business Service" not in response[0].readable_output


def test_ip_reputation_command_real_business_service_response(mocker):
    """
    A known business service with no scanner activity is Good and is not mass-internet scanning.
    """
    api_config = GreyNoise_Community.APIConfig(
        api_key="true_api_key",
        api_server="dummy_server",
        cache_ttl=10,
        proxy="proxy",
        use_cache=False,
        integration_name="dummy_integration",
    )
    client = GreyNoise_Community.Client(api_config)
    dummy_response = DummyResponse({"Content-Type": "application/json"}, json.dumps(real_api_sample_business_service), 200)
    mocker.patch("requests.Session.get", return_value=dummy_response)

    response = GreyNoise_Community.ip_reputation_command(client, {"ip": "5.6.7.8"}, "B - Usually reliable")

    assert len(response) == 1
    result = response[0]
    assert result.outputs["address"] == "5.6.7.8"
    assert result.outputs["business_service_intelligence"]["found"] is True
    assert result.outputs["business_service_intelligence"]["name"] == "Cloudflare Public DNS"
    assert result.outputs["business_service_intelligence"]["trust_level"] == "1"
    assert result.outputs["internet_scanner_intelligence"]["found"] is False
    assert "Reputation: Good" in result.readable_output
    assert "Belongs to Common Business Service: Cloudflare Public DNS" in result.readable_output
    assert "1 - Reasonably Ignore" in result.readable_output
    assert "No Mass-Internet Scanning Observed" in result.readable_output
    assert result.indicator.dbot_score.score == 1


def build_community_client():
    """Build a client the way main() does, with the response cache off."""
    api_config = GreyNoise_Community.APIConfig(
        api_key="true_api_key",
        proxy="proxy",
        use_cache=False,
        integration_name="dummy_integration",
    )
    return GreyNoise_Community.Client(api_config)


def test_client_ip_queries_global_dataset_without_workspace_labels(mocker):
    """
    Given a Community API key,
    When the client looks up an IP,
    Then it calls the v3 IP endpoint without workspace_labels, which a Community key may not send.
    """
    client = build_community_client()
    dummy_response = DummyResponse({"Content-Type": "application/json"}, json.dumps(valid_ip_response), 200)
    get_mock = mocker.patch("requests.Session.get", return_value=dummy_response)

    response = client.ip("71.6.135.131")

    assert response["ip"] == "71.6.135.131"
    url = get_mock.call_args[0][0]
    params = get_mock.call_args[1]["params"]
    assert url == f"{client.config.api_server}/v3/ip/71.6.135.131"
    assert "workspace_labels" not in params


def test_ip_reputation_command_community_key_response(mocker):
    """
    Given a Community API key and a found IP,
    When the ip command runs,
    Then it returns the IP context and the request has no workspace_labels.
    """
    client = build_community_client()
    dummy_response = DummyResponse({"Content-Type": "application/json"}, json.dumps(valid_ip_response), 200)
    get_mock = mocker.patch("requests.Session.get", return_value=dummy_response)

    response = GreyNoise_Community.ip_reputation_command(client, {"ip": "71.6.135.131"}, "B - Usually reliable")

    assert len(response) == 1
    assert response[0].outputs == valid_ip_response_expected
    assert response[0].indicator.dbot_score.score == 1
    assert "workspace_labels" not in get_mock.call_args[1]["params"]


def test_ip_reputation_command_community_dataset_forbidden(mocker):
    """
    Given the API refuses the lookup with a 403,
    When the ip command runs,
    Then it raises an error that names the status code and the API's reason.
    """
    client = build_community_client()
    dummy_response = DummyResponse({"Content-Type": "application/json"}, json.dumps(community_dataset_forbidden_response), 403)
    mocker.patch("requests.Session.get", return_value=dummy_response)

    with pytest.raises(Exception) as err:
        GreyNoise_Community.ip_reputation_command(client, {"ip": "8.8.8.8"}, "B - Usually reliable")

    assert str(err.value) == GreyNoise_Community.EXCEPTION_MESSAGES["INVALID_RESPONSE"].format(
        (403, community_dataset_forbidden_response)
    )


def test_test_module_runs_ip_lookup(mocker):
    """
    Given a valid Community API key,
    When the Test button runs,
    Then it pings the API and also looks up an IP without workspace_labels.
    """
    client = build_community_client()
    ping_response = DummyResponse({"Content-Type": "application/json"}, json.dumps({"message": "pong"}), 200)
    ip_response = DummyResponse({"Content-Type": "application/json"}, json.dumps({"ip": "8.8.8.8"}), 200)
    get_mock = mocker.patch("requests.Session.get", side_effect=[ping_response, ip_response])

    assert GreyNoise_Community.test_module(client) == "ok"

    urls = [call[0][0] for call in get_mock.call_args_list]
    assert urls == [f"{client.config.api_server}/ping", f"{client.config.api_server}/v3/ip/8.8.8.8"]
    assert "workspace_labels" not in get_mock.call_args_list[1][1]["params"]


def test_test_module_fails_when_ip_lookup_forbidden(mocker):
    """
    Given a key that the ping endpoint accepts but the IP endpoint refuses,
    When the Test button runs,
    Then the test fails with the API's reason instead of returning ok.
    """
    client = build_community_client()
    mocker.patch.object(demisto, "command", return_value="test-module")
    ping_response = DummyResponse({"Content-Type": "application/json"}, json.dumps({"message": "pong"}), 200)
    forbidden_response = DummyResponse(
        {"Content-Type": "application/json"}, json.dumps(community_dataset_forbidden_response), 403
    )
    mocker.patch("requests.Session.get", side_effect=[ping_response, forbidden_response])

    with pytest.raises(Exception) as err:
        GreyNoise_Community.test_module(client)

    assert str(err.value) == GreyNoise_Community.EXCEPTION_MESSAGES["COMMAND_FAIL"].format(
        "test-module", str(community_dataset_forbidden_response)
    )
