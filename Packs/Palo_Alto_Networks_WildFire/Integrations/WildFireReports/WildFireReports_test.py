import base64

import demistomock as demisto
import pytest
import requests_mock


def test_wildfire_report(mocker):
    """
    Given:
        A sha256 represents a file uploaded to WildFire.
    When:
        internal-wildfire-get-report command is running.
    Then:
        Ensure that the command is running as expected.
    """
    mock_sha256 = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
    mocker.patch.object(demisto, "command", return_value="internal-wildfire-get-report")
    mocker.patch.object(demisto, "params", return_value={"server": "https://test.com/", "token": "123456"})
    mocker.patch.object(demisto, "args", return_value={"sha256": mock_sha256})

    with open("test_data/response.pdf", "rb") as file:
        file_content = b""
        while byte := file.read(1):
            file_content += byte

        mocker.patch("WildFireReports.fileResult", return_value=file_content)  # prevent file creation
        demisto_mock = mocker.patch.object(demisto, "results")

    with requests_mock.Mocker() as m:
        m.post("https://test.com/publicapi/get/report", content=file_content)

        import WildFireReports

        WildFireReports.main()

    assert demisto_mock.call_args_list[0][0][0]["data"] == base64.b64encode(file_content).decode()


def test_report_not_found(mocker):
    """
    Given:
        A sha256 represents a file not uploaded to WildFire.
    When:
        internal-wildfire-get-report command is running.
    Then:
        Ensure that the command is running as expected.
    """
    mock_sha256 = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567891"
    mocker.patch.object(demisto, "command", return_value="internal-wildfire-get-report")
    mocker.patch.object(demisto, "params", return_value={"server": "https://test.com/", "token": "123456"})
    mocker.patch.object(demisto, "args", return_value={"sha256": mock_sha256})
    demisto_mock = mocker.patch.object(demisto, "results")

    with requests_mock.Mocker() as m:
        m.post("https://test.com/publicapi/get/report", status_code=404)

        import WildFireReports

        WildFireReports.main()

    assert demisto_mock.call_args[0][0] == {"status": "not found"}


def test_incorrect_sha256(mocker):
    """
    Given:
        An incorrect sha256.
    When:
        internal-wildfire-get-report command is running.
    Then:
        Ensure that the command is running as expected.
    """
    mock_sha256 = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef123456789"  # The length is 63 insteadof 64
    mocker.patch.object(demisto, "command", return_value="internal-wildfire-get-report")
    mocker.patch.object(demisto, "params", return_value={"server": "https://test.com/", "token": "123456"})
    mocker.patch.object(demisto, "args", return_value={"sha256": mock_sha256})
    demisto_mock = mocker.patch.object(demisto, "results")
    expected_description_error = "Failed to download report.\nError:\nInvalid hash. Only SHA256 are supported."

    import WildFireReports

    WildFireReports.main()

    assert demisto_mock.call_args_list[0].args[0].get("error", {}).get("description") == expected_description_error


def test_incorrect_authorization(mocker):
    """
    Given:
        An incorrect API token.
    When:
        test-module command is running.
    Then:
        Ensure that the command is running as expected.
    """
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(demisto, "params", return_value={"server": "https://test.com/", "token": "incorrect api token"})
    demisto_mock = mocker.patch.object(demisto, "results")
    expected_description_error = "Authorization Error: make sure API Key is correctly set"

    with requests_mock.Mocker() as m:
        m.post("https://test.com/publicapi/get/report", status_code=401)

        import WildFireReports

        WildFireReports.main()

    assert demisto_mock.call_args_list[0].args[0] == expected_description_error


def test_empty_api_token(mocker):
    """
    Given:
        An empty API token.
    When:
        test-module command is running.
    Then:
        Ensure that the command is running as expected.
    """
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(demisto, "params", return_value={"server": "https://test.com/", "token": ""})
    mocker.patch.object(demisto, "getLicenseCustomField", return_value=None)
    demisto_mock = mocker.patch("WildFireReports.return_error")

    expected_description_error = (
        "Authorization Error: It's seems that the token is empty and you have not a "
        "TIM license that is up-to-date, Please fill the token or update your TIM license "
        "and try again."
    )
    import WildFireReports

    WildFireReports.main()

    assert demisto_mock.call_args_list[0].args[0] == expected_description_error


def test_user_secrets():
    import WildFireReports

    client = WildFireReports.Client(token="%%This_is_API_key%%", base_url="url")
    res = WildFireReports.LOG(client.token)
    assert "%%This_is_API_key%%" not in res


@pytest.mark.parametrize(
    "platform_to_return,expected_agent",
    [("xsoar", "xsoartim"), ("x2", "xdr")],
)
def test_agent_config(mocker, platform_to_return, expected_agent):
    """
    Given:
        Case 1: Platform type is xsoar (on prem or cloud)
        Case 2: Platform type is x2 (xsiam)

    When:
        Setting the default 'agent' param for the calls made by the WildFireReports module

    Then:
        Case 1: Ensure the calls have the 'xsoartim' agent set
        Case 2: Ensure the calls have the 'xdr' agent set
    """
    demisto_version_res = {"platform": platform_to_return}

    mocker.patch.object(demisto, "demistoVersion", return_value=demisto_version_res)
    mocker.patch("CommonServerPython.get_demisto_version", return_value=demisto_version_res)
    mocker.patch("WildFireReports.get_demisto_version", return_value=demisto_version_res)
    get_file_call = mocker.patch("CommonServerPython.BaseClient._http_request")
    import WildFireReports

    client = WildFireReports.Client(token="%%This_is_API_key%%", base_url="url")

    client.get_file_report(file_hash="hash")
    get_file_call.assert_called_with(
        "POST",
        url_suffix="/get/report",
        params={
            "apikey": "%%This_is_API_key%%",
            "agent": expected_agent,
            "format": "pdf",
            "hash": "hash",
        },
        resp_type="response",
        ok_codes=(200, 401, 404),
    )


@pytest.mark.parametrize(
    "agent,expected_agent",
    [
        ("auto", "xsoartim"),
        ("xdr", "xdr"),
        ("pcc", "pcc"),
        ("prismaaccessapi", "prismaaccessapi"),
        ("other", "other"),
        ("custom_value", "custom_value"),
    ],
)
def test_agent_override(mocker, agent, expected_agent):
    """
    Given:
        Various agent override values from the integration configuration.

    When:
        Creating a Client with the agent parameter.

    Then:
        Ensure the correct agent value is used in API calls.
    """
    demisto_version_res = {"platform": "xsoar"}
    mocker.patch.object(demisto, "demistoVersion", return_value=demisto_version_res)
    mocker.patch("CommonServerPython.get_demisto_version", return_value=demisto_version_res)
    mocker.patch("WildFireReports.get_demisto_version", return_value=demisto_version_res)
    get_file_call = mocker.patch("CommonServerPython.BaseClient._http_request")
    import WildFireReports

    client = WildFireReports.Client(token="%%This_is_API_key%%", base_url="url", agent=agent)

    client.get_file_report(file_hash="hash")
    get_file_call.assert_called_with(
        "POST",
        url_suffix="/get/report",
        params={
            "apikey": "%%This_is_API_key%%",
            "agent": expected_agent,
            "format": "pdf",
            "hash": "hash",
        },
        resp_type="response",
        ok_codes=(200, 401, 404),
    )


# ---------------------------------------------------------------------------
# OAuth2 (Strata Cloud Manager service account) authentication
# ---------------------------------------------------------------------------

OAUTH_PARAMS = {
    "server": "https://test.com/",
    "client_credentials": {"identifier": "client-id", "password": "client-secret"},
    "tsg_id": "123",
    "auth_url": "https://auth.example.com/token",
}
SHA256 = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"


@pytest.fixture
def oauth_context(mocker):
    import WildFireReports

    context: dict = {}
    mocker.patch.object(WildFireReports, "get_integration_context", side_effect=lambda: context)
    mocker.patch.object(WildFireReports, "set_integration_context", side_effect=lambda value: context.update(value))
    return context


def test_oauth_report_uses_bearer_and_no_apikey(mocker, oauth_context):
    """
    Given: Client ID, Client Secret and TSG ID, and a license token.
    When:  internal-wildfire-get-report runs.
    Then:  A token is generated with the client_credentials grant, the report call sends the Bearer header,
           no apikey/agent is sent, and the license token is not read.
    """
    mocker.patch.object(demisto, "command", return_value="internal-wildfire-get-report")
    mocker.patch.object(demisto, "params", return_value=OAUTH_PARAMS)
    mocker.patch.object(demisto, "args", return_value={"sha256": SHA256})
    mock_license = mocker.patch.object(demisto, "getLicenseCustomField", return_value="license-token")
    demisto_mock = mocker.patch.object(demisto, "results")

    with requests_mock.Mocker() as m:
        token_mock = m.post("https://auth.example.com/token", json={"access_token": "token-1", "expires_in": 900})
        report_mock = m.post("https://test.com/publicapi/get/report", content=b"pdf")

        import WildFireReports

        WildFireReports.main()

    assert token_mock.last_request.text == (
        "client_id=client-id&client_secret=client-secret&grant_type=client_credentials&scope=tsg_id%3A123"
    )
    assert "Authorization" not in token_mock.last_request.headers
    assert report_mock.last_request.headers["Authorization"] == "Bearer token-1"
    assert "apikey" not in report_mock.last_request.qs
    assert "agent" not in report_mock.last_request.qs
    assert report_mock.last_request.qs["hash"] == [SHA256]
    mock_license.assert_not_called()
    assert demisto_mock.call_args_list[0][0][0]["data"] == base64.b64encode(b"pdf").decode()


def test_oauth_report_refreshes_once_on_401(mocker, oauth_context):
    """
    Given: OAuth2 mode with a cached token that WildFire rejects.
    When:  Requesting a report.
    Then:  A new token is generated and the request is retried once.
    """
    import time

    import WildFireReports

    client = WildFireReports.Client(
        base_url="https://test.com/publicapi", headers={}, **WildFireReports.get_oauth_params(OAUTH_PARAMS)
    )
    oauth_context[WildFireReports.OAUTH_CONTEXT_KEY] = {
        "access_token": "stale",
        "expires_at": int(time.time()) + 600,
        "fingerprint": client.oauth_fingerprint,
    }

    with requests_mock.Mocker() as m:
        m.post("https://auth.example.com/token", json={"access_token": "fresh"})
        report_mock = m.post(
            "https://test.com/publicapi/get/report", [{"status_code": 401}, {"status_code": 200, "content": b"pdf"}]
        )

        res = client.get_file_report(SHA256)

    assert res.status_code == 200
    assert [r.headers["Authorization"] for r in report_mock.request_history] == ["Bearer stale", "Bearer fresh"]


def test_oauth_token_error(mocker, oauth_context):
    """
    Given: OAuth2 mode with invalid client credentials.
    When:  Requesting an access token.
    Then:  A clear error is raised.
    """
    import WildFireReports

    client = WildFireReports.Client(
        base_url="https://test.com/publicapi", headers={}, **WildFireReports.get_oauth_params(OAUTH_PARAMS)
    )

    with requests_mock.Mocker() as m:
        m.post("https://auth.example.com/token", status_code=401, text="invalid_client")
        with pytest.raises(WildFireReports.DemistoException, match="Verify the Client ID, Client Secret, and TSG ID"):
            client.get_access_token()


@pytest.mark.parametrize(
    "params, expected",
    [
        pytest.param({}, {}, id="not_configured"),
        pytest.param({"client_credentials": {"identifier": "null", "password": "****"}, "tsg_id": ""}, {}, id="sentinels"),
        pytest.param(
            {"client_credentials": {"identifier": "id", "password": "secret"}, "tsg_id": "1"},
            {
                "client_id": "id",
                "client_secret": "secret",
                "tsg_id": "1",
                "auth_url": "https://auth.apps.paloaltonetworks.com/am/oauth2/access_token",
            },
            id="configured_default_url",
        ),
    ],
)
def test_get_oauth_params(params, expected):
    """
    Given: Various OAuth2 configurations.
    When:  Reading the OAuth2 parameters.
    Then:  The parameters are returned only when all three values are set.
    """
    import WildFireReports

    assert WildFireReports.get_oauth_params(params) == expected


def test_get_oauth_params_partial():
    """
    Given: Only a TSG ID.
    When:  Reading the OAuth2 parameters.
    Then:  A clear error naming the missing fields is raised.
    """
    import WildFireReports

    with pytest.raises(WildFireReports.DemistoException, match="Missing: Client ID, Client Secret"):
        WildFireReports.get_oauth_params({"tsg_id": "123"})


def _oauth_client():
    import WildFireReports

    return WildFireReports.Client(
        base_url="https://test.com/publicapi", headers={}, **WildFireReports.get_oauth_params(OAUTH_PARAMS)
    )


def test_oauth_report_new_token_401_is_not_retried(mocker, oauth_context):
    """
    Given: OAuth2 mode with no cached token, and WildFire rejecting the token (no API key bound to the service account).
    When:  Requesting a report.
    Then:  One token is generated and the report request is sent once, without a retry.
    """
    client = _oauth_client()

    with requests_mock.Mocker() as m:
        token_mock = m.post("https://auth.example.com/token", json={"access_token": "fresh"})
        report_mock = m.post("https://test.com/publicapi/get/report", status_code=401)

        res = client.get_file_report(SHA256)

    assert res.status_code == 401
    assert token_mock.call_count == 1
    assert report_mock.call_count == 1


def test_oauth_short_lived_token_is_cached(mocker, oauth_context):
    """
    Given: The auth server returns a token valid for only 60 seconds.
    When:  A later run asks for a token 20 seconds after it was issued.
    Then:  The cached token is reused.
    """
    import WildFireReports

    mock_time = mocker.patch.object(WildFireReports.time, "time", return_value=1000)
    with requests_mock.Mocker() as m:
        token_mock = m.post("https://auth.example.com/token", json={"access_token": "short", "expires_in": 60})
        _oauth_client().get_access_token()
        mock_time.return_value = 1020
        assert _oauth_client().get_access_token() == "short"

    assert token_mock.call_count == 1
    assert oauth_context[WildFireReports.OAUTH_CONTEXT_KEY]["refresh_at"] == 1030


def test_oauth_test_module_token_error_is_readable(mocker, oauth_context):
    """
    Given: OAuth2 mode with invalid client credentials.
    When:  Running test-module.
    Then:  A readable authentication error is returned, and the report endpoint is not called.
    """
    import WildFireReports

    with requests_mock.Mocker() as m:
        m.post("https://auth.example.com/token", status_code=401, text="invalid_client")
        report_mock = m.post("https://test.com/publicapi/get/report", content=b"pdf")

        result = WildFireReports.test_module(_oauth_client())

    assert result.startswith("Authentication Error:")
    assert "Verify the Client ID, Client Secret, and TSG ID" in result
    assert not report_mock.called


def test_oauth_test_module_unbound_service_account(mocker, oauth_context):
    """
    Given: OAuth2 mode with valid credentials, but WildFire rejecting the token.
    When:  Running test-module.
    Then:  One token is generated and the error points at the service account binding.
    """
    import WildFireReports

    with requests_mock.Mocker() as m:
        token_mock = m.post("https://auth.example.com/token", json={"access_token": "fresh"})
        report_mock = m.post("https://test.com/publicapi/get/report", status_code=401)

        result = WildFireReports.test_module(_oauth_client())

    assert "bound to the service account" in result
    assert token_mock.call_count == 1
    assert report_mock.call_count == 1


def test_oauth_report_401_description(mocker, oauth_context):
    """
    Given: OAuth2 mode and WildFire rejecting the token.
    When:  internal-wildfire-get-report runs.
    Then:  The structured error describes the OAuth2 problem instead of an invalid apikey.
    """
    import WildFireReports

    mock_results = mocker.patch.object(WildFireReports, "return_results")
    with requests_mock.Mocker() as m:
        m.post("https://auth.example.com/token", json={"access_token": "fresh"})
        m.post("https://test.com/publicapi/get/report", status_code=401)

        WildFireReports.wildfire_get_report_command(_oauth_client(), {"sha256": SHA256})

    error = mock_results.call_args[0][0]
    assert error["status"] == "error"
    assert "bound to the service account" in error["error"]["description"]


def test_main_partial_oauth_configuration_returns_structured_error(mocker):
    """
    Given: Only a TSG ID is configured.
    When:  internal-wildfire-get-report runs.
    Then:  The structured error is returned (not return_error), and no request is sent.
    """
    import WildFireReports

    mocker.patch.object(demisto, "command", return_value="internal-wildfire-get-report")
    mocker.patch.object(demisto, "params", return_value={"server": "https://test.com/", "tsg_id": "123"})
    mocker.patch.object(demisto, "args", return_value={"sha256": SHA256})
    mock_results = mocker.patch.object(WildFireReports, "return_results")
    mock_error = mocker.patch.object(WildFireReports, "return_error")
    mock_report = mocker.patch.object(WildFireReports.Client, "get_file_report")

    WildFireReports.main()

    mock_error.assert_not_called()
    mock_report.assert_not_called()
    error = mock_results.call_args[0][0]
    assert error["status"] == "error"
    assert "Missing: Client ID, Client Secret" in error["error"]["description"]


def test_main_partial_oauth_configuration_test_module_error(mocker):
    """
    Given: Only a TSG ID is configured.
    When:  test-module runs.
    Then:  return_error is called with the missing fields.
    """
    import WildFireReports

    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(demisto, "params", return_value={"server": "https://test.com/", "tsg_id": "123"})
    mock_error = mocker.patch.object(WildFireReports, "return_error")

    WildFireReports.main()

    assert "Missing: Client ID, Client Secret" in mock_error.call_args[0][0]
