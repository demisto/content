import demistomock as demisto
import CommonServerPython
from CommonServerPython import urljoin
import pytest
import json
import requests_mock


class ResponseMock:
    def __init__(self, response):
        self._json = response
        self.content = json.dumps(response)
        self.status_code = 200

    def json(self):
        return self._json


class ObjectMocker(dict):
    __getattr__ = dict.__getitem__
    __setattr__ = dict.__setitem__
    __delattr__ = dict.__delitem__


def run_command_test(command_func, args, response_path, expected_result_path, mocker, result_validator=None, resp_type="json"):
    with open(response_path) as response_f:
        response = ResponseMock(json.load(response_f))
    match resp_type:
        case "json":
            response = response.json()
        case "content":
            response = response.content

    mocker.patch("Zscaler.http_request", return_value=response)
    if command_func.__name__ in [
        "url_lookup",
        "get_users_command",
        "set_user_command",
        "get_departments_command",
        "get_usergroups_command",
        "list_ip_destination_groups",
        "create_ip_destination_group",
        "edit_ip_destination_group",
        "delete_ip_destination_groups",
    ]:
        res = command_func(args)
    else:
        res = command_func(**args)
    if result_validator:
        assert result_validator(res)
    else:
        with open(expected_result_path) as ex_f:
            expected_result = json.load(ex_f)
            if isinstance(res, CommonServerPython.CommandResults):
                assert expected_result == res.to_context()
            else:
                assert expected_result == res


@pytest.fixture(autouse=True)
def init_tests(mocker):
    params = {"cloud": "http://cloud", "credentials": {"identifier": "security", "password": "ninja"}, "key": "api"}
    mocker.patch.object(demisto, "params", return_value=params)


def test_validate_urls_invalid(mocker):
    return_error_mock = mocker.patch.object(CommonServerPython, "return_error")
    import Zscaler

    invalid_urls = ["http://not_very_valid", "https://maybe_valid.", "www.valid_url.com"]
    Zscaler.validate_urls(invalid_urls)
    assert return_error_mock.call_count == 2


def test_url_command(mocker):
    """url"""
    import Zscaler

    def validator(res):
        assert res
        assert len(res) == 2
        for command_res in res:
            assert command_res.indicator.url
            assert command_res.indicator.dbot_score
            assert command_res.outputs["urlClassifications"]
            assert command_res.outputs_prefix == "Zscaler.URL"

        return True

    run_command_test(
        command_func=Zscaler.url_lookup,
        args={"url": "https://www.demisto-news.com,https://www.demisto-search.com"},
        response_path="test_data/responses/url.json",
        expected_result_path="test_data/results/url.json",
        mocker=mocker,
        result_validator=validator,
        resp_type="content",
    )


def test_url_fails_unknown_error_code(mocker, requests_mock):
    """url"""
    import Zscaler

    Zscaler.BASE_URL = "http://cloud/api/v1"

    requests_mock.post(urljoin(Zscaler.BASE_URL, "urlLookup"), status_code=501)
    args = {"url": "https://www.demisto-news.com,https://www.demisto-search.com"}

    try:
        Zscaler.url_lookup(args)
    except Exception as ex:
        assert "following error: 501" in str(ex)


def test_url_command_with_urlClassificationsWithSecurityAlert(mocker):
    """url"""
    import Zscaler

    def validator(res):
        assert res
        assert len(res) == 1
        assert res[0].outputs["urlClassifications"] == "MISCELLANEOUS_OR_UNKNOWN"
        assert res[0].outputs["urlClassificationsWithSecurityAlert"] == "MALWARE_SITE"
        return True

    run_command_test(
        command_func=Zscaler.url_lookup,
        args={"url": "www.demisto22.com"},
        response_path="test_data/responses/url_with_urlClassificationsWithSecurityAlert.json",
        expected_result_path="test_data/results/url_with_urlClassificationsWithSecurityAlert.json",
        mocker=mocker,
        result_validator=validator,
        resp_type="content",
    )


def test_ip_command(mocker):
    """ip"""
    import Zscaler

    def validator(res):
        assert res
        assert len(res) == 2
        for command_res in res:
            assert command_res.indicator.ip
            assert command_res.indicator.dbot_score
            assert command_res.outputs["ipClassifications"]
            assert not command_res.outputs.get("urlClassifications")
            assert command_res.outputs_prefix == "Zscaler.IP"
        return True

    run_command_test(
        command_func=Zscaler.ip_lookup,
        args={"ip": "1.22.33.4"},
        response_path="test_data/responses/ip.json",
        expected_result_path="test_data/results/ip.json",
        mocker=mocker,
        result_validator=validator,
        resp_type="content",
    )


def test_domain_lookup_single(mocker):
    """
    Given:
        - A single domain to lookup
    When:
        - domain_lookup is called
    Then:
        - Verify the function returns a CommandResults object
        - Verify outputs_prefix is 'Zscaler.Domain'
        - Verify Domain.Name context path is set correctly
        - Verify DBotScore is created with correct type (DOMAIN)
        - Verify domainClassifications is properly set
    """
    import Zscaler
    from unittest.mock import patch

    mock_response = json.dumps(
        [
            {
                "url": "example.com",
                "urlClassifications": ["BUSINESS"],
                "urlClassificationsWithSecurityAlert": [],
            }
        ]
    )

    with patch.object(Zscaler, "lookup_request", return_value=mock_response):
        results = Zscaler.domain_lookup({"domain": "https://example.com"})

    assert results
    assert len(results) == 1
    assert isinstance(results[0], CommonServerPython.CommandResults)

    # Verify outputs_prefix
    assert results[0].outputs_prefix == "Zscaler.Domain"

    # Verify domain
    assert results[0].indicator.domain == "example.com"

    # Verify context outputs
    assert results[0].outputs["Name"] == "example.com"
    assert results[0].outputs["domainClassifications"] == "BUSINESS"

    # Verify DBotScore
    assert results[0].indicator.dbot_score.indicator == "example.com"
    assert results[0].indicator.dbot_score.indicator_type == CommonServerPython.DBotScoreType.DOMAIN
    assert results[0].indicator.dbot_score.score == CommonServerPython.Common.DBotScore.GOOD


def test_domain_lookup_multiple(mocker):
    """
    Given:
        - Multiple domains to lookup (comma-separated)
    When:
        - domain_lookup is called
    Then:
        - Verify the function returns multiple CommandResults objects
        - Verify each domain is processed correctly
    """
    import Zscaler
    from unittest.mock import patch

    mock_response = json.dumps(
        [
            {
                "url": "example.com",
                "urlClassifications": ["BUSINESS"],
                "urlClassificationsWithSecurityAlert": [],
            },
            {"url": "test.com", "urlClassifications": ["TECHNOLOGY"], "urlClassificationsWithSecurityAlert": []},
        ]
    )

    with patch.object(Zscaler, "lookup_request", return_value=mock_response):
        results = Zscaler.domain_lookup({"domain": "example.com,test.com"})

    assert results
    assert len(results) == 2

    # Verify first domain
    assert results[0].indicator.domain == "example.com"
    assert results[0].outputs["domainClassifications"] == "BUSINESS"

    # Verify second domain
    assert results[1].indicator.domain == "test.com"
    assert results[1].outputs["domainClassifications"] == "TECHNOLOGY"


def test_domain_lookup_with_security_alert(mocker):
    """
    Given:
        - A domain with security alert classifications
    When:
        - domain_lookup is called
    Then:
        - Verify domainClassificationsWithSecurityAlert is properly set
        - Verify DBotScore is BAD for malicious domains
        - Verify DBotScore is SUSPICIOUS for suspicious categories
    """
    import Zscaler
    from unittest.mock import patch

    # Test with malicious domain
    mock_response_malicious = json.dumps(
        [
            {
                "url": "malicious.com",
                "urlClassifications": ["MISCELLANEOUS_OR_UNKNOWN"],
                "urlClassificationsWithSecurityAlert": ["MALWARE_SITE"],
            }
        ]
    )

    with patch.object(Zscaler, "lookup_request", return_value=mock_response_malicious):
        results = Zscaler.domain_lookup({"domain": "malicious.com"})

    assert results
    assert len(results) == 1
    assert results[0].outputs["domainClassificationsWithSecurityAlert"] == "MALWARE_SITE"
    assert results[0].indicator.dbot_score.score == CommonServerPython.Common.DBotScore.BAD
    assert results[0].indicator.dbot_score.malicious_description == "MALWARE_SITE"

    # Test with suspicious domain
    mock_response_suspicious = json.dumps(
        [
            {
                "url": "suspicious.com",
                "urlClassifications": [],
                "urlClassificationsWithSecurityAlert": ["SUSPICIOUS_DESTINATION"],
            }
        ]
    )

    with patch.object(Zscaler, "lookup_request", return_value=mock_response_suspicious):
        results = Zscaler.domain_lookup({"domain": "suspicious.com"})

    assert results
    assert len(results) == 1
    assert results[0].outputs["domainClassificationsWithSecurityAlert"] == "SUSPICIOUS_DESTINATION"
    assert results[0].indicator.dbot_score.score == CommonServerPython.Common.DBotScore.SUSPICIOUS


def test_domain_lookup_miscellaneous_classification(mocker):
    """
    Given:
        - A domain with MISCELLANEOUS_OR_UNKNOWN classification and no security alerts
    When:
        - domain_lookup is called
    Then:
        - Verify DBotScore is NONE for miscellaneous domains without security alerts
    """
    import Zscaler
    from unittest.mock import patch

    mock_response = json.dumps(
        [
            {
                "url": "unknown.com",
                "urlClassifications": ["MISCELLANEOUS_OR_UNKNOWN"],
                "urlClassificationsWithSecurityAlert": [],
            }
        ]
    )

    with patch.object(Zscaler, "lookup_request", return_value=mock_response):
        results = Zscaler.domain_lookup({"domain": "unknown.com"})

    assert results
    assert len(results) == 1
    assert results[0].outputs["domainClassifications"] == "MISCELLANEOUS_OR_UNKNOWN"
    assert results[0].indicator.dbot_score.score == CommonServerPython.Common.DBotScore.NONE


def test_domain_lookup_pipe_extraction(mocker):
    """
    Given:
        - API response with domain
    When:
        - domain_lookup is called
    Then:
        - Verify the domain is used in all context outputs
    """
    import Zscaler
    from unittest.mock import patch

    mock_response = json.dumps(
        [
            {
                "url": "google.com",
                "urlClassifications": ["SEARCH_ENGINES"],
                "urlClassificationsWithSecurityAlert": [],
            }
        ]
    )

    with patch.object(Zscaler, "lookup_request", return_value=mock_response):
        results = Zscaler.domain_lookup({"domain": "google.com"})

    assert results
    assert len(results) == 1

    # Verify domain
    assert results[0].indicator.domain == "google.com"
    assert results[0].outputs["Name"] == "google.com"

    # Verify the raw response has the domain field (not url)
    assert "domain" in results[0].raw_response
    assert results[0].raw_response["domain"] == "google.com"


def test_domain_lookup_empty_classifications(mocker):
    """
    Given:
        - A domain with empty classifications arrays
    When:
        - domain_lookup is called
    Then:
        - Verify DBotScore is GOOD for domains with no classifications
    """
    import Zscaler
    from unittest.mock import patch

    mock_response = json.dumps([{"url": "clean.com", "urlClassifications": [], "urlClassificationsWithSecurityAlert": []}])

    with patch.object(Zscaler, "lookup_request", return_value=mock_response):
        results = Zscaler.domain_lookup({"domain": "clean.com"})

    assert results
    assert len(results) == 1
    assert results[0].indicator.dbot_score.score == CommonServerPython.Common.DBotScore.GOOD


def test_undo_blacklist_url_command(mocker):
    """zscaler-undo-blacklist-url"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.unblacklist_url,
        args={"url": "www.demisto22.com, www.demisto33.com"},
        response_path="test_data/responses/blacklist_urls.json",
        expected_result_path="test_data/results/undo_blacklist_urls.txt",
        mocker=mocker,
        resp_type="content",
    )


def test_blacklist_url_command(mocker):
    """zscaler-blacklist-url"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.blacklist_url,
        args={"url": "www.demisto22.com, www.demisto33.com"},
        response_path="test_data/responses/blacklist_urls.json",
        expected_result_path="test_data/results/blacklist_urls.txt",
        mocker=mocker,
    )


def test_category_remove_url(mocker):
    """zscaler-category-remove-url"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.category_remove,
        args={
            "data": "demisto.com, dbot.com,www.demisto22.com",
            "category_id": "CUSTOM_1",
            "retaining_parent_category_data": None,
            "data_type": "url",
        },
        response_path="test_data/responses/categories.json",
        expected_result_path="test_data/results/remove_url.json",
        mocker=mocker,
    )


def test_category_remove_ip(mocker):
    """zscaler-category-remove-ip"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.category_remove,
        args={"data": "1.2.3.4,8.8.8.8", "category_id": "CUSTOM_1", "retaining_parent_category_data": None, "data_type": "ip"},
        response_path="test_data/responses/categories2.json",
        expected_result_path="test_data/results/remove_ip.json",
        mocker=mocker,
    )


def test_get_categories(mocker):
    # zscaler-get-categories
    import Zscaler

    run_command_test(
        command_func=Zscaler.get_categories_command,
        args={"args": {"displayURL": "true"}},
        response_path="test_data/responses/categories2.json",
        expected_result_path="test_data/results/get_categories.json",
        mocker=mocker,
    )


def test_get_categories_custom_only(mocker):
    # zscaler-get-categories
    import Zscaler

    run_command_test(
        command_func=Zscaler.get_categories_command,
        args={"args": {"displayURL": "true", "custom_only": True}},
        response_path="test_data/responses/categories2.json",
        expected_result_path="test_data/results/get_categories.json",
        mocker=mocker,
    )


@pytest.mark.parametrize("display_url, get_ids_and_names_only", [(False, True), (True, True)])
def test_get_categories_ids_and_names_only(mocker, display_url, get_ids_and_names_only):
    # zscaler-get-categories retrieve only categories IDs and names (without urls)
    import Zscaler

    run_command_test(
        command_func=Zscaler.get_categories_command,
        args={"args": {"displayURL": display_url, "get_ids_and_names_only": get_ids_and_names_only}},
        response_path="test_data/responses/categories2_no_urls.json",
        expected_result_path="test_data/results/get_categories_no_urls.json",
        mocker=mocker,
    )


def test_url_quota_command(mocker):
    # zscaler-url-quota
    import Zscaler

    run_command_test(
        command_func=Zscaler.url_quota_command,
        args={},
        response_path="test_data/responses/url_quota.json",
        expected_result_path="test_data/results/url_quota.json",
        mocker=mocker,
    )


def test_get_blacklist(mocker):
    # zscaler-get-blacklist
    import Zscaler

    run_command_test(
        command_func=Zscaler.get_blacklist,
        args={},
        response_path="test_data/responses/blacklist_urls.json",
        expected_result_path="test_data/results/blacklist.json",
        mocker=mocker,
        resp_type="content",
    )


def test_get_blacklist_filter(requests_mock):
    """
    Given:
        - The `filter` arg set to `url`
        - API response with a URL and IP

    When:
        - Running the get-blacklist command

    Then:
        - Ensure only the URL is returned
    """
    import Zscaler

    api_res = {
        "blacklistUrls": [
            "demisto.com",
            "8.8.8.8",
        ],
    }
    requests_mock.get(
        "http://cloud/api/v1/security/advanced",
        json=api_res,
    )
    args = {
        "filter": "url",
    }
    cmd_res = Zscaler.get_blacklist_command(args)
    assert cmd_res["Contents"] == [api_res["blacklistUrls"][0]]


def test_get_blacklist_query(requests_mock):
    """
    Given:
        - The `query` arg set to `demisto`
        - API response with a URL and IP

    When:
        - Running the get-blacklist command

    Then:
        - Ensure only the URL (which contains `demisto`) is returned
    """
    import Zscaler

    api_res = {
        "blacklistUrls": [
            "demisto.com",
            "8.8.8.8",
        ],
    }
    requests_mock.get(
        "http://cloud/api/v1/security/advanced",
        json=api_res,
    )
    args = {
        "query": "demisto",
    }
    cmd_res = Zscaler.get_blacklist_command(args)
    assert cmd_res["Contents"] == [api_res["blacklistUrls"][0]]


def test_get_blacklist_query_and_filter(requests_mock):
    """
    Given:
        - The `filter` arg set to `ip`
        - The `query` arg set to `8.8.*.8`
        - API response with a URL and IP

    When:
        - Running the get-blacklist command

    Then:
        - Ensure only the IP is returned
    """
    import Zscaler

    api_res = {
        "blacklistUrls": [
            "demisto.com",
            "8.8.8.8",
        ],
    }
    requests_mock.get(
        "http://cloud/api/v1/security/advanced",
        json=api_res,
    )
    args = {
        "filter": "ip",
        "query": "8.8.*.8",
    }
    cmd_res = Zscaler.get_blacklist_command(args)
    assert cmd_res["Contents"] == [api_res["blacklistUrls"][1]]


def test_get_whitelist(mocker):
    # zscaler-get-whitelist
    import Zscaler

    run_command_test(
        command_func=Zscaler.get_whitelist,
        args={},
        response_path="test_data/responses/whitelist_url.json",
        expected_result_path="test_data/results/whitelist.json",
        mocker=mocker,
        resp_type="content",
    )


# disable-secrets-detection-start
test_data = [
    ("https://madeup.fake.com/css?family=blah:1,2,3", "true", ["madeup.fake.com/css?family=blah:1", "2", "3"]),
    ("https://madeup.fake.com/css?family=blah:1,2,3", "false", ["madeup.fake.com/css?family=blah:1,2,3"]),
]


# disable-secrets-detection-end


@pytest.mark.parametrize("url,multiple,expected_data", test_data)
def test_url_multiple_arg(url, multiple, expected_data):
    """Scenario: Submit a URL with commas in it

    Given
    - A URL with commas in it
    When
    - case A: 'multiple' argument is set to "true" (the default)
    - case B: 'multiple' argument is set to "false"
    Then
    - case A: Ensure the URL is interpreted as multiple values to be sent in the subsequent API call
    - case B: Ensure the URL is interpreted as a single value to be sent in the subsequent API call

    Args:
        url (str): The URL to submit.
        multiple (str): "true" or "false" - whether to interpret the 'url' argument as multiple comma separated values.
        expected_data (list): The data expected to be sent in the API call.
    """
    import Zscaler

    with requests_mock.mock() as m:
        # 'fake_resp_content' doesn't really matter here since we are checking the data being sent in the call,
        # not what it is that we expect to get in response
        fake_resp_content = b'[{"url": "blah", "urlClassifications": [], "urlClassificationsWithSecurityAlert": []}]'
        m.post(Zscaler.BASE_URL + "/urlLookup", content=fake_resp_content)
        args = {"url": url, "multiple": multiple}
        Zscaler.url_lookup(args)
    assert m.called
    assert m.call_count == 1
    request_data = m.last_request.json()
    assert len(request_data) == len(expected_data)
    assert request_data == expected_data


def test_login__active_session(mocker):
    """
    Scenario: test login with an active session

    Given:
     - User has authorization to login
     - There is an active session
    When:
     - login is called
    Then:
     - No login request is done
     - Result is as expected
    """
    import Zscaler

    mock_id = "mock_id"
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(Zscaler, "get_integration_context", return_value={Zscaler.SESSION_ID_KEY: mock_id})
    mocker.patch.object(Zscaler, "test_module")
    Zscaler.login()

    assert Zscaler.DEFAULT_HEADERS["cookie"] == mock_id


def test_login__no_active_session(mocker):
    """
    Scenario: test login when there is no active session

    Given:
     - User has authorization to login
     - There is an active session
    When:
     - User wishes to login using login command
    Then:
     - Result is as expected
    """
    import Zscaler

    mock_header = "JSESSIONID=MOCK_ID; Path=/; Secure; HttpOnly"
    Zscaler.API_KEY = "Lcb38EvjtZVc"
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(Zscaler, "get_integration_context", return_value={})
    mocker.patch.object(Zscaler, "test_module")
    mocker.patch.object(Zscaler, "http_request", return_value=ObjectMocker({"headers": {"Set-Cookie": mock_header}}))
    Zscaler.login()

    assert Zscaler.DEFAULT_HEADERS["cookie"] == "JSESSIONID=MOCK_ID"


def test_login_command(mocker):
    """
    Scenario: test successful login command

    Given:
     - User provided valid credentials
     - Integration context is empty
    When:
     - zscaler-login command is called
    Then:
     - Ensure logout is not called
     - Ensure login is called
     - Ensure readable output is as expected
    """
    import Zscaler

    mocker.patch.object(demisto, "debug")
    mocker.patch.object(Zscaler, "get_integration_context", return_value={})
    logout_mock = mocker.patch.object(Zscaler, "logout")
    login_mock = mocker.patch.object(Zscaler, "login")
    raw_res = Zscaler.login_command()

    assert not logout_mock.called
    assert login_mock.called
    assert raw_res.readable_output == "Zscaler session created successfully."


def test_login_command__load_from_context(mocker):
    """
    Scenario: test successful login command attempt with load from the context

    Given:
     - User has provided valid credentials
     - Integration context has a previous session
    When:
     - zscaler-login command is called
    Then:
     - Ensure logout is called
     - Ensure login is called
     - Ensure readable output is as expected
    """
    import Zscaler

    mocker.patch.object(demisto, "debug")
    mocker.patch.object(Zscaler, "get_integration_context", return_value={Zscaler.SESSION_ID_KEY: "test_key"})
    logout_mock = mocker.patch.object(Zscaler, "logout")
    login_mock = mocker.patch.object(Zscaler, "login")
    raw_res = Zscaler.login_command()

    assert logout_mock.called
    assert login_mock.called
    assert raw_res.readable_output == "Zscaler session created successfully."


def test_logout_command__no_context(mocker):
    """
    Scenario: logout when there's no active session

    Given:
     - There is no active session
    When:
     - logout command is performed
    Then:
     - Return readable output detailing no action was performed
    """
    import Zscaler

    mocker.patch.object(Zscaler, "get_integration_context", return_value={})
    raw_res = Zscaler.logout_command()
    assert raw_res.readable_output == "No API session was found. No action was performed."


def test_logout_command__happy_context(mocker):
    """
    Scenario: logout when there's an active session

    Given:
     - There is an active session
    When:
     - logout command is performed
    Then:
     - Return readable output detailing logout was performed
    """
    import Zscaler

    mocker.patch.object(Zscaler, "get_integration_context", return_value={Zscaler.SESSION_ID_KEY: "test_key"})
    mocker.patch.object(Zscaler, "logout", return_value=ResponseMock({}))
    raw_res = Zscaler.logout_command()
    assert raw_res.readable_output == "API session logged out of Zscaler successfully."


def test_logout_command__context_expired(mocker):
    """
    Scenario: fail to logout with AuthorizationError when there's an active session

    Given:
     - There is an active session
    When:
     - logout command is performed
     - logout action fails with AuthorizationError
    Then:
     - Return readable output detailing no logout was done
    """
    import Zscaler

    mocker.patch.object(Zscaler, "get_integration_context", return_value={Zscaler.SESSION_ID_KEY: "test_key"})
    mocker.patch.object(Zscaler, "logout", side_effect=Zscaler.AuthorizationError(""))
    raw_res = Zscaler.logout_command()
    assert raw_res.readable_output == "API session is not authenticated. No action was performed."


def test_get_users_command(mocker):
    """zscaler-get-users"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.get_users_command,
        args={"pageSize": "100"},
        response_path="test_data/responses/get_users.json",
        expected_result_path="test_data/results/get_users.json",
        mocker=mocker,
    )


def test_set_user_command(mocker):
    """zscaler-update-user"""
    import Zscaler

    user_json = """{
    "department": {"id": "12","name": "user test"},
    "email": "user@test.com",
    "groups": [{"id": 13,"name": "name_test"}],
    "id": 11,
    "name": "name.test.com"
    }"""

    run_command_test(
        command_func=Zscaler.set_user_command,
        args={"id": "11", "user": user_json},
        response_path="test_data/responses/set_user.json",
        expected_result_path="test_data/results/set_user.json",
        mocker=mocker,
        resp_type="response",
    )


def test_get_departments_command(mocker):
    """zscaler-get-departments"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.get_departments_command,
        args={"pageSize": "1"},
        response_path="test_data/responses/get_departments.json",
        expected_result_path="test_data/results/get_departments.json",
        mocker=mocker,
    )


def test_get_usergroups_command(mocker):
    """zscaler-get-usergroups"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.get_usergroups_command,
        args={"pageSize": "100"},
        response_path="test_data/responses/get_usergroups.json",
        expected_result_path="test_data/results/get_usergroups.json",
        mocker=mocker,
    )


def test_list_ip_destination_groups__command_no_argument(mocker):
    """zscaler-list-ip-destination-groups"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.list_ip_destination_groups,
        args={},
        response_path="test_data/responses/" + "list_ip_destination_groups.json",
        expected_result_path="test_data/results/" + "list_ip_destination_groups.json",
        mocker=mocker,
    )


def test_list_ip_destination_groups__command_with_id_argument(mocker):
    """zscaler-list-ip-destination-groups"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.list_ip_destination_groups,
        args={"ip_group_id": "1964949"},
        response_path="test_data/responses/" + "list_ip_destination_groups_with_id.json",
        expected_result_path="test_data/results/" + "list_ip_destination_groups_with" + "_id.json",
        mocker=mocker,
    )


def test_list_ip_destination_groups__command_with_exclude_argument(mocker):
    """zscaler-list-ip-destination-groups"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.list_ip_destination_groups,
        args={"exclude_type": "DSTN_OTHER"},
        response_path="test_data/responses/" + "list_ip_destination_groups_with_exclude" + ".json",
        expected_result_path="test_data/results/" + "list_ip_destination_groups_with" + "_exclude.json",
        mocker=mocker,
    )


def test_list_ip_destination_groups_command_with_lite_argument(mocker):
    """zscaler-list-ip-destination-groups-lite"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.list_ip_destination_groups,
        args={"lite": "True"},
        response_path="test_data/responses/list_ip_destination_groups_lite.json",
        expected_result_path="test_data/results/list_ip_destination_groups_lite.json",
        mocker=mocker,
    )


def test_create_ip_destination_group(mocker):
    """zscaler-create-ip-destination-group"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.create_ip_destination_group,
        args={"name": "Test99", "type": "DSTN_IP", "addresses": ["127.0.0.2", "127.0.0.1"], "description": "Localhost"},
        response_path="test_data/responses/" + "create_ip_destination_group.json",
        expected_result_path="test_data/results/" + "create_ip_destination_group.json",
        mocker=mocker,
    )


def test_edit_ip_destination_group(mocker):
    """zscaler-edit-ip-destination-group"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.edit_ip_destination_group,
        args={"ip_group_id": "2000359", "name": "Test01", "addresses": ["127.0.0.2"], "description": "Localhost v2"},
        response_path="test_data/responses/" + "edit_ip_destination_group.json",
        expected_result_path="test_data/results/" + "edit_ip_destination_group.json",
        mocker=mocker,
    )


def test_delete_ip_destination_groups(mocker):
    """zscaler-delete-ip-destination-group"""
    import Zscaler

    run_command_test(
        command_func=Zscaler.delete_ip_destination_groups,
        args={"ip_group_id": "1964949"},
        response_path="test_data/responses/delete_ip_destination_group.json",
        expected_result_path="test_data/results/delete_ip_destination_group.json",
        mocker=mocker,
    )


def test_category_add_url(mocker):
    """
    Given:
        - A category ID, URL, and retaining parent category URL
    When:
        - category_add_url is called
    Then:
        - The URL should be added to the category
    """
    from Zscaler import category_add

    mocker.patch("Zscaler.get_category_by_id", return_value={"urls": []})
    mocker.patch("Zscaler.argToList", side_effect=[["test1.com"], ["test2.com"]])
    mocker.patch("Zscaler.add_or_remove_urls_from_category", return_value=None)

    result = category_add("1", "test1.com", "test2.com", "url")

    assert result["HumanReadable"].startswith("Added the following URL, retaining-parent-category-url addresses to category 1")


def test_category_add_url_with_category_name(mocker):
    """
    Given:
        - A category ID, URL, retaining parent category URL, and category name
    When:
        - category_add_url is called with category_name argument
    Then:
        - The URL should be added to the category with the category name passed through
    """
    from Zscaler import category_add

    mocker.patch("Zscaler.get_category_by_id", return_value={"urls": [], "customCategory": True})
    mocker.patch("Zscaler.argToList", side_effect=[["test1.com"], ["test2.com"]])
    mock_add_or_remove = mocker.patch("Zscaler.add_or_remove_urls_from_category", return_value=None)

    result = category_add("CUSTOM_01", "test1.com", "test2.com", "url", "My-Custom-Category")

    assert result["HumanReadable"].startswith(
        "Added the following URL, retaining-parent-category-url addresses to category CUSTOM_01"
    )
    # Verify category_name was passed to add_or_remove_urls_from_category
    mock_add_or_remove.assert_called_once()
    call_args = mock_add_or_remove.call_args
    assert call_args[0][4] == "My-Custom-Category"  # category_name is the 5th positional argument


def test_category_add_ip(mocker):
    """
    Given:
        - A category ID, IP address, and retaining parent category IP
    When:
        - category_add_ip is called
    Then:
        - The IP address should be added to the category
    """
    from Zscaler import category_add

    mocker.patch("Zscaler.get_categories", return_value=[{"id": 1, "urls": [], "customCategory": "true"}])
    mocker.patch("Zscaler.add_or_remove_urls_from_category", return_value={})
    result = category_add(1, "1.1.1.1", "1.1.1.1", "ip")
    assert result["HumanReadable"].startswith("Added the following IP, retaining-parent-category-ip addresses to category 1")


def test_add_or_remove_urls_from_category_with_configured_name(mocker, requests_mock):
    """
    Given:
        - A custom category with configuredName and superCategory in category_data
    When:
        - add_or_remove_urls_from_category is called
    Then:
        - Both configuredName and superCategory should be included in the request body
    """
    import Zscaler

    Zscaler.BASE_URL = "http://cloud/api/v1"

    category_data = {
        "id": "CUSTOM_01",
        "customCategory": True,
        "urls": [],
        "configuredName": "My-Custom-Category",
        "superCategory": "USER_DEFINED",
    }

    requests_mock.put("http://cloud/api/v1/urlCategories/CUSTOM_01?action=ADD_TO_LIST", json={})

    Zscaler.add_or_remove_urls_from_category(Zscaler.ADD, ["test.com"], category_data)

    assert requests_mock.called
    request_body = requests_mock.last_request.json()
    assert request_body.get("configuredName") == "My-Custom-Category"
    assert request_body.get("superCategory") == "USER_DEFINED"


def test_add_or_remove_urls_from_category_with_category_name_override(mocker, requests_mock):
    """
    Given:
        - A custom category with configuredName and superCategory in category_data
        - A category_name argument provided
    When:
        - add_or_remove_urls_from_category is called
    Then:
        - The provided category_name should override the one from category_data
        - The superCategory should still be included
    """
    import Zscaler

    Zscaler.BASE_URL = "http://cloud/api/v1"

    category_data = {
        "id": "CUSTOM_01",
        "customCategory": True,
        "urls": [],
        "configuredName": "Old-Name",
        "superCategory": "NEWS_AND_MEDIA",
    }

    requests_mock.put("http://cloud/api/v1/urlCategories/CUSTOM_01?action=ADD_TO_LIST", json={})

    Zscaler.add_or_remove_urls_from_category(Zscaler.ADD, ["test.com"], category_data, category_name="New-Name")

    assert requests_mock.called
    request_body = requests_mock.last_request.json()
    assert request_body.get("configuredName") == "New-Name"
    assert request_body.get("superCategory") == "NEWS_AND_MEDIA"


def test_add_or_remove_urls_from_category_custom_without_name_raises_error(mocker):
    """
    Given:
        - A custom category without configuredName in category_data
        - No category_name argument provided
    When:
        - add_or_remove_urls_from_category is called
    Then:
        - A DemistoException should be raised
    """
    import Zscaler
    from CommonServerPython import DemistoException

    category_data = {"id": "CUSTOM_01", "customCategory": True, "urls": []}

    with pytest.raises(DemistoException) as exc_info:
        Zscaler.add_or_remove_urls_from_category(Zscaler.ADD, ["test.com"], category_data)

    assert "configuredName" in str(exc_info.value)
    assert "category-name" in str(exc_info.value)


def test_get_category_by_id_injects_category_name(mocker):
    """
    Given:
        - A category without configuredName
        - A category_name argument provided
    When:
        - get_category_by_id is called
    Then:
        - The category_name should be injected into the returned category data
    """
    import Zscaler

    mocker.patch("Zscaler.get_categories", return_value=[{"id": "CUSTOM_01", "customCategory": True, "urls": []}])

    result = Zscaler.get_category_by_id("CUSTOM_01", "My-Custom-Category")

    assert result is not None
    assert result.get("configuredName") == "My-Custom-Category"


def test_edit_ip_destination_group_override_false(mocker):
    """
    Given:
        - An existing IP destination group ID and override='False'
    When:
        - edit_ip_destination_group is called
    Then:
        - The PUT request URL contains 'override=false'
    """
    import Zscaler

    http_mock = mocker.patch(
        "Zscaler.http_request",
        return_value={
            "id": "2000359",
            "name": "Test01",
            "type": "DSTN_IP",
            "addresses": ["127.0.0.2"],
            "description": "Localhost v2",
            "ipCategories": [],
            "countries": [],
        },
    )

    Zscaler.edit_ip_destination_group(
        {
            "ip_group_id": "2000359",
            "name": "Test01",
            "addresses": ["127.0.0.2"],
            "description": "Localhost v2",
            "override": "False",
        }
    )

    # First call is the GET to fetch existing group, second is the PUT with override param
    put_call = http_mock.call_args_list[1]
    assert "override=false" in put_call.args[1]


def test_edit_ip_destination_group_override_true_default(mocker):
    """
    Given:
        - An existing IP destination group ID with no override argument provided
    When:
        - edit_ip_destination_group is called
    Then:
        - The PUT request URL does not contains 'override' (the default)
    """
    import Zscaler

    http_mock = mocker.patch(
        "Zscaler.http_request",
        return_value={
            "id": "2000359",
            "name": "Test01",
            "type": "DSTN_IP",
            "addresses": ["127.0.0.2"],
            "description": "Localhost v2",
            "ipCategories": [],
            "countries": [],
        },
    )

    Zscaler.edit_ip_destination_group(
        {"ip_group_id": "2000359", "name": "Test01", "addresses": ["127.0.0.2"], "description": "Localhost v2"}
    )

    put_call = http_mock.call_args_list[1]
    assert "override" not in put_call.args[1]


def test_return_error_is_called_on_error(mocker, requests_mock):
    """
    Given:
        - Any command run
    When:
        - Calling login() which fails on 429
    Then:
        - Ensure an error entry is returned
    """
    import sys
    import importlib
    import Zscaler as original_zscaler

    Zscaler = importlib.reload(original_zscaler)
    mock_id = "mock_id"
    mocker.patch.object(Zscaler, "get_integration_context", return_value={Zscaler.SESSION_ID_KEY: mock_id})
    requests_mock.get("http://cloud/api/v1/status", status_code=429)
    mocker.patch.object(demisto, "results")
    mocker.patch.object(sys, "exit")
    Zscaler.main()
    error_results = demisto.results.call_args_list[0][0]
    assert "Exceeded the rate limit or quota" in error_results[0].get("Contents")


@pytest.mark.parametrize(
    "response, expected",
    [
        ({"blacklistUrls": ["demisto.com", "8.8.8.8"]}, ["demisto.com", "8.8.8.8"]),
        (
            {"blacklistUrlsDetailsList": [{"type": "MALWARE", "url": "demisto.com"}, {"type": "MALWARE", "url": "8.8.8.8"}]},
            ["demisto.com", "8.8.8.8"],
        ),
        ({"blacklistUrlsDetailsList": [{"type": "MALWARE"}, "dbot.com", None]}, ["dbot.com"]),
        ({}, []),
    ],
)
def test_extract_blacklist_items(response, expected):
    """
    Given:
        - A GET /security/advanced response in the old (blacklistUrls) or new (blacklistUrlsDetailsList) shape
    When:
        - Extracting the blacklist entries
    Then:
        - Ensure the entries are returned as plain strings and invalid items are dropped
    """
    from Zscaler import extract_blacklist_items

    assert extract_blacklist_items(response) == expected


def test_get_blacklist_details_list(requests_mock):
    """
    Given:
        - API response that returns the blacklist only under blacklistUrlsDetailsList
        - The `filter` arg set to `url`
    When:
        - Running the get-blacklist command
    Then:
        - Ensure the URL entry is returned instead of "No results found"
    """
    from Zscaler import get_blacklist_command

    requests_mock.get(
        "http://cloud/api/v1/security/advanced",
        json={"blacklistUrlsDetailsList": [{"type": "MALWARE", "url": "demisto.com"}, {"type": "MALWARE", "url": "8.8.8.8"}]},
    )
    cmd_res = get_blacklist_command({"filter": "url"})
    assert cmd_res["Contents"] == ["demisto.com"]
    assert cmd_res["EntryContext"] == {"Zscaler.Blacklist": ["demisto.com"]}


def test_unblacklist_url_details_list(requests_mock):
    """
    Given:
        - API response that returns the blacklist only under blacklistUrlsDetailsList
    When:
        - Running the unblacklist-url command on a blacklisted URL
    Then:
        - Ensure the URL is found and the REMOVE_FROM_LIST request is sent (no KeyError)
    """
    from Zscaler import unblacklist_url

    requests_mock.get(
        "http://cloud/api/v1/security/advanced",
        json={"blacklistUrlsDetailsList": [{"type": "MALWARE", "url": "demisto.com"}]},
    )
    remove_mock = requests_mock.post("http://cloud/api/v1/security/advanced/blacklistUrls?action=REMOVE_FROM_LIST", json={})
    res = unblacklist_url("demisto.com")
    assert res == "Removed the following URLs from the blacklist successfully:\n- demisto.com\n"
    assert remove_mock.last_request.json() == {"blacklistUrls": ["demisto.com"]}
