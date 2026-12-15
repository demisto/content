import pytest
from CommonServerPython import DemistoException

import GitHubApiModule
from GitHubApiModule import GITHUB_API_VERSION, GitHubClient

BASE_URL = "https://api.github.com"


def test_client_legacy_auth_headers(mocker):
    """
    Given: no UCP auth
    When: creating the client with a token
    Then: the Bearer token, Accept and API version headers are set
    """
    mocker.patch.object(GitHubApiModule, "should_use_ucp_auth", return_value=False)
    client = GitHubClient(BASE_URL, token="token")
    assert client._headers == {
        "Accept": "application/vnd.github.v3+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
        "Authorization": "Bearer token",
    }


def test_client_legacy_auth_requires_token(mocker):
    """
    Given: no UCP auth
    When: creating the client without a token
    Then: a clear error is raised
    """
    mocker.patch.object(GitHubApiModule, "should_use_ucp_auth", return_value=False)
    with pytest.raises(DemistoException, match="API Token is required"):
        GitHubClient(BASE_URL)


def test_client_ucp_auth_skips_legacy_header(mocker):
    """
    Given: UCP auth
    When: creating the client without a token
    Then: no Authorization header is set, so the one BaseClient injects is not overwritten
    """
    mocker.patch.object(GitHubApiModule, "should_use_ucp_auth", return_value=True)
    client = GitHubClient(BASE_URL)
    assert "Authorization" not in client._headers
    assert client._headers["X-GitHub-Api-Version"] == GITHUB_API_VERSION


@pytest.mark.parametrize(
    "link, expected_next", [('<https://api.github.com/x?after=C>; rel="next"', "https://api.github.com/x?after=C"), (None, None)]
)
def test_get_page(mocker, requests_mock, link, expected_next):
    """
    Given: a response with and without a Link header
    When: getting a page
    Then: the list and the rel="next" URL are returned
    """
    mocker.patch.object(GitHubApiModule, "should_use_ucp_auth", return_value=False)
    url = f"{BASE_URL}/orgs/my-org/dependabot/alerts"
    requests_mock.get(url, json=[{"number": 1}], headers={"link": link} if link else {})
    page, next_url = GitHubClient(BASE_URL, token="token").get_page(url, params={"per_page": 100})
    assert page == [{"number": 1}]
    assert next_url == expected_next
    assert requests_mock.last_request.qs == {"per_page": ["100"]}
    assert requests_mock.last_request.headers["X-GitHub-Api-Version"] == GITHUB_API_VERSION


@pytest.mark.parametrize("credentials", [{"type": "api_key", "api_key": {"key": "pat"}}, {"type": "api_key", "key": "pat"}])
def test_get_ucp_api_key(mocker, credentials):
    """
    Given: UCP api_key credentials, nested or top level
    When: reading the brokered key
    Then: the `key` value is returned
    """
    mocker.patch.object(GitHubApiModule, "get_ucp_credentials", return_value=credentials)
    assert GitHubApiModule.get_ucp_api_key() == "pat"


def test_get_ucp_api_key_empty(mocker):
    """
    Given: UCP credentials without a key
    When: reading the brokered key
    Then: a clear error is raised
    """
    mocker.patch.object(GitHubApiModule, "get_ucp_credentials", return_value={"type": "api_key", "api_key": {}})
    with pytest.raises(DemistoException, match="API token from the connector is empty"):
        GitHubApiModule.get_ucp_api_key()
