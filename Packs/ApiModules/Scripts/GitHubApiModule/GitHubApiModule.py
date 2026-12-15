import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

from CommonServerUserPython import *  # noqa: E402  # pylint: disable=wrong-import-position

GITHUB_API_VERSION = "2026-03-10"
GITHUB_PAGE_SIZE = 100  # API maximum
GITHUB_ACCEPT_HEADER = "application/vnd.github.v3+json"


def get_ucp_api_key() -> str:
    """Returns the personal access token brokered by the Unified Connector Platform `api_key` profile.

    For integrations whose requests do not go through BaseClient (which injects the key itself).
    A personal access token does not expire, so reading it once per run is enough.
    """
    credentials = get_ucp_credentials()
    key = credentials.get("api_key", credentials).get("key", "")  # `api_key` auth parameter arrives as `key`
    if not key:
        raise DemistoException("The API token from the connector is empty.")
    return key


class GitHubClient(BaseClient):
    """GitHub REST API client.

    Authentication: under the Unified Connector Platform the personal access token arrives through an
    `api_key` connection profile and BaseClient injects it per request (`Authorization: Bearer <key>`).
    Outside UCP the token configured on the instance is sent as a Bearer token.
    """

    def __init__(self, base_url: str, token: str | None = None, verify: bool = True, proxy: bool = False):
        headers = {"Accept": GITHUB_ACCEPT_HEADER, "X-GitHub-Api-Version": GITHUB_API_VERSION}
        if not should_use_ucp_auth():
            if not token:
                raise DemistoException("The API Token is required.")
            headers["Authorization"] = f"Bearer {token}"
        super().__init__(base_url=base_url, verify=verify, proxy=proxy, headers=headers)

    def get_page(self, full_url: str, params: dict | None = None) -> tuple[list, str | None]:
        """Sends a GET request and returns the response list and the `rel="next"` URL from the Link header, if any."""
        response = self._http_request("GET", full_url=full_url, params=params, resp_type="response")
        return response.json(), response.links.get("next", {}).get("url")
