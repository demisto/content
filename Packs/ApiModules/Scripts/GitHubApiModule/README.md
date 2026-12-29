To use the common GitHub client, import the `GitHubApiModule`.

```python
from GitHubApiModule import *  # noqa: E402


def main():
    client = GitHubClient(base_url="https://api.github.com", token=token, verify=verify, proxy=proxy)
    events, next_url = client.get_page("https://api.github.com/orgs/my-org/dependabot/alerts", params={"per_page": 100})
```

`GitHubClient` sends the `Accept` and `X-GitHub-Api-Version` headers on every request. Under the Unified Connector Platform the token comes from the `api_key` connection profile; otherwise the configured token is sent as a Bearer token. `get_page` returns the response list and the `rel="next"` URL from the Link header.

The consumers are the integrations of the GitHub, GitHub Feed and GitHub MCP packs, and their GitHubUCP counterparts used by the GitHub standard connector. A fix made here reaches both.
