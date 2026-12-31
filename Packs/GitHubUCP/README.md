## What does this pack do?

Pack for the GitHub standard connector. It holds the GitHub integrations the connector fronts, re-IDed with a `UCP` suffix so they can run alongside the original packs:

| Integration ID | Display name | Forked from |
| --- | --- | --- |
| GitHubUCP | GitHub | GitHub (GitHub pack) |
| GitHubIAMUCP | GitHub IAM | GitHub IAM (GitHub pack) |
| GitHubFeedUCP | GitHub Feed | GitHub Feed (GitHub Feed pack) |
| GitHubMCPUCP | GitHub MCP | GitHub MCP (GitHub MCP pack) |
| GitHubEventCollectorUCP | GitHub Event Collector | New V2 collector |

Shared logic lives in the GitHubApiModule.
