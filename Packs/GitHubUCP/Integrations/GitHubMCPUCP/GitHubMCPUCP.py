import asyncio

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

from GitHubApiModule import *  # noqa: E402


def main() -> None:  # pragma: no cover
    """Run the integration through its GitHubApiModule entry point."""
    asyncio.run(run_github_mcp())


from CommonServerUserPython import *  # noqa: E402  # pylint: disable=wrong-import-position

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
