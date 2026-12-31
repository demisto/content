"""Sanity test for the GitHubMCPUCP wrapper. Full coverage lives in the GitHubApiModule tests."""

import GitHubMCPUCP


def test_main_delegates_to_api_module(mocker):
    """Given: the GitHubMCPUCP wrapper
    When: main runs
    Then: it only calls the GitHubApiModule entry point run_github_mcp
    """
    run = mocker.patch.object(GitHubMCPUCP, "run_github_mcp", new_callable=mocker.AsyncMock)
    GitHubMCPUCP.main()
    run.assert_called_once_with()
