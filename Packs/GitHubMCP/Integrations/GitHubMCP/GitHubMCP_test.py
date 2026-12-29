"""Sanity test for the GitHubMCP wrapper. Full coverage lives in the GitHubApiModule tests."""

import GitHubMCP


def test_main_delegates_to_api_module(mocker):
    """
    Given: the GitHubMCP wrapper
    When: main runs
    Then: it only calls the GitHubApiModule entry point run_github_mcp
    """
    run = mocker.patch.object(GitHubMCP, "run_github_mcp", new_callable=mocker.AsyncMock)
    GitHubMCP.main()
    run.assert_called_once_with()
