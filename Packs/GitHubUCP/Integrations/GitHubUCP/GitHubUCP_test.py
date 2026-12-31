"""Sanity test for the GitHubUCP wrapper. Full coverage lives in the GitHubApiModule tests."""

import GitHubUCP


def test_main_delegates_to_api_module(mocker):
    """Given: the GitHubUCP wrapper
    When: main runs
    Then: it only calls the GitHubApiModule entry point run_github
    """
    run = mocker.patch.object(GitHubUCP, "run_github", return_value=None)
    GitHubUCP.main()
    run.assert_called_once_with()
