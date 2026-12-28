"""Sanity test for the GitHubIAMUCP wrapper. Full coverage lives in the GitHubApiModule tests."""

import GitHubIAMUCP


def test_main_delegates_to_api_module(mocker):
    """Given: the GitHubIAMUCP wrapper
    When: main runs
    Then: it only calls the GitHubApiModule entry point run_github_iam
    """
    run = mocker.patch.object(GitHubIAMUCP, "run_github_iam", return_value=None)
    GitHubIAMUCP.main()
    run.assert_called_once_with()
