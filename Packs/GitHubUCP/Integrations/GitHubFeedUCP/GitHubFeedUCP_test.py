"""Sanity test for the GitHubFeedUCP wrapper. Full coverage lives in the GitHubApiModule tests."""

import GitHubFeedUCP


def test_main_delegates_to_api_module(mocker):
    """Given: the GitHubFeedUCP wrapper
    When: main runs
    Then: it only calls the GitHubApiModule entry point run_github_feed
    """
    run = mocker.patch.object(GitHubFeedUCP, "run_github_feed", return_value=None)
    GitHubFeedUCP.main()
    run.assert_called_once_with()
