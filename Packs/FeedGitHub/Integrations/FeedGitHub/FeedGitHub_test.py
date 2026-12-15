"""Sanity test for the FeedGitHub wrapper. Full coverage lives in the GitHubApiModule tests."""

import FeedGitHub


def test_main_delegates_to_api_module(mocker):
    """
    Given: the FeedGitHub wrapper
    When: main runs
    Then: it only calls the GitHubApiModule entry point run_github_feed
    """
    run = mocker.patch.object(FeedGitHub, "run_github_feed", return_value=None)
    FeedGitHub.main()
    run.assert_called_once_with()
