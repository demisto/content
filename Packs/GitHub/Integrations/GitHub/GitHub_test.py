"""Sanity test for the GitHub wrapper. Full coverage lives in the GitHubApiModule tests."""

import GitHub


def test_main_delegates_to_api_module(mocker):
    """
    Given: the GitHub wrapper
    When: main runs
    Then: it only calls the GitHubApiModule entry point run_github
    """
    run = mocker.patch.object(GitHub, "run_github", return_value=None)
    GitHub.main()
    run.assert_called_once_with()
