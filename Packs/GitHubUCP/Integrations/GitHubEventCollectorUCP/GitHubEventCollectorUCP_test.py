"""Sanity test for the GitHubEventCollectorUCP wrapper. Full coverage lives in the GitHubApiModule tests."""

import GitHubEventCollectorUCP


def test_main_delegates_to_api_module(mocker):
    """Given: the GitHubEventCollectorUCP wrapper
    When: main runs
    Then: it only calls the GitHubApiModule entry point run_github_event_collector
    """
    run = mocker.patch.object(GitHubEventCollectorUCP, "run_github_event_collector", return_value=None)
    GitHubEventCollectorUCP.main()
    run.assert_called_once_with()
