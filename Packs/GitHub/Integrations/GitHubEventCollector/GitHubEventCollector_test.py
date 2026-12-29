"""Sanity test for the GitHubEventCollector wrapper. Full coverage lives in the GitHubApiModule tests."""

import GitHubEventCollector


def test_main_delegates_to_api_module(mocker):
    """
    Given: the GitHubEventCollector wrapper
    When: main runs
    Then: it only calls the GitHubApiModule entry point run_github_audit_log_collector
    """
    run = mocker.patch.object(GitHubEventCollector, "run_github_audit_log_collector", return_value=None)
    GitHubEventCollector.main()
    run.assert_called_once_with()
