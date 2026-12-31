"""Sanity test for the GitHub_IAM wrapper. Full coverage lives in the GitHubApiModule tests."""

import GitHub_IAM


def test_main_delegates_to_api_module(mocker):
    """
    Given: the GitHub_IAM wrapper
    When: main runs
    Then: it only calls the GitHubApiModule entry point run_github_iam
    """
    run = mocker.patch.object(GitHub_IAM, "run_github_iam", return_value=None)
    GitHub_IAM.main()
    run.assert_called_once_with()
