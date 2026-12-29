import pytest


@pytest.mark.parametrize(
    "support_levels, expected_support_label",
    [
        ({"preview"}, "Xsoar Support Level"),
        ({"preview", "partner"}, "Xsoar Support Level"),
        ({"preview", "community"}, "Xsoar Support Level"),
    ],
)
def test_get_highest_support_label_preview(support_levels, expected_support_label):
    """
    Given:
        - Changed packs which include a preview supported pack.

    When:
        - Running get_highest_support_label.

    Then:
        - The XSOAR support level label is returned.
    """
    from github_workflow_scripts.handle_external_pr import get_highest_support_label

    assert get_highest_support_label(support_levels) == expected_support_label
