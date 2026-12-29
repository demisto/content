import pytest


@pytest.mark.parametrize(
    "support_type, expected_should_skip",
    [
        ("xsoar", False),
        ("preview", False),
        ("partner", False),
        ("community", False),
        ("developer", True),
    ],
)
def test_pack_support_condition(mocker, support_type, expected_should_skip):
    """
    Given:
        - A pack with a specific support type.

    When:
        - Checking PackSupportCondition.

    Then:
        - Only packs with an unknown support type are skipped.
    """
    from github_workflow_scripts.skip_conditions import PackSupportCondition

    condition = PackSupportCondition(
        pack="MyPack", pr=mocker.MagicMock(), git_repo=mocker.MagicMock(), branch_metadata={"support": support_type}
    )

    assert condition.check().should_skip is expected_should_skip
