import json

import pytest

MODULE = "github_workflow_scripts.request_contributor_review"


@pytest.mark.parametrize(
    "support_type, expected_review_requested",
    [
        ("xsoar", False),
        ("preview", False),
        ("partner", True),
        ("community", True),
    ],
)
def test_check_pack_and_request_review_by_support_type(mocker, tmp_path, support_type, expected_review_requested):
    """
    Given:
        - A modified pack, past its first version, with a specific support type and a contributor.

    When:
        - Running check_pack_and_request_review.

    Then:
        - The contributor is asked to review only for packs which are not reviewed at the XSOAR level.
    """
    from github_workflow_scripts import request_contributor_review

    pack_dir = tmp_path / "MyPack"
    pack_dir.mkdir()
    (pack_dir / "pack_metadata.json").write_text(
        json.dumps({"support": support_type, "currentVersion": "1.0.1", "githubUser": ["contributor"]})
    )
    mocker.patch(f"{MODULE}.PACKS_FULL_PATH", str(tmp_path))
    mocker.patch(f"{MODULE}.get_pr_modified_files_and_packs", return_value=({"MyPack"}, ["file"]))
    mocker.patch(f"{MODULE}.get_pr_author", return_value="author")
    mocker.patch(f"{MODULE}.get_pr_tagged_reviewers", return_value=set())
    mocker.patch(f"{MODULE}.check_if_user_exists", return_value=True)
    check_reviewers = mocker.patch(f"{MODULE}.check_reviewers", return_value=True)

    request_contributor_review.check_pack_and_request_review(pr_number="1")

    assert check_reviewers.called is expected_review_requested
