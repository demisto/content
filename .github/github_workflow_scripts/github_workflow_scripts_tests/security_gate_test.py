from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml

from github_workflow_scripts.security_gate_override import (
    GATE_LABEL,
    OVERRIDE_TEAM_SLUG,
    REVIEWER_BOT,
    handle_label_removal,
)
from github_workflow_scripts.security_gate_trigger import (
    STATUS_CONTEXT,
    TRIGGER_LABEL,
    changes_scanned_code,
    is_enforce_mode,
    request_scan,
)

WORKFLOWS = Path(__file__).resolve().parents[2] / "workflows"
SHA = "c" * 40


def _label(name: str) -> MagicMock:
    label = MagicMock()
    label.name = name
    return label


def _file(filename: str, status: str = "modified") -> MagicMock:
    pr_file = MagicMock()
    pr_file.filename = filename
    pr_file.status = status
    return pr_file


def _pr(files=(), labels=()) -> MagicMock:
    pr = MagicMock()
    pr.number = 1
    pr.head.sha = SHA
    pr.get_files.return_value = list(files)
    pr.get_labels.return_value = [_label(name) for name in labels]
    return pr


def _status_kwargs(pr: MagicMock) -> dict:
    pr.base.repo.get_commit.assert_called_once_with(SHA)
    return pr.base.repo.get_commit.return_value.create_status.call_args.kwargs


@pytest.mark.parametrize(
    ("mode", "expected"), [("enforce", True), (" Enforce", True), ("shadow", False), ("", False), (None, False)]
)
def test_is_enforce_mode(mode, expected):
    """Only "enforce" enforces; unset or anything else is shadow."""
    assert is_enforce_mode(mode) is expected


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ([_file("Packs/P/Integrations/I/I.py")], True),
        ([_file("Packs/P/Scripts/S/S.py", "added")], True),
        ([_file("Packs/P/Integrations/I/I_test.py"), _file("Packs/P/ReleaseNotes/1_0_1.md")], False),
        ([_file("Packs/P/Integrations/I/I.py", "removed")], False),
        ([_file("Packs/P/Integrations/I/I.yml")], False),
    ],
)
def test_changes_scanned_code(files, expected):
    """Only added or modified non-test integration/script Python is in scope."""
    assert changes_scanned_code(_pr(files)) is expected


class TestRequestScan:
    def test_enforce_sets_pending_and_readds_label(self):
        """In enforce mode a code change sets the status to pending and re-adds the trigger label."""
        bot_pr, status_pr = _pr([_file("Packs/P/Integrations/I/I.py")], labels=[TRIGGER_LABEL]), _pr()

        assert request_scan(bot_pr, status_pr, enforce=True) == "scan_requested"

        status = _status_kwargs(status_pr)
        assert (status["state"], status["context"]) == ("pending", STATUS_CONTEXT)
        bot_pr.remove_from_labels.assert_called_once_with(TRIGGER_LABEL)
        bot_pr.add_to_labels.assert_called_once_with(TRIGGER_LABEL)

    def test_shadow_adds_label_without_status(self):
        """In shadow mode the scan is requested but no status is written, so nothing ever shows as pending."""
        bot_pr, status_pr = _pr([_file("Packs/P/Scripts/S/S.py")]), _pr()

        assert request_scan(bot_pr, status_pr, enforce=False) == "scan_requested"

        status_pr.base.repo.get_commit.return_value.create_status.assert_not_called()
        bot_pr.remove_from_labels.assert_not_called()
        bot_pr.add_to_labels.assert_called_once_with(TRIGGER_LABEL)

    def test_enforce_nothing_to_scan_passes_without_label(self):
        """In enforce mode a PR with no scanned code gets a success status and no scan is requested."""
        bot_pr, status_pr = _pr([_file("Packs/P/README.md")]), _pr()

        assert request_scan(bot_pr, status_pr, enforce=True) == "nothing_to_scan"

        assert _status_kwargs(status_pr)["state"] == "success"
        bot_pr.add_to_labels.assert_not_called()


class TestOverride:
    @staticmethod
    def _client(is_member: bool) -> MagicMock:
        client = MagicMock()
        client.get_organization.return_value.get_team_by_slug.return_value.has_in_members.return_value = is_member
        return client

    def test_reviewer_bot_removal_is_ignored(self):
        """The reviewer removes the label after a clean scan; nothing else happens."""
        bot_pr, status_pr = _pr(), _pr()

        assert handle_label_removal(self._client(False), bot_pr, status_pr, REVIEWER_BOT) == "cleared_by_scan"

        bot_pr.add_to_labels.assert_not_called()
        status_pr.base.repo.get_commit.assert_not_called()

    def test_team_member_override_sets_success(self):
        """A team member's removal clears the block on the current head commit."""
        client, bot_pr, status_pr = self._client(True), _pr(), _pr()

        assert handle_label_removal(client, bot_pr, status_pr, "secreviewer") == "override_accepted"

        status = _status_kwargs(status_pr)
        assert (status["state"], status["context"]) == ("success", STATUS_CONTEXT)
        assert "@secreviewer" in status["description"]
        client.get_organization.return_value.get_team_by_slug.assert_called_once_with(OVERRIDE_TEAM_SLUG)
        bot_pr.add_to_labels.assert_not_called()

    def test_non_member_removal_is_reverted(self):
        """Anyone else's removal restores the label and leaves the failing status in place."""
        bot_pr, status_pr = _pr(), _pr()

        assert handle_label_removal(self._client(False), bot_pr, status_pr, "author") == "override_rejected"

        bot_pr.add_to_labels.assert_called_once_with(GATE_LABEL)
        status_pr.base.repo.get_commit.assert_not_called()

    def test_team_lookup_error_fails_closed(self):
        """If team membership cannot be read, the removal is reverted."""
        client, bot_pr, status_pr = MagicMock(), _pr(), _pr()
        client.get_organization.side_effect = RuntimeError("API down")

        assert handle_label_removal(client, bot_pr, status_pr, "secreviewer") == "override_rejected"


class TestWorkflows:
    @staticmethod
    def _load(name: str) -> dict:
        workflow = yaml.safe_load((WORKFLOWS / name).read_text())
        workflow["on"] = workflow.pop(True)  # PyYAML parses the bare `on` key as True
        return workflow

    @pytest.mark.parametrize("name", ["security-scan-on-push.yml", "security-weakness-override.yml"])
    def test_never_checks_out_pr_code(self, name):
        """pull_request_target jobs must not check out the PR head (they run with secrets on fork PRs)."""
        workflow = self._load(name)
        assert "pull_request_target" in workflow["on"]
        for job in workflow["jobs"].values():
            for step in job["steps"]:
                if step.get("uses", "").startswith("actions/checkout"):
                    assert "ref" not in step.get("with", {})

    def test_scan_triggers_on_every_push(self):
        types = self._load("security-scan-on-push.yml")["on"]["pull_request_target"]["types"]
        assert {"opened", "synchronize", "reopened"} <= set(types)

    def test_override_filters_on_gate_label(self):
        job = self._load("security-weakness-override.yml")["jobs"]["security_gate_override"]
        assert f"github.event.label.name == '{GATE_LABEL}'" in job["if"]
