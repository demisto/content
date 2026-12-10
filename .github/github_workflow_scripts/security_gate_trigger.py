#!/usr/bin/env python3
"""Request a security-weakness scan for the current head commit of a PR.

Trigger: ``pull_request_target`` (opened / synchronize / reopened / ready_for_review).

- If the PR changes no integration/script Python, there is nothing to scan: in enforce mode the
  ``ai-security-scan`` status is set to success directly.
- Otherwise the ``ready-for-security-scan`` label is (re-)added so the Marketplace AI Reviewer poller starts a
  security-only run. The label is removed first when present, because GitHub emits no ``labeled`` event for a
  label that is already there. In enforce mode the status is set to pending, so the PR cannot merge before the
  scan reports.

In shadow mode (any ``SECURITY_GATE_MODE`` other than ``enforce``) no status is written; the reviewer posts its
findings privately and nothing blocks.

Environment:
- ``EVENT_PAYLOAD``: JSON of the triggering GitHub event.
- ``CONTENTBOT_GH_ADMIN_TOKEN``: adds/removes the label. It must be content-bot: the poller only accepts trigger
  labels added by members of the demisto org, which github-actions[bot] is not.
- ``GITHUB_TOKEN``: writes the commit status.
- ``SECURITY_GATE_MODE``: ``enforce`` or anything else (shadow).
"""

from __future__ import annotations

import json
import re

import urllib3
from github import Github
from github.PullRequest import PullRequest
from urllib3.exceptions import InsecureRequestWarning

from utils import get_env_var, timestamped_print

urllib3.disable_warnings(InsecureRequestWarning)
print = timestamped_print

ORG_NAME = "demisto"
REPO_NAME = "content"
TRIGGER_LABEL = "ready-for-security-scan"
STATUS_CONTEXT = "ai-security-scan"
# Keep in sync with SECURITY_GATE_SCANNED_PATH_RE in the ai-reviewer repo (src/config/settings.py).
SCANNED_PATH_RE = re.compile(r"^Packs/[^/]+/(Integrations|Scripts)/[^/]+/[^/]+\.py$")
PENDING_DESCRIPTION = "Security scan queued for the latest changes."
NOTHING_TO_SCAN_DESCRIPTION = "No integration or script code changed; nothing to scan."


def is_enforce_mode(mode: str | None) -> bool:
    return (mode or "").strip().lower() == "enforce"


def changes_scanned_code(pr: PullRequest) -> bool:
    """Whether the PR adds or modifies non-test integration/script Python (same scope as the reviewer's gate)."""
    return any(
        f.status != "removed" and SCANNED_PATH_RE.match(f.filename) and not f.filename.endswith("_test.py")
        for f in pr.get_files()
    )


def readd_trigger_label(pr: PullRequest) -> None:
    """Remove the trigger label if present, then add it, so the poller always sees a fresh ``labeled`` event."""
    if any(label.name == TRIGGER_LABEL for label in pr.get_labels()):
        pr.remove_from_labels(TRIGGER_LABEL)
    pr.add_to_labels(TRIGGER_LABEL)
    print(f"Added '{TRIGGER_LABEL}' to PR #{pr.number}.")


def request_scan(bot_pr: PullRequest, status_pr: PullRequest, enforce: bool) -> str:
    """Request a scan for the PR head and return what was done (for logs and tests).

    Args:
        bot_pr: The PR fetched with the content-bot token (label changes).
        status_pr: The same PR fetched with GITHUB_TOKEN (commit status).
        enforce: Whether the gate is enforcing.
    """
    head_sha = status_pr.head.sha
    commit = status_pr.base.repo.get_commit(head_sha)
    if not changes_scanned_code(bot_pr):
        if enforce:
            commit.create_status(state="success", description=NOTHING_TO_SCAN_DESCRIPTION, context=STATUS_CONTEXT)
        print(f"PR #{bot_pr.number} @ {head_sha[:10]}: no scanned code changed.")
        return "nothing_to_scan"
    if enforce:
        commit.create_status(state="pending", description=PENDING_DESCRIPTION, context=STATUS_CONTEXT)
    readd_trigger_label(bot_pr)
    return "scan_requested"


def main() -> None:
    payload: dict = json.loads(get_env_var("EVENT_PAYLOAD"))
    pr_number = payload.get("pull_request", {}).get("number")
    if not pr_number:
        print("Event payload contains no pull_request.number, exiting.")
        return
    full_name = f"{ORG_NAME}/{REPO_NAME}"
    bot_pr = Github(get_env_var("CONTENTBOT_GH_ADMIN_TOKEN"), verify=False).get_repo(full_name).get_pull(int(pr_number))
    status_pr = Github(get_env_var("GITHUB_TOKEN"), verify=False).get_repo(full_name).get_pull(int(pr_number))
    result = request_scan(bot_pr, status_pr, is_enforce_mode(get_env_var("SECURITY_GATE_MODE", "")))
    print(f"PR #{pr_number}: {result}")


if __name__ == "__main__":
    main()
