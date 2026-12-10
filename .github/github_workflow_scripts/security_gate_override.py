#!/usr/bin/env python3
"""Handle removal of the ``security-weakness-detected`` label (a manual override of the security gate).

Trigger: ``pull_request_target`` ``unlabeled`` for ``security-weakness-detected`` (filtered in the workflow).

- Removed by the Marketplace AI Reviewer: a clean re-scan cleared it; nothing to do.
- Removed by a member of the ``content-security-reviewers`` team: the override is accepted. The
  ``ai-security-scan`` status of the current head commit is set to success and a short public comment records who
  cleared it. A new push starts a new scan, which can block again.
- Removed by anyone else: the label is re-added and the actor is told who can clear it. The failing status is
  left as is, so the PR stays blocked.

Environment:
- ``EVENT_PAYLOAD``: JSON of the triggering GitHub event.
- ``CONTENTBOT_GH_ADMIN_TOKEN``: reads team membership, re-adds the label and comments.
- ``GITHUB_TOKEN``: writes the commit status.
"""

from __future__ import annotations

import json

import urllib3
from github import Github
from github.PullRequest import PullRequest
from urllib3.exceptions import InsecureRequestWarning

from utils import get_env_var, timestamped_print

urllib3.disable_warnings(InsecureRequestWarning)
print = timestamped_print

ORG_NAME = "demisto"
REPO_NAME = "content"
GATE_LABEL = "security-weakness-detected"
STATUS_CONTEXT = "ai-security-scan"
OVERRIDE_TEAM_SLUG = "content-security-reviewers"
REVIEWER_BOT = "marketplace-ai-reviewer"


def is_team_member(github_client: Github, username: str) -> bool:
    """Whether ``username`` is in the override team. Fails closed: any API error means not a member."""
    try:
        team = github_client.get_organization(ORG_NAME).get_team_by_slug(OVERRIDE_TEAM_SLUG)
        return team.has_in_members(github_client.get_user(username))
    except Exception as e:
        print(f"Could not check team membership for {username}: {e}")
        return False


def handle_label_removal(bot_client: Github, bot_pr: PullRequest, status_pr: PullRequest, actor: str) -> str:
    """Accept or revert the label removal and return what was done (for logs and tests).

    Args:
        bot_client: Client authenticated as content-bot (team lookup).
        bot_pr: The PR fetched with the content-bot token (label and comment).
        status_pr: The same PR fetched with GITHUB_TOKEN (commit status).
        actor: Login of the user who removed the label.
    """
    if actor == REVIEWER_BOT:
        print(f"PR #{bot_pr.number}: label removed by {REVIEWER_BOT} after a clean scan.")
        return "cleared_by_scan"
    if is_team_member(bot_client, actor):
        status_pr.base.repo.get_commit(status_pr.head.sha).create_status(
            state="success",
            description=f"Cleared by @{actor} ({OVERRIDE_TEAM_SLUG}).",
            context=STATUS_CONTEXT,
        )
        bot_pr.create_issue_comment(f"🔓 The security scan block was cleared by @{actor} (`{OVERRIDE_TEAM_SLUG}`).")
        print(f"PR #{bot_pr.number}: override by {actor} accepted for {status_pr.head.sha[:10]}.")
        return "override_accepted"
    bot_pr.add_to_labels(GATE_LABEL)
    bot_pr.create_issue_comment(
        f"@{actor}, only members of `{OVERRIDE_TEAM_SLUG}` can clear the security scan block, so the "
        f"`{GATE_LABEL}` label was restored. To clear it, fix the weakness and push, or ask the security reviewers."
    )
    print(f"PR #{bot_pr.number}: unauthorized removal by {actor}, label restored.")
    return "override_rejected"


def main() -> None:
    payload: dict = json.loads(get_env_var("EVENT_PAYLOAD"))
    if payload.get("label", {}).get("name") != GATE_LABEL:
        print("Not the security gate label, exiting.")
        return
    pr_number = int(payload["pull_request"]["number"])
    actor = payload.get("sender", {}).get("login", "")
    full_name = f"{ORG_NAME}/{REPO_NAME}"
    bot_client = Github(get_env_var("CONTENTBOT_GH_ADMIN_TOKEN"), verify=False)
    bot_pr = bot_client.get_repo(full_name).get_pull(pr_number)
    status_pr = Github(get_env_var("GITHUB_TOKEN"), verify=False).get_repo(full_name).get_pull(pr_number)
    print(f"PR #{pr_number}: {handle_label_removal(bot_client, bot_pr, status_pr, actor)}")


if __name__ == "__main__":
    main()
