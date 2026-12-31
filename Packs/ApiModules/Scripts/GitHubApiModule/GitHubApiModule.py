import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from IAMApiModule import *
from TAXII2ApiModule import *
from MCPApiModule import *

import codecs
import copy
import json
import sys
from typing import Any
import requests
import urllib3
import traceback
import plyara
import plyara.utils
import tldextract
import math
import re
from datetime import UTC, datetime
import dateparser

GITHUB_API_VERSION = "2026-03-10"
GITHUB_PAGE_SIZE = 100  # API maximum
GITHUB_ACCEPT_HEADER = "application/vnd.github.v3+json"


def get_ucp_api_key() -> str:
    """Returns the personal access token brokered by the Unified Connector Platform `api_key` profile.

    For GitHub MCP, whose MCP client is not a BaseClient (BaseClient injects the token itself). The remote GitHub
    MCP server accepts only a personal access token, which does not expire, so reading it once per run is enough.
    """
    credentials = get_ucp_credentials()
    key = credentials.get("api_key", credentials).get("key", "")  # `api_key` auth parameter arrives as `key`
    if not key:
        raise DemistoException("The API token from the connector is empty.")
    return key


class GitHubClient(BaseClient):
    """GitHub REST API client.

    Authentication: under the Unified Connector Platform the personal access token arrives through an
    `api_key` connection profile and BaseClient injects it per request (`Authorization: Bearer <key>`).
    Outside UCP the token configured on the instance is sent as a Bearer token.

    `api_version=None` omits the `X-GitHub-Api-Version` header (older GitHub Enterprise Server versions reject
    versions they do not know). `token_required=False` allows unauthenticated calls outside UCP.
    """

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        verify: bool = True,
        proxy: bool = False,
        accept: str = GITHUB_ACCEPT_HEADER,
        api_version: str | None = GITHUB_API_VERSION,
        token_required: bool = True,
        headers: dict | None = None,
        ok_codes: tuple = (),
    ):
        headers = {"Accept": accept} | (headers or {})
        if api_version:
            headers["X-GitHub-Api-Version"] = api_version
        if not should_use_ucp_auth():
            if token:
                headers["Authorization"] = f"Bearer {token}"
            elif token_required:
                raise DemistoException("The API Token is required.")
        super().__init__(base_url=base_url, verify=verify, proxy=proxy, headers=headers, ok_codes=ok_codes)

    def get_page(self, full_url: str, params: dict | None = None) -> tuple[list, str | None]:
        """Sends a GET request and returns the response list and the `rel="next"` URL from the Link header, if any."""
        response = self._http_request("GET", full_url=full_url, params=params, resp_type="response")
        return response.json(), response.links.get("next", {}).get("url")


""" GITHUB """


# Disable insecure warnings
urllib3.disable_warnings()

""" CONSTANTS """
MAX_FETCH_PAGE_RESULTS = 100

RELEASE_HEADERS = ["ID", "Name", "Download_count", "Body", "Created_at", "Published_at"]
ISSUE_HEADERS = [
    "ID",
    "Repository",
    "Organization",
    "Title",
    "State",
    "Body",
    "Created_at",
    "Updated_at",
    "Closed_at",
    "Closed_by",
    "Assignees",
    "Labels",
]
PROJECT_HEADERS = ["Name", "ID", "Number", "Columns"]
FILE_HEADERS = ["Name", "Path", "Type", "Size", "SHA", "DownloadUrl"]

# Headers to be sent in requests
MEDIA_TYPE_INTEGRATION_PREVIEW = "application/vnd.github.machine-man-preview+json"
PROJECTS_PREVIEW = "application/vnd.github.inertia-preview+json"
PROJECTS_PREVIEW_HEADERS = {"Accept": PROJECTS_PREVIEW}

DEFAULT_PAGE_SIZE = 50
DEFAULT_PAGE_NUMBER = 1
""" HELPER FUNCTIONS """


def github_delete_file_command(client):
    args = demisto.args()
    commit_message = args.get("commit_message")
    path_to_file = args.get("path_to_file")
    branch = args.get("branch_name")

    # 1. Get the file's current SHA
    # Endpoint: GET /repos/{owner}/{repo}/contents/{path}
    get_url = f"{client.file_suffix}/{path_to_file}"
    try:
        response = client.http_request("GET", get_url)
        file_sha = response.get("sha")
    except Exception as e:
        # Handle file not found (404) or other API errors
        raise DemistoException(f"Could not retrieve file SHA for deletion: {e}")

    # 2. Build the DELETE request body
    delete_body = {"message": commit_message, "sha": file_sha, "branch": branch}

    # 3. Delete the file by sending a DELETE request with the commit info
    # Endpoint: DELETE /repos/{owner}/{repo}/contents/{path}
    try:
        delete_url = f"{client.file_suffix}/{path_to_file}"
        response = client.http_request("DELETE", delete_url, data=delete_body)

        # Format the command result for XSOAR
        hr_output = f"Successfully deleted file **{path_to_file}** from branch **{branch}**."
        return_results(
            CommandResults(
                readable_output=hr_output,
                outputs_prefix="GitHub.File",
                outputs_key_field="path",
                outputs={"path": path_to_file, "sha": response.get("commit", {}).get("sha"), "deleted": True},
            )
        )

    except Exception as e:
        raise DemistoException(f"Failed to delete file on GitHub: {e}")


def create_jwt(private_key: str, integration_id: str):
    """
    Create a JWT token used for getting access token. It's needed for github bots.
    POSTs https://api.github.com/app/installations/<installation_id>/access_tokens
    :param private_key: str: github's private key
    :param integration_id: str: ID of the github integration (bot)
    """
    import jwt

    now = int(time.time())
    expiration = 60
    payload = {"iat": now, "exp": now + expiration, "iss": integration_id}
    jwt_token = jwt.encode(payload, private_key, algorithm="RS256")
    return jwt_token


def get_installation_access_token(base_url: str, installation_id: str, jwt_token: str, verify: bool):
    """
    Get an access token for the given installation id.
    POSTs https://api.github.com/app/installations/<installation_id>/access_tokens
    :param base_url: str: the GitHub REST API URL
    :param installation_id: str: the id of the installation (where the bot was installed)
    :param jwt_token: str token needed in the request for retrieving the access token
    :param verify: bool: whether to verify the server certificate
    """
    response = requests.post(
        f"{base_url}/app/installations/{installation_id}/access_tokens",
        headers={
            "Authorization": f"Bearer {jwt_token}",
            "Accept": MEDIA_TYPE_INTEGRATION_PREVIEW,
        },
        verify=verify,
    )
    if response.status_code == 201:
        return response.json()["token"]
    elif response.status_code == 403:
        return_error("403 Forbidden - The credentials are incorrect")
        return None
    elif response.status_code == 404:
        return_error("404 Not found - Installation wasn't found")
        return None
    else:
        return_error(f"Encountered an error: {response.text}")
        return None


def safe_get(obj_to_fetch_from: dict, what_to_fetch: str, default_val: dict | list | str) -> Any:
    """Guarantees the default value in place of a Nonetype object when the value for a given key is explicitly None

    Args:
        obj_to_fetch_from (dict): The dictionary to fetch from
        what_to_fetch (str): The key for the desired value
        default_val: The default value to set instead of None

    Returns:
        The fetched value unless it is None in which case the default is returned instead
    """
    val = obj_to_fetch_from.get(what_to_fetch, default_val)
    if val is None:
        val = default_val
    return val


def raise_github_error(res: requests.Response):
    """Raises a DemistoException describing a GitHub API error response (status code >= 400)."""
    demisto.debug(f"GitHub API error response [{res.status_code} {res.reason}] for {res.request.method} {res.url}: {res.text}")
    try:
        json_res = res.json()
        # add message from GitHub if available
        err_msg = json_res.get("message", "")
        if err_msg and "documentation_url" in json_res:
            err_msg += f" see: {json_res['documentation_url']}"
        errors = json_res.get("errors")
        if errors is None:
            err_msg = f"Error in API call to the GitHub Integration [{res.status_code}] {res.reason}. {err_msg}"
        elif isinstance(errors, list) and errors:
            first_error = errors[0]
            if isinstance(first_error, str):
                # validation-error-simple: errors is list[str]
                err_msg = f"Error: {', '.join(str(e) for e in errors)}. {err_msg}"
            else:
                match first_error:
                    case {"code": "missing_field", "field": field}:
                        err_msg = f'Error: the field: "{field}" requires a value. {err_msg}'

                    case {"code": "invalid", "field": "q", "message": message}:
                        err_msg = f"Error: invalid query - {message}. {err_msg}"

                    case {"code": "invalid", "field": field}:
                        err_msg = f'Error: the field: "{field}" has an invalid value. {err_msg}'

                    case {"code": "missing", "resource": resource}:
                        err_msg = f"Error: {resource} does not exist. {err_msg}"

                    case {"code": "already_exists", "field": field}:
                        err_msg = f"Error: the field {field} must be unique. {err_msg}"

                    case _:
                        err_msg = f"Error in API call to the GitHub Integration [{res.status_code}] - {res.reason}. {err_msg}"
        else:
            # errors is None-like, empty list, or unexpected type
            err_msg = f"Error in API call to the GitHub Integration [{res.status_code}] - {res.reason}. {err_msg}"
        raise DemistoException(err_msg)

    except ValueError as exc:
        demisto.debug(f"Failed to parse GitHub error response as JSON: {exc!r}")
        raise DemistoException(f"Error in API call to GitHub Integration [{res.status_code}] - {res.reason}")


class GitHubIntegrationClient(GitHubClient):
    """Client for the GitHub integration: the configured repository's paths and GitHub's error messages.

    No `X-GitHub-Api-Version` header is sent, so GitHub serves its default API version, which the integration's
    commands and outputs are built on (older GitHub Enterprise Server versions also reject versions they do not know).
    Under the Unified Connector Platform BaseClient injects the brokered token on every request.
    """

    def __init__(self, base_url: str, token: str | None, verify: bool, proxy: bool, user: str | None, repository: str | None):
        super().__init__(base_url, token=token, verify=verify, proxy=proxy, api_version=None)
        self.user = user
        self.repository = repository
        self.user_suffix = f"/repos/{user}/{repository}"
        self.issue_suffix = f"{self.user_suffix}/issues"
        self.project_suffix = f"{self.user_suffix}/projects"
        self.release_suffix = f"{self.user_suffix}/releases"
        self.pulls_suffix = f"{self.user_suffix}/pulls"
        self.file_suffix = f"{self.user_suffix}/contents"

    def http_request(
        self,
        method: str,
        url_suffix: str = "",
        params: dict | None = None,
        data: Any = None,
        headers: dict | None = None,
        is_raw_response: bool = False,
        full_url: str | None = None,
        authenticated: bool = True,
    ) -> Any:
        """Sends a request to the GitHub API.

        `headers` are added to the client's headers (Accept and the token) instead of replacing them.
        `authenticated=False` sends no token, for endpoints that are unauthenticated by design.
        Returns the response for 202/204, the decoded body when `is_raw_response`, otherwise the JSON body.
        """
        request_headers = self._headers | (headers or {})
        if not authenticated:
            request_headers.pop("Authorization", None)
        skip_ucp_auth = self._skip_ucp_auth
        self._skip_ucp_auth = skip_ucp_auth or not authenticated
        try:
            res = self._http_request(
                method,
                url_suffix=url_suffix,
                full_url=full_url,
                params=params,
                json_data=data if data else None,
                headers=request_headers,
                resp_type="response",
                error_handler=raise_github_error,
            )
        finally:
            self._skip_ucp_auth = skip_ucp_auth

        try:
            if res.status_code in (204, 202):
                return res
            elif is_raw_response:
                return res.content.decode("utf-8")
            else:
                return res.json()

        except Exception as excep:
            return_error(f"Error in HTTP request - {excep!s}")


def data_formatting(title, body, labels, assignees, state):
    """This method creates a dictionary to be used as "data" field in an http request."""
    data = {}
    if title is not None:
        data["title"] = title

    if body is not None:
        data["body"] = body

    if state is not None:
        data["state"] = state

    if labels is not None:
        data["labels"] = labels.split(",")

    if assignees is not None:
        data["assignees"] = assignees.split(",")

    return data


def context_create_issue(response, issue):
    """Create GitHub.Issue EntryContext and results to be printed in Demisto.

    Args:
        response (dict): The raw HTTP response to be inserted to the 'Contents' field.
        issue (dict or list): A dictionary or a list of dictionaries formatted for Demisto results.
    """
    ec = {"GitHub.Issue(val.Repository == obj.Repository && val.ID == obj.ID)": issue}
    return_outputs(tableToMarkdown("Issues:", issue, headers=ISSUE_HEADERS, removeNull=True), ec, response)


def list_create(issue, list_name, element_name):
    """Creates a list if parameters exist in issue.

    Args:
        issue(dict): an issue from GitHub.
        list_name (str): the name of the list in the issue.
        element_name (str): the field name of the element in the list.

    Returns:
        The created list or None if it does not exist.
    """
    if issue.get(list_name) is not None:
        return [element.get(element_name) for element in issue.get(list_name)]

    else:
        return None


def issue_format(issue):
    """Create a dictionary with selected fields representing an issue in Demisto.

    Args:
        issue (dict): An HTTP response representing an issue, formatted as a dictionary

    Returns:
        (dict). representing an issue in Demisto.
    """
    closed_by = None
    if issue.get("closed_by") is not None and issue.get("state") == "closed":
        closed_by = issue.get("closed_by").get("login")

    org = ""
    repository_url = issue.get("repository_url").split("/")
    repo = repository_url[-1]
    if len(repository_url) > 1:
        org = repository_url[-2]

    form = {
        "ID": issue.get("number"),
        "Repository": repo,
        "Organization": org,
        "Title": issue.get("title"),
        "Body": issue.get("body"),
        "State": issue.get("state"),
        "Labels": list_create(issue, "labels", "name"),
        "Assignees": list_create(issue, "assignees", "login"),
        "Created_at": issue.get("created_at"),
        "Updated_at": issue.get("updated_at"),
        "Closed_at": issue.get("closed_at"),
        "Closed_by": closed_by,
        "Unique_ID": issue.get("id"),
    }
    return form


def create_issue_table(issue_list, response, limit):
    """Get an HTTP response and a list containing several issues, sends each issue to be reformatted.

    Args:
        issue_list(list): derived from the HTTP response
        response (dict):A raw HTTP response sent for 'Contents' field in context

    Returns:
        The issues are sent to Demisto as a list.
    """
    issue_list.reverse()
    issue_table = []
    issue_count = 0
    for issue in issue_list:
        issue_table.append(issue_format(issue))
        issue_count = issue_count + 1
        if issue_count == limit:
            break

    context_create_issue(response, issue_table)


def format_commit_outputs(commit: dict = {}) -> dict:
    """Take GitHub API commit data and format to expected context outputs

    Args:
        commit (dict): commit data returned from GitHub API

    Returns:
        (dict): commit object formatted to expected context outputs
    """
    author = commit.get("author", {})
    ec_author = {"Date": author.get("date"), "Name": author.get("name"), "Email": author.get("email")}
    committer = commit.get("committer", {})
    ec_committer = {"Date": committer.get("date"), "Name": committer.get("name"), "Email": committer.get("email")}
    parents = commit.get("parents", [])
    formatted_parents = [{"SHA": parent.get("sha")} for parent in parents]

    verification = commit.get("verification", {})
    ec_verification = {
        "Verified": verification.get("verified"),
        "Reason": verification.get("reason"),
        "Signature": verification.get("signature"),
        "Payload": verification.get("payload"),
    }

    ec_object = {
        "SHA": commit.get("sha"),
        "Author": ec_author,
        "Committer": ec_committer,
        "Message": commit.get("message"),
        "Parent": formatted_parents,
        "TreeSHA": commit.get("tree", {}).get("sha"),
        "Verification": ec_verification,
    }
    return ec_object


def format_label_outputs(label: dict = {}) -> dict:
    """Take GitHub API label data and format to expected context outputs

    Args:
        label (dict): label data returned from GitHub API

    Returns:
        (dict): label object formatted to expected context outputs
    """
    ec_object = {
        "ID": label.get("id"),
        "NodeID": label.get("node_id"),
        "Name": label.get("name"),
        "Description": label.get("description"),
        "Color": label.get("Color"),
        "Default": label.get("default"),
    }
    return ec_object


def format_user_outputs(user: dict = {}) -> dict:
    """Take GitHub API user data and format to expected context outputs

    Args:
        user (dict): user data returned from GitHub API

    Returns:
        (dict): user object formatted to expected context outputs
    """
    ec_user = {
        "Login": user.get("login"),
        "ID": user.get("id"),
        "NodeID": user.get("node_id"),
        "Type": user.get("type"),
        "SiteAdmin": user.get("site_admin"),
    }
    return ec_user


def format_pr_review_comment_outputs(review_comment: dict = {}) -> dict:
    """Take GitHub API pr review comment data and format to expected context outputs

    Args:
        review_comment (dict): pre review comment data returned from GitHub API

    Returns:
        (dict): pr review comment object formatted to expected context outputs
    """
    ec_pr_review_comment = {
        "ID": review_comment.get("id"),
        "NodeID": review_comment.get("node_id"),
        "PullRequestReviewID": review_comment.get("pull_request_review_id"),
        "DiffHunk": review_comment.get("diff_hunk"),
        "Path": review_comment.get("path"),
        "Position": review_comment.get("position"),
        "OriginalPosition": review_comment.get("original_position"),
        "CommitID": review_comment.get("commit_id"),
        "OriginalCommitID": review_comment.get("original_commit_id"),
        "InReplyToID": review_comment.get("in_reply_to_id"),
        "User": format_user_outputs(review_comment.get("user", {})),
        "Body": review_comment.get("body"),
        "CreatedAt": review_comment.get("created_at"),
        "UpdatedAt": review_comment.get("updated_at"),
        "AuthorAssociation": review_comment.get("author_association"),
    }
    return ec_pr_review_comment


def format_team_outputs(team: dict = {}) -> dict:
    """Take GitHub API team data and format to expected context outputs

    Args:
        team (dict): team data returned from GitHub API

    Returns:
        (dict): team object formatted to expected context outputs
    """
    ec_team = {
        "ID": team.get("id"),
        "NodeID": team.get("node_id"),
        "Name": team.get("name"),
        "Slug": team.get("slug"),
        "Description": team.get("description"),
        "Privacy": team.get("privacy"),
        "Permission": team.get("permission"),
        "Parent": team.get("parent"),
    }
    return ec_team


def format_head_or_base_outputs(head_or_base: dict = {}) -> dict:
    """Take GitHub API head or base branch data and format to expected context outputs

    Args:
        head_or_base (dict): head or base branch data returned from GitHub API

    Returns:
        (dict): head or base branch object formatted to expected context outputs
    """
    head_or_base_user = head_or_base.get("user", {})
    ec_head_or_base_user = format_user_outputs(head_or_base_user)
    head_or_base_repo = head_or_base.get("repo", {})

    if head_or_base_repo:
        head_or_base_repo_owner = head_or_base_repo.get("owner", {})
    else:  # in case of a deleted fork
        head_or_base_repo = {}
        head_or_base_repo_owner = {"Login": "Unknown"}

    ec_head_or_base_repo_owner = format_user_outputs(head_or_base_repo_owner)
    ec_head_repo = {
        "ID": head_or_base_repo.get("id"),
        "NodeID": head_or_base_repo.get("node_id"),
        "Name": head_or_base_repo.get("name"),
        "FullName": head_or_base_repo.get("full_name"),
        "Owner": ec_head_or_base_repo_owner,
        "Private": head_or_base_repo.get("private"),
        "Description": head_or_base_repo.get("description"),
        "Fork": head_or_base_repo.get("fork"),
        "Language": head_or_base_repo.get("language"),
        "ForksCount": head_or_base_repo.get("forks_count"),
        "StargazersCount": head_or_base_repo.get("stargazers_count"),
        "WatchersCount": head_or_base_repo.get("watchers_count"),
        "Size": head_or_base_repo.get("size"),
        "DefaultBranch": head_or_base_repo.get("default_branch"),
        "OpenIssuesCount": head_or_base_repo.get("open_issues_count"),
        "Topics": head_or_base_repo.get("topics"),
        "HasIssues": head_or_base_repo.get("has_issues"),
        "HasProjects": head_or_base_repo.get("has_projects"),
        "HasWiki": head_or_base_repo.get("has_wiki"),
        "HasPages": head_or_base_repo.get("has_pages"),
        "HasDownloads": head_or_base_repo.get("has_downloads"),
        "Archived": head_or_base_repo.get("archived"),
        "Disabled": head_or_base_repo.get("disabled"),
        "PushedAt": head_or_base_repo.get("pushed_at"),
        "CreatedAt": head_or_base_repo.get("created_at"),
        "UpdatedAt": head_or_base_repo.get("updated_at"),
        "AllowRebaseMerge": head_or_base_repo.get("allow_rebase_merge"),
        "AllowSquashMerge": head_or_base_repo.get("allow_squash_merge"),
        "AllowMergeCommit": head_or_base_repo.get("allow_merge_commit"),
        "SucscribersCount": head_or_base_repo.get("subscribers_count"),
    }
    ec_head_or_base = {
        "Label": head_or_base.get("label"),
        "Ref": head_or_base.get("ref"),
        "SHA": head_or_base.get("sha"),
        "User": ec_head_or_base_user,
        "Repo": ec_head_repo,
    }
    return ec_head_or_base


def format_pr_outputs(pull_request: dict = {}) -> dict:
    """Take GitHub API Pull Request data and format to expected context outputs

    Args:
        pull_request (dict): Pull Request data returned from GitHub API

    Returns:
        (dict): Pull Request object formatted to expected context outputs
    """
    user_data = safe_get(pull_request, "user", {})
    ec_user = format_user_outputs(user_data)

    labels_data = safe_get(pull_request, "labels", [])
    ec_labels = [format_label_outputs(label) for label in labels_data]

    milestone_data = safe_get(pull_request, "milestone", {})
    creator = safe_get(milestone_data, "creator", {})
    ec_creator = format_user_outputs(creator)
    ec_milestone = {
        "ID": milestone_data.get("id"),
        "NodeID": milestone_data.get("node_id"),
        "Number": milestone_data.get("number"),
        "State": milestone_data.get("state"),
        "Title": milestone_data.get("title"),
        "Description": milestone_data.get("description"),
        "OpenIssues": milestone_data.get("open_issues"),
        "ClosedIssues": milestone_data.get("closed_issues"),
        "CreatedAt": milestone_data.get("created_at"),
        "UpdatedAt": milestone_data.get("updated_at"),
        "ClosedAt": milestone_data.get("closed_at"),
        "DueOn": milestone_data.get("due_on"),
    }
    if creator:
        ec_milestone["Creator"] = ec_creator

    assignees_data = safe_get(pull_request, "assignees", [])
    ec_assignee = [format_user_outputs(assignee) for assignee in assignees_data]

    requested_reviewers_data = safe_get(pull_request, "requested_reviewers", [])
    ec_requested_reviewer = [format_user_outputs(requested_reviewer) for requested_reviewer in requested_reviewers_data]

    requested_teams_data = safe_get(pull_request, "requested_teams", [])
    ec_requested_team = [format_team_outputs(requested_team) for requested_team in requested_teams_data]

    head_data = safe_get(pull_request, "head", {})
    ec_head = format_head_or_base_outputs(head_data)

    base_data = safe_get(pull_request, "base", {})
    ec_base = format_head_or_base_outputs(base_data)

    merged_by_data = safe_get(pull_request, "merged_by", {})
    ec_merged_by = format_user_outputs(merged_by_data)

    ec_object = {
        "ID": pull_request.get("id"),
        "NodeID": pull_request.get("node_id"),
        "Number": pull_request.get("number"),
        "State": pull_request.get("state"),
        "Locked": pull_request.get("locked"),
        "Body": pull_request.get("body"),
        "ActiveLockReason": pull_request.get("active_lock_reason"),
        "CreatedAt": pull_request.get("created_at"),
        "UpdatedAt": pull_request.get("updated_at"),
        "ClosedAt": pull_request.get("closed_at"),
        "MergedAt": pull_request.get("merged_at"),
        "MergeCommitSHA": pull_request.get("merge_commit_sha"),
        "AuthorAssociation": pull_request.get("author_association"),
        "Draft": pull_request.get("draft"),
        "Merged": pull_request.get("merged"),
        "Mergeable": pull_request.get("mergeable"),
        "Rebaseable": pull_request.get("rebaseable"),
        "MergeableState": pull_request.get("mergeable_state"),
        "Comments": pull_request.get("comments"),
        "ReviewComments": pull_request.get("review_comments"),
        "MaintainerCanModify": pull_request.get("maintainer_can_modify"),
        "Commits": pull_request.get("commits"),
        "Additions": pull_request.get("additions"),
        "Deletions": pull_request.get("deletions"),
        "ChangedFiles": pull_request.get("changed_files"),
    }
    if user_data:
        ec_object["User"] = ec_user
    if labels_data:
        ec_object["Label"] = ec_labels
    if assignees_data:
        ec_object["Assignee"] = ec_assignee
    if requested_reviewers_data:
        ec_object["RequestedReviewer"] = ec_requested_reviewer
    if requested_teams_data:
        ec_object["RequestedTeam"] = ec_requested_team
    if head_data:
        ec_object["Head"] = ec_head
    if base_data:
        ec_object["Base"] = ec_base
    if merged_by_data:
        ec_object["MergedBy"] = ec_merged_by
    if milestone_data:
        ec_object["Milestone"] = ec_milestone
    return ec_object


def format_comment_outputs(comment: dict, issue_number: int | str) -> dict:
    """Take GitHub API Comment data and format to expected context outputs

    Args:
        comment (dict): Comment data returned from GitHub API
        issue_number (int): The number of the issue to which the comment belongs

    Returns:
        (dict): Comment object formatted to expected context outputs
    """
    ec_object = {
        "IssueNumber": int(issue_number) if isinstance(issue_number, str) else issue_number,
        "ID": comment.get("id"),
        "NodeID": comment.get("node_id"),
        "Body": comment.get("body"),
        "User": format_user_outputs(comment.get("user", {})),
    }
    return ec_object


""" COMMANDS """


def github_test_module(client):
    client.http_request(method="GET", url_suffix=client.issue_suffix, params={"state": "all"})
    demisto.results("ok")


def create_pull_request(client, create_vals: dict = {}) -> dict:
    suffix = client.pulls_suffix
    response = client.http_request("POST", url_suffix=suffix, data=create_vals)
    return response


def create_pull_request_command(client):
    args = demisto.args()
    create_vals = dict(args.items())
    maintainer_can_modify = args.get("maintainer_can_modify")
    if maintainer_can_modify:
        create_vals["maintainer_can_modify"] = maintainer_can_modify == "true"
    draft = args.get("draft")
    if draft:
        create_vals["draft"] = draft == "true"
    response = create_pull_request(client, create_vals)

    ec_object = format_pr_outputs(response)
    ec = {"GitHub.PR(val.Number === obj.Number)": ec_object}
    human_readable = tableToMarkdown(f"Created Pull Request #{response.get('number')}", ec_object, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def list_branch_pull_requests(
    client, branch_name: str, repository: Optional[str] = None, organization: Optional[str] = None
) -> List[Dict]:
    """
    Performs API request to GitHub service and formats the returned pull requests details to outputs.
    Args:
        branch_name (str): Name of the branch to retrieve its PR.
        repository (Optional[str]): Repository the branch resides in. Defaults to 'REPOSITORY' if not given.
        organization (Optional[str]): Organization the branch resides in. Defaults to 'USER' if not given.

    Returns:
        (List[Dict]): List of the formatted pull requests outputs.
    """
    repository = repository if repository else client.repository
    organization = organization if organization else client.user
    suffix = f"/repos/{organization}/{repository}/pulls?head={organization}:{branch_name}"
    response = client.http_request("GET", url_suffix=suffix)
    formatted_outputs = [format_pr_outputs(output) for output in response]

    return formatted_outputs


def list_branch_pull_requests_command(client) -> None:
    """
    List all pull requests corresponding to the given 'branch_name' in 'organization'
    Args:
        - 'branch_name': Branch name to retrieve its pull requests.
        - 'organization': Organization the branch belongs to.
        - 'repository': The repository the branch belongs to. Uses 'REPOSITORY' parameter if not given.
    Returns:
        (None): Results to XSOAR.
    """
    args = demisto.args()
    branch_name = args.get("branch_name", "")
    organization = args.get("organization")
    repository = args.get("repository")
    formatted_outputs = list_branch_pull_requests(client, branch_name, repository, organization)

    return_results(
        CommandResults(
            outputs_prefix="GitHub.PR",
            outputs_key_field="Number",
            outputs=formatted_outputs,
            readable_output=tableToMarkdown(f"Pull Request For Branch #{branch_name}", formatted_outputs, removeNull=True),
        )
    )


def is_pr_merged(client, pull_number: int | str):
    suffix = client.pulls_suffix + f"/{pull_number}/merge"
    response = client.http_request("GET", url_suffix=suffix)
    return response


def is_pr_merged_command(client):
    args = demisto.args()
    pull_number = args.get("pull_number")

    # raises 404 not found error if the pr was not merged
    is_pr_merged(client, pull_number)
    demisto.results(f"Pull Request #{pull_number} was Merged")


def update_pull_request(client, pull_number: int | str, update_vals: dict = {}) -> dict:
    suffix = client.pulls_suffix + f"/{pull_number}"
    response = client.http_request("PATCH", url_suffix=suffix, data=update_vals)
    return response


def update_pull_request_command(client):
    args = demisto.args()
    pull_number = args.get("pull_number")
    update_vals = {key: val for key, val in args.items() if key != "pull_number"}
    if not update_vals:
        return_error(
            'You must provide a value for at least one of the command\'s arguments "title", "body", "state",'
            ' "base" or "maintainer_can_modify" that you would like to update the pull request with'
        )
    maintainer_can_modify = update_vals.get("maintainer_can_modify")
    if maintainer_can_modify:
        update_vals["maintainer_can_modify"] = maintainer_can_modify == "true"
    response = update_pull_request(client, pull_number, update_vals)

    ec_object = format_pr_outputs(response)
    ec = {"GitHub.PR(val.Number === obj.Number)": ec_object}
    human_readable = tableToMarkdown(f"Updated Pull Request #{pull_number}", ec_object, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def list_teams(client, organization: str) -> list:
    suffix = f"/orgs/{organization}/teams"
    response = client.http_request("GET", url_suffix=suffix)
    return response


def list_teams_command(client):
    args = demisto.args()
    organization = args.get("organization")
    response = list_teams(client, organization)

    ec_object = [format_team_outputs(team) for team in response]
    ec = {"GitHub.Team(val.ID === obj.ID)": ec_object}
    human_readable = tableToMarkdown(f'Teams for Organization "{organization}"', ec_object, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def get_pull_request(client, pull_number: int | str, repository: str = None, organization: str = None):
    if repository and organization and pull_number:
        suffix = f"/repos/{organization}/{repository}/pulls/{pull_number}"
    else:
        suffix = client.pulls_suffix + f"/{pull_number}"
    response = client.http_request("GET", url_suffix=suffix)
    return response


def get_pull_request_command(client):
    args = demisto.args()
    pull_number = args.get("pull_number")
    organization = args.get("organization")
    repository = args.get("repository")
    response = get_pull_request(client, pull_number, repository, organization)

    ec_object = format_pr_outputs(response)
    ec = {"GitHub.PR(val.Number === obj.Number)": ec_object}
    human_readable = tableToMarkdown(f"Pull Request #{pull_number}", ec_object, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def add_label(client, issue_number: int | str, labels: list):
    suffix = client.issue_suffix + f"/{issue_number}/labels"
    response = client.http_request("POST", url_suffix=suffix, data={"labels": labels})
    return response


def add_label_command(client):
    args = demisto.args()
    issue_number = args.get("issue_number")
    labels = argToList(args.get("labels"))
    add_label(client, issue_number, labels)
    labels_for_msg = [f'"{label}"' for label in labels]
    msg = f"{' and '.join(labels_for_msg)} Successfully Added to Issue #{issue_number}"
    msg = "Labels " + msg if "and" in msg else "Label " + msg
    demisto.results(msg)


def get_commit(client, commit_sha: str) -> dict:
    suffix = client.user_suffix + f"/git/commits/{commit_sha}"
    response = client.http_request("GET", url_suffix=suffix)
    return response


def get_commit_command(client):
    args = demisto.args()
    commit_sha = args.get("commit_sha")
    response = get_commit(client, commit_sha)

    ec_object = format_commit_outputs(response)
    ec = {"GitHub.Commit(val.SHA === obj.SHA)": ec_object}
    human_readable = tableToMarkdown(f"Commit *{commit_sha[:10]}*", ec_object, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def list_pr_reviews(client, pull_number: int | str) -> list:
    suffix = client.pulls_suffix + f"/{pull_number}/reviews"
    response = client.http_request("GET", url_suffix=suffix)
    return response


def list_pr_reviews_command(client):
    args = demisto.args()
    pull_number = args.get("pull_number")
    response = list_pr_reviews(client, pull_number)

    formatted_pr_reviews = [
        {
            "ID": pr_review.get("id"),
            "NodeID": pr_review.get("node_id"),
            "Body": pr_review.get("body"),
            "CommitID": pr_review.get("commit_id"),
            "State": pr_review.get("state"),
            "User": format_user_outputs(pr_review.get("user", {})),
        }
        for pr_review in response
    ]
    ec_object = {"Number": pull_number, "Review": formatted_pr_reviews}
    ec = {"GitHub.PR(val.Number === obj.Number)": ec_object}
    human_readable = tableToMarkdown(f"Pull Request Reviews for #{pull_number}", formatted_pr_reviews, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def list_pr_files(client, pull_number: int | str, organization: str = None, repository: str = None) -> list:
    if pull_number and organization and repository:
        suffix = f"/repos/{organization}/{repository}/pulls/{pull_number}/files"
    else:
        suffix = client.pulls_suffix + f"/{pull_number}/files"
    response = client.http_request("GET", url_suffix=suffix)
    return response


def list_pr_files_command(client):
    args = demisto.args()
    pull_number = args.get("pull_number")
    organization = args.get("organization")
    repository = args.get("repository")
    response = list_pr_files(client, pull_number, organization, repository)

    formatted_pr_files = [
        {
            "SHA": pr_file.get("sha"),
            "Name": pr_file.get("filename"),
            "Status": pr_file.get("status"),
            "Additions": pr_file.get("additions"),
            "Deletions": pr_file.get("deletions"),
            "Changes": pr_file.get("changes"),
        }
        for pr_file in response
    ]
    ec_object = {"Number": pull_number, "File": formatted_pr_files}
    ec = {"GitHub.PR(val.Number === obj.Number)": ec_object}
    human_readable = tableToMarkdown(f"Pull Request Files for #{pull_number}", formatted_pr_files, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def list_pr_review_comments(client, pull_number: int | str) -> list:
    suffix = client.pulls_suffix + f"/{pull_number}/comments"
    response = client.http_request("GET", url_suffix=suffix)
    return response


def list_pr_review_comments_command(client):
    args = demisto.args()
    pull_number = args.get("pull_number")
    response = list_pr_review_comments(client, pull_number)

    formatted_pr_review_comments = [format_pr_review_comment_outputs(review_comment) for review_comment in response]
    ec_object = {"Number": pull_number, "ReviewComment": formatted_pr_review_comments}
    ec = {"GitHub.PR(val.Number === obj.Number)": ec_object}
    human_readable = tableToMarkdown(
        f"Pull Request Review Comments for #{pull_number}", formatted_pr_review_comments, removeNull=True
    )
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def list_issue_comments(client, issue_number: int | str, since_date: Optional[str]) -> list:
    suffix = client.issue_suffix + f"/{issue_number}/comments"
    params = {}
    if since_date:
        params = {"since": since_date}
    response = client.http_request("GET", url_suffix=suffix, params=params)
    return response


def list_issue_comments_command(client):
    args = demisto.args()
    issue_number = args.get("issue_number")
    since_date = args.get("since")
    response = list_issue_comments(client, issue_number, since_date)

    ec_object = [format_comment_outputs(comment, issue_number) for comment in response]
    ec = {"GitHub.Comment(val.IssueNumber === obj.IssueNumber && val.ID === obj.ID)": ec_object}
    human_readable = tableToMarkdown(f"Comments for Issue #{issue_number}", ec_object, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def create_comment(client, issue_number: int | str, msg: str) -> dict:
    suffix = client.issue_suffix + f"/{issue_number}/comments"
    response = client.http_request("POST", url_suffix=suffix, data={"body": msg})
    return response


def create_comment_command(client):
    args = demisto.args()
    issue_number = args.get("issue_number")
    body = args.get("body")
    response = create_comment(client, issue_number, body)

    ec_object = format_comment_outputs(response, issue_number)
    ec = {"GitHub.Comment(val.IssueNumber === obj.IssueNumber && val.ID === obj.ID)": ec_object}
    human_readable = tableToMarkdown("Created Comment", ec_object, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def request_review(client, pull_number: int | str, reviewers: list) -> dict:
    """Make an API call to GitHub to request reviews from a list of users for a given PR

    Args:
        pull_number (int): The number of the PR for which the review request(s) is/are being made
        reviewers (list): The list of GitHub usernames from which you wish to request a review

    Returns:
        dict: API response

    Raises:
        Exception: An exception will be raised if one or more of the requested reviewers is not
            a collaborator of the repo and therefore the API call returns a 'Status: 422 Unprocessable Entity'
    """
    suffix = client.pulls_suffix + f"/{pull_number}/requested_reviewers"
    response = client.http_request("POST", url_suffix=suffix, data={"reviewers": reviewers})
    return response


def request_review_command(client):
    args = demisto.args()
    pull_number = args.get("pull_number")
    reviewers = argToList(args.get("reviewers"))
    response = request_review(client, pull_number, reviewers)

    requested_reviewers = response.get("requested_reviewers", [])
    formatted_requested_reviewers = [format_user_outputs(reviewer) for reviewer in requested_reviewers]
    ec_object = {"Number": response.get("number"), "RequestedReviewer": formatted_requested_reviewers}
    ec = {"GitHub.PR(val.Number === obj.Number)": ec_object}
    human_readable = tableToMarkdown(
        f"Requested Reviewers for #{response.get('number')}", formatted_requested_reviewers, removeNull=True
    )
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def get_team_membership(client, team_id: int | str, user_name: str) -> dict:
    suffix = f"/teams/{team_id}/memberships/{user_name}"
    response = client.http_request("GET", url_suffix=suffix)
    return response


def get_team_members(client, organization: str, team_slug: str, maximum_users: int = 30) -> list:
    page = 1
    results: list = []
    while len(results) < maximum_users:
        results_per_page = maximum_users - len(results)
        results_per_page = min(results_per_page, 100)
        params = {"page": page, "per_page": results_per_page}
        suffix = f"/orgs/{organization}/teams/{team_slug}/members"
        response = client.http_request("GET", url_suffix=suffix, params=params)
        if not response:
            break
        results.extend(response)
        page += 1

    return results


def get_team_membership_command(client):
    args = demisto.args()
    team_id = args.get("team_id")
    try:
        team_id = int(team_id)
    except ValueError as e:
        return_error('"team_id" command argument must be an integer value.', e)
    user_name = args.get("user_name")
    response = get_team_membership(client, team_id, user_name)

    ec_object = {"ID": team_id, "Member": {"Login": user_name, "Role": response.get("role"), "State": response.get("state")}}
    ec = {"GitHub.Team": ec_object}
    human_readable = tableToMarkdown(f"Team Membership of {user_name}", ec_object, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def get_branch(client, branch: str) -> dict:
    suffix = client.user_suffix + f"/branches/{branch}"
    response = client.http_request("GET", url_suffix=suffix)
    return response


def get_branch_command(client):
    args = demisto.args()
    branch_name = args.get("branch_name")
    response = get_branch(client, branch_name)

    commit = response.get("commit", {}) or {}
    author = commit.get("author", {}) or {}
    parents = commit.get("parents", []) or []
    ec_object = {
        "Name": response.get("name"),
        "CommitSHA": commit.get("sha"),
        "CommitNodeID": commit.get("node_id"),
        "CommitAuthorID": author.get("id"),
        "CommitAuthorLogin": author.get("login"),
        "CommitParentSHA": [parent.get("sha") for parent in parents],
        "Protected": response.get("protected"),
    }
    ec = {"GitHub.Branch(val.Name === obj.Name && val.CommitSHA === obj.CommitSHA)": ec_object}
    human_readable = tableToMarkdown(f'Branch "{branch_name}"', ec_object, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def create_branch(client, name: str, sha: str) -> dict:
    suffix = client.user_suffix + "/git/refs"
    data = {"ref": f"refs/heads/{name}", "sha": sha}
    response = client.http_request("POST", url_suffix=suffix, data=data)
    return response


def create_branch_command(client):
    args = demisto.args()
    branch_name = args.get("branch_name")
    commit_sha = args.get("commit_sha")
    create_branch(client, branch_name, commit_sha)
    msg = f'Branch "{branch_name}" Created Successfully'
    demisto.results(msg)


def delete_branch(client, name: str):
    suffix = client.user_suffix + f"/git/refs/heads/{name}"
    client.http_request("DELETE", url_suffix=suffix)


def delete_branch_command(client):
    args = demisto.args()
    branch_name = args.get("branch_name")
    delete_branch(client, branch_name)
    msg = f'Branch "{branch_name}" Deleted Successfully'
    demisto.results(msg)


def get_stale_prs(client, stale_time: str, label: str) -> list:
    time_range_start, _ = parse_date_range(stale_time)
    # regex for removing the digits from the end of the isoformat timestamp that don't conform to API expectations
    timestamp_regex = re.compile(r"\.\d{6}$")
    timestamp, _ = timestamp_regex.subn("", time_range_start.isoformat())
    query = f"repo:{client.user}/{client.repository} is:open updated:<{timestamp} is:pr"
    if label:
        query += f" label:{label}"
    matching_issues = search_issue(client, query, 100).get("items", [])
    relevant_prs = [get_pull_request(client, issue.get("number")) for issue in matching_issues]
    return relevant_prs


def get_stale_prs_command(client):
    args = demisto.args()
    stale_time = args.get("stale_time", "3 days")
    label = args.get("label")
    results = get_stale_prs(client, stale_time, label)
    if results:
        formatted_results = []
        for pr in results:
            requested_reviewers = [requested_reviewer.get("login") for requested_reviewer in pr.get("requested_reviewers", [])]
            formatted_pr = {
                "URL": f"<{pr.get('html_url')}>",
                "Number": pr.get("number"),
                "RequestedReviewer": requested_reviewers,
            }
            formatted_results.append(formatted_pr)
        ec = {"GitHub.PR(val.Number === obj.Number)": formatted_results}
        human_readable = tableToMarkdown("Stale PRs", formatted_results, removeNull=True)
        return_outputs(readable_output=human_readable, outputs=ec, raw_response=results)
    else:
        demisto.results("No stale external PRs found")


def create_issue(client, title, body, labels, assignees):
    data = data_formatting(title=title, body=body, labels=labels, assignees=assignees, state=None)

    response = client.http_request(method="POST", url_suffix=client.issue_suffix, data=data)
    return response


def create_command(client):
    args = demisto.args()
    response = create_issue(client, args.get("title"), args.get("body"), args.get("labels"), args.get("assignees"))
    issue = issue_format(response)
    context_create_issue(response, issue)


def close_issue(client, id):
    response = client.http_request(method="PATCH", url_suffix=client.issue_suffix + f"/{id!s}", data={"state": "closed"})
    return response


def close_command(client):
    id = demisto.args().get("ID")
    response = close_issue(client, id)
    issue = issue_format(response)
    context_create_issue(response, issue)


def update_issue(client, id, title, body, state, labels, assign):
    data = data_formatting(title=title, body=body, labels=labels, assignees=assign, state=state)

    response = client.http_request(method="PATCH", url_suffix=client.issue_suffix + f"/{id!s}", data=data)
    return response


def update_command(client):
    args = demisto.args()
    response = update_issue(
        client, args.get("ID"), args.get("title"), args.get("body"), args.get("state"), args.get("labels"), args.get("assignees")
    )
    issue = issue_format(response)
    context_create_issue(response, issue)


def list_all_issue(client, state, page=1):
    params = {
        "state": state,
        "page": page,
        "per_page": MAX_FETCH_PAGE_RESULTS,
    }
    response = client.http_request(method="GET", url_suffix=client.issue_suffix, params=params)
    if len(response) == MAX_FETCH_PAGE_RESULTS:
        return response + list_all_issue(client, state=state, page=page + 1)
    else:
        return response


def get_cards(client, url, page=1):
    cards = client.http_request(
        "GET", full_url=url, headers=PROJECTS_PREVIEW_HEADERS, params={"page": page, "per_page": MAX_FETCH_PAGE_RESULTS}
    )
    column_issues = []
    for card in cards:
        if "content_url" in card:
            column_issues.append({"CardID": card["id"], "ContentNumber": int(card["content_url"].rsplit("/", 1)[1])})
    if len(cards) == MAX_FETCH_PAGE_RESULTS:
        return column_issues + get_cards(client, url=url, page=page + 1)
    else:
        return column_issues


def get_project_details(client, project):
    json_column = client.http_request("GET", full_url=project["columns_url"], headers=PROJECTS_PREVIEW_HEADERS)
    columns_data = {}
    all_project_issues = []

    for column in json_column:
        cards = get_cards(client, url=column["cards_url"])
        columns_data[column["name"]] = {"Name": column["name"], "ColumnID": column["id"], "Cards": cards}
        for card in cards:
            all_project_issues.append(card["ContentNumber"])

    return {
        "Name": project["name"],
        "ID": project["id"],
        "Number": project["number"],
        "Columns": columns_data,
        "Issues": all_project_issues,
    }


def list_all_projects_command(client):
    project_f = demisto.args().get("project_filter", [])
    limit = demisto.args().get("limit", MAX_FETCH_PAGE_RESULTS)

    if int(limit) > MAX_FETCH_PAGE_RESULTS or project_f:
        limit = MAX_FETCH_PAGE_RESULTS

    if project_f:
        project_f = project_f.split(",")

    params = {"per_page": limit}
    projects = client.http_request("GET", client.project_suffix, headers=PROJECTS_PREVIEW_HEADERS, params=params)
    projects_obj = []
    for proj in projects:
        if project_f:
            if str(proj["number"]) in project_f:
                projects_obj.append(get_project_details(client, project=proj))
        else:
            projects_obj.append(get_project_details(client, project=proj))

    human_readable_projects = [
        {"Name": proj["Name"], "ID": proj["ID"], "Number": proj["Number"], "Columns": list(proj["Columns"])}
        for proj in projects_obj
    ]

    if projects_obj:
        human_readable = tableToMarkdown("Projects:", t=human_readable_projects, headers=PROJECT_HEADERS, removeNull=True)
    else:
        human_readable = f"Not found projects with number - {','.join(project_f)}."

    command_results = CommandResults(
        outputs_prefix="GitHub.Project", outputs_key_field="Name", outputs=projects_obj, readable_output=human_readable
    )
    return_results(command_results)


def add_issue_to_project_board_command(client):
    content_type = "Issue"

    args = demisto.args()
    column_id = args.get("column_id")
    content_id = int(args.get("issue_unique_id"))
    if "content_type" in demisto.args():
        content_type = args.get("content_type")

    post_data = {
        "content_id": content_id,
        "content_type": content_type,
    }
    try:
        client.http_request("POST", f"/projects/columns/{column_id}/cards", headers=PROJECTS_PREVIEW_HEADERS, data=post_data)
    except DemistoException as e:
        raise DemistoException(f"Failed to add the issue with ID {content_id} to column with ID {column_id}: {e}") from e

    return_results(f"The issue was successfully added to column ID {column_id}.")


def list_all_command(client):
    state = demisto.args().get("state")
    limit = int(demisto.args().get("limit"))
    if limit > 200:
        limit = 200

    response = list_all_issue(client, state)
    create_issue_table(response, response, limit)


def search_code(client, query, page=None, page_size=None):
    params = {"q": query}

    if page is not None:
        params["page"] = page
    if page_size is not None:
        params["per_page"] = page_size

    response = client.http_request(method="GET", url_suffix="/search/code", params=params)
    return response


def search_code_command(client):
    q = demisto.args().get("query")
    page_number = demisto.args().get("page_number")
    page_size = demisto.args().get("page_size")
    limit = demisto.args().get("limit")

    response = None

    if limit and page_number:
        raise ValueError("Must pass either limit or page_number with page_size")
    elif limit:
        tmp_limit = int(limit)

        page_size = int(page_size or 100)
        while tmp_limit > 0:
            page_number = int(tmp_limit / page_size)
            res = search_code(client, query=q, page=page_number, page_size=min(page_size, tmp_limit))

            if not response:
                response = res
            else:
                response["items"].extend(res.get("items", []))

            tmp_limit = tmp_limit - page_size

    else:
        page_number = int(page_number or 0)
        page_size = int(page_size or 50)

        response = search_code(client, query=q, page=page_number, page_size=page_size)

    total_count = response.get("total_count") if response else 0
    items = response.get("items", []) if response else []
    outputs = []
    md_table = []
    for item in items:
        outputs.append(
            {
                "name": item.get("name"),
                "path": item.get("path"),
                "html_url": item.get("html_url"),
                "repository": {
                    "desrciption": item.get("repository", {}).get("description"),
                    "full_name": item.get("repository", {}).get("full_name"),
                    "html_url": item.get("repository", {}).get("html_url"),
                    "branches_url": item.get("repository", {}).get("branches_url"),
                    "releases_url": item.get("repository", {}).get("releases_url"),
                    "commits_url": item.get("repository", {}).get("commits_url"),
                    "private": item.get("repository", {}).get("private"),
                    "id": item.get("repository", {}).get("id"),
                },
            }
        )

        md_table.append(
            {
                "Name": f"[{item.get('name')}]({item.get('html_url')})",
                "Path": item.get("path"),
                "Repository Name": item.get("repository", {}).get("full_name"),
                "Repository Description": item.get("repository", {}).get("description"),
                "Is Repository Private": item.get("repository", {}).get("private"),
            }
        )
    md = tableToMarkdown(
        f"Returned {len(md_table)} out of {total_count} total results.",
        md_table,
        headers=["Name", "Path", "Repository Name", "Repository Description", "Is Repository Private"],
    )

    results = CommandResults(
        outputs_prefix="GitHub.CodeSearchResults",
        outputs_key_field="html_url",
        outputs=outputs,
        raw_response=response,
        readable_output=md,
    )

    return_results(results)


def search_issue(client, query, limit, page=1):
    params = {
        "q": query,
        "page": page,
        "per_page": MAX_FETCH_PAGE_RESULTS,
    }
    response = client.http_request(method="GET", url_suffix="/search/issues", params=params)
    if len(response["items"]) == MAX_FETCH_PAGE_RESULTS:
        next_res = search_issue(client, query=query, limit=limit, page=page + 1)
        response["items"] = response["items"] + next_res["items"]
        return response
    else:
        return response


def search_command(client):
    q = demisto.args().get("query")
    limit = int(demisto.args().get("limit"))
    if limit > 1000:
        limit = 1000  # per GitHub limitation.
    response = search_issue(client, q, limit)
    create_issue_table(response["items"], response, limit)


def get_download_count(client):
    response = client.http_request(method="GET", url_suffix=client.release_suffix)

    count_per_release = []
    for release in response:
        total_download_count = 0
        for asset in release.get("assets", []):
            total_download_count = total_download_count + asset["download_count"]

        release_info = {
            "ID": release.get("id"),
            "Download_count": total_download_count,
            "Name": release.get("name"),
            "Body": release.get("body"),
            "Created_at": release.get("created_at"),
            "Published_at": release.get("published_at"),
        }
        count_per_release.append(release_info)

    ec = {"GitHub.Release( val.ID == obj.ID )": count_per_release}
    return_outputs(tableToMarkdown("Releases:", count_per_release, headers=RELEASE_HEADERS, removeNull=True), ec, response)


def list_owner_repositories(client, owner_name, repo_type):
    """List organization repositories.

    Args:
        owner_name (str): repositories owner.
        repo_type (str): repository type, possible values: all, public, private, forks, sources, member, internal.

    Returns:
        list: organization repositories names.
    """
    url_suffix = f"/orgs/{owner_name}/repos"
    params = {"type": repo_type}
    repos_info = client.http_request(method="GET", url_suffix=url_suffix, params=params)

    return [r.get("name") for r in repos_info]


def list_repository_workflows(client, owner_name, repository_name):
    """Lists the workflows in a repository.

    Args:
        owner_name (str): repositories owner.
        repository_name (str): repository name.

    Returns:
        list: list of dictionaries of workflow data.
    """
    url_suffix = f"/repos/{owner_name}/{repository_name}/actions/workflows"
    repository_workflows = client.http_request(method="GET", url_suffix=url_suffix)

    return [w for w in repository_workflows.get("workflows") if w.get("state") == "active"]


def get_workflow_usage(client, owner_name, repository_name, workflow_id):
    """Gets the number of billable minutes used by a specific workflow during the current billing cycle.

    Args:
        owner_name (str): repositories owner.
        repository_name (str): repository name.
        workflow_id (str): workflow id.

    Returns:
        dict: milliseconds usage on ubuntu, macos and windows os.
    """
    url_suffix = f"/repos/{owner_name}/{repository_name}/actions/workflows/{workflow_id}/timing"
    workflow_usage = client.http_request(method="GET", url_suffix=url_suffix).get("billable", {})

    return workflow_usage


def list_team_members_command(client):
    args = demisto.args()
    org = args.get("organization")
    team_slug = args.get("team_slug")
    maximum_users = int(args.get("maximum_users"))
    response = get_team_members(client, org, team_slug, maximum_users)
    members = []
    for member in response:
        context_data = {
            "ID": member.get("id"),
            "Login": member.get("login"),
            "Team": team_slug,
        }
        members.append(context_data)
    if members:
        human_readable = tableToMarkdown(f"Team Member of team {team_slug} in organization {org}", t=members, removeNull=True)
    else:
        human_readable = f"There is no team members under team {team_slug} in organization {org}"

    return_results(
        CommandResults(
            readable_output=human_readable,
            outputs_prefix="GitHub.TeamMember",
            outputs_key_field="ID",
            outputs=members if members else None,
            raw_response=response,
        )
    )


def get_github_actions_usage(client):
    """List github actions workflows usage of private repositories."""
    command_args = demisto.args()
    owner_name = command_args.get("owner", "")
    usage_result = []

    private_repositories = list_owner_repositories(client, owner_name=owner_name, repo_type="private")

    for repository_name in private_repositories:
        repository_workflows = list_repository_workflows(client, owner_name=owner_name, repository_name=repository_name)

        for workflow in repository_workflows:
            workflow_id = workflow.get("id", "")
            workflow_name = workflow.get("name", "")
            workflow_usage = get_workflow_usage(
                client, owner_name=owner_name, repository_name=repository_name, workflow_id=workflow_id
            )

            if workflow_usage:
                usage_result.append(
                    {
                        "WorkflowName": workflow_name,
                        "WorkflowID": workflow_id,
                        "RepositoryName": repository_name,
                        "WorkflowUsage": workflow_usage,
                    }
                )

    ec = {"GitHub.ActionsUsage": usage_result}
    human_readable = tableToMarkdown("Github Actions Usage", usage_result, headerTransform=string_to_table_header)

    return_outputs(readable_output=human_readable, outputs=ec, raw_response=usage_result)


def get_file_content_from_repo(client):
    """Gets the content of a file from GitHub."""
    args = demisto.args()

    file_path = args.get("file_path")
    branch_name = args.get("branch_name")
    media_type = args.get("media_type", "raw")
    organization = args.get("organization") or client.user
    repository = args.get("repository") or client.repository
    create_file_from_content = argToBoolean(args.get("create_file_from_content", False))

    url_suffix = f"/repos/{organization}/{repository}/contents/{file_path}"
    if branch_name:
        url_suffix += f"?ref={branch_name}"

    headers = {"Accept": f"application/vnd.github.VERSION.{media_type}"}

    file_data = client.http_request(method="GET", url_suffix=url_suffix, headers=headers, is_raw_response=True)

    if create_file_from_content:
        file_name = file_path.split("/")[-1]
        demisto.results(fileResult(filename=file_name, data=file_data, file_type=EntryType.ENTRY_INFO_FILE))
        return

    file_processed_data = {
        "Path": file_path,
        "Content": file_data,
        "MediaType": media_type,
    }
    if branch_name:
        file_processed_data["Branch"] = branch_name

    results = CommandResults(
        outputs_prefix="GitHub.FileContent",
        outputs_key_field=["Path", "Branch", "MediaType"],
        outputs=file_processed_data,
        readable_output=f"File {file_path} successfully fetched.",
        raw_response=file_data,
    )

    return_results(results)


def list_files_command(client):
    args = demisto.args()
    path = args.get("path", "")
    organization = args.get("organization")
    repository = args.get("repository")
    branch = args.get("branch")

    if organization and repository:
        suffix = f"/repos/{organization}/{repository}/contents/{path}"
    else:
        suffix = f"{client.user_suffix}/contents/{path}"

    params = {}
    if branch:
        params["ref"] = branch

    res = client.http_request(method="GET", url_suffix=suffix, params=params)

    # We may get either a list of dicts or a single dict as a result from the API call above
    # Modify object type to allow iteration below to work.
    if isinstance(res, dict):
        results = []
        results.append(res)
    else:
        results = res

    ec_object = []
    for file in results:
        ec_object.append(
            {
                "Type": file.get("type"),
                "Name": file.get("name"),
                "Size": file.get("size"),
                "Path": file.get("path"),
                "SHA": file.get("sha"),
                "DownloadUrl": file.get("download_url"),
            }
        )

    ec = {"GitHub.File(val.Path === obj.Path)": ec_object}
    human_readable = tableToMarkdown(f"Files in path: {path}", ec_object, removeNull=True, headers=FILE_HEADERS)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=res)


def remove_slashes(content) -> str:
    """If the content string contains $\\{<some_value>} the function will
    remove the slashes and returns it like this: ${<some_value>}
    """
    return re.sub(r"\$\\({[^}]+})", r"$\1", content)


def commit_file_command(client):
    args = demisto.args()
    commit_message = args.get("commit_message")
    path_to_file = args.get("path_to_file")
    branch = args.get("branch_name")
    entry_id = args.get("entry_id")
    file_text = args.get("file_text")
    file_sha = args.get("file_sha")
    placeholders_escaped = argToBoolean(args.get("placeholders_escaped") or False)

    if not entry_id and not file_text:
        raise DemistoException('You must specify either the "file_text" or the "entry_id" of the file.')
    elif entry_id:
        file_path = demisto.getFilePath(entry_id).get("path")
        with open(file_path, "rb") as f:
            content = f.read()
    elif placeholders_escaped:
        demisto.debug(f"Github-commit-file command got {placeholders_escaped=} and will decode them.")
        content = bytes(remove_slashes(file_text), encoding="utf8")
    else:
        content = bytes(file_text, encoding="utf8")

    data = {
        "message": commit_message,
        "content": base64.b64encode(content).decode("utf-8"),
        "branch": branch,
    }
    if file_sha:
        data["sha"] = file_sha
    res = client.http_request(method="PUT", url_suffix=f"{client.file_suffix}/{path_to_file}", data=data)

    return_results(
        CommandResults(
            readable_output=f"The file {path_to_file} committed successfully. Link to the commit:"
            f" {res['commit'].get('html_url')}",
            raw_response=res,
        )
    )


def list_check_runs(client, owner_name, repository_name, run_id, commit_id):
    url_suffix = None

    if run_id:
        url_suffix = f"/repos/{owner_name}/{repository_name}/check-runs/{run_id}"
    elif commit_id:
        url_suffix = f"/repos/{owner_name}/{repository_name}/commits/{commit_id}/check-runs"
    else:
        raise DemistoException("You have to specify either the check run id of the head commit reference")

    check_runs = client.http_request(method="GET", url_suffix=url_suffix)

    return list(check_runs.get("check_runs"))


def get_github_get_check_run(client):
    """List github check runs."""
    command_args = demisto.args()
    owner_name = command_args.get("owner", "")
    repository_name = command_args.get("repository", "")
    run_id = command_args.get("run_id", "")
    commit_id = command_args.get("commit_id", "")

    check_run_result = []

    check_runs = list_check_runs(
        client, owner_name=owner_name, repository_name=repository_name, run_id=run_id, commit_id=commit_id
    )

    for check_run in check_runs:
        check_run_id = check_run.get("id", "")
        check_external_id = check_run.get("external_id", "")
        check_run_name = check_run.get("name", "")
        check_run_app_name = check_run["app"].get("name", "")
        check_run_pr = check_run.get("pull_requests")
        check_run_status = check_run.get("status", "")
        check_run_conclusion = check_run.get("conclusion", "")
        check_run_started_at = check_run.get("started_at", "")
        check_run_completed_at = check_run.get("completed_at", "")
        check_run_output = check_run.get("output", "")

        check_run_result.append(
            {
                "CheckRunID": check_run_id,
                "CheckExternalID": check_external_id,
                "CheckRunName": check_run_name,
                "CheckRunAppName": check_run_app_name,
                "CheckRunPR": check_run_pr,
                "CheckRunStatus": check_run_status,
                "CheckRunConclusion": check_run_conclusion,
                "CheckRunStartedAt": check_run_started_at,
                "CheckRunCompletedAt": check_run_completed_at,
                "CheckRunOutPut": check_run_output,
            }
        )
    command_results = CommandResults(
        outputs_prefix="GitHub.CheckRuns",
        outputs_key_field="CheckRunID",
        outputs=check_run_result,
        raw_response=check_run_result,
    )
    return_results(command_results)


def create_release_command(client):
    args = demisto.args()
    tag_name = args.get("tag_name")
    data = {
        "tag_name": tag_name,
        "name": args.get("name"),
        "body": args.get("body"),
        "draft": argToBoolean(args.get("draft")),
        "target_commitish": args.get("ref"),
    }
    response = client.http_request("POST", url_suffix=client.release_suffix, data=data)
    release_url = response.get("html_url")

    return_results(
        CommandResults(
            outputs_prefix="GitHub.Release",
            outputs=response,
            outputs_key_field="id",
            readable_output=f"Release {tag_name} created successfully for repo {client.repository}: {release_url}",
            raw_response=response,
        )
    )


def get_issue_events_command(client):
    args = demisto.args()
    issue_number = args.get("issue_number")
    res = client.http_request(method="GET", url_suffix=f"{client.issue_suffix}/{issue_number}/events")
    return_results(
        CommandResults(
            outputs_prefix="GitHub.IssueEvent",
            outputs_key_field="id",
            outputs=res,
            readable_output=tableToMarkdown(f"GitHub Issue Events For Issue {issue_number}", res),
        )
    )


def fetch_incidents_command_rec(client, start_time, last_time, page=1):
    incidents = []

    if demisto.params().get("fetch_object") == "Pull_requests":
        pr_list = client.http_request(
            method="GET",
            url_suffix=client.pulls_suffix,
            params={
                "state": "open",
                "sort": "created",
                "page": page,
                "per_page": MAX_FETCH_PAGE_RESULTS,
            },
        )
        for pr in pr_list:
            updated_at_str = pr.get("created_at")
            updated_at = datetime.strptime(updated_at_str, "%Y-%m-%dT%H:%M:%SZ")
            if updated_at > start_time:
                inc = {"name": pr.get("url"), "occurred": updated_at_str, "rawJSON": json.dumps(pr)}
                incidents.append(inc)
                if updated_at > last_time:
                    last_time = updated_at

        if len(pr_list) == MAX_FETCH_PAGE_RESULTS:
            rec_prs, rec_last_time = fetch_incidents_command_rec(
                client, start_time=start_time, last_time=last_time, page=page + 1
            )
            incidents = incidents + rec_prs
            if rec_last_time > last_time:
                last_time = rec_last_time
    else:
        params = {"page": page, "per_page": MAX_FETCH_PAGE_RESULTS, "state": "all"}
        # params.update({'labels': 'DevOps'})
        issue_list = client.http_request(method="GET", url_suffix=client.issue_suffix, params=params)

        for issue in issue_list:
            updated_at_str = issue.get("created_at")
            updated_at = datetime.strptime(updated_at_str, "%Y-%m-%dT%H:%M:%SZ")
            if updated_at > start_time:
                inc = {"name": issue.get("url"), "occurred": updated_at_str, "rawJSON": json.dumps(issue)}
                incidents.append(inc)
                if updated_at > last_time:
                    last_time = updated_at

        if len(issue_list) == MAX_FETCH_PAGE_RESULTS:
            rec_incidents, rec_last_time = fetch_incidents_command_rec(
                client, start_time=start_time, last_time=last_time, page=page + 1
            )
            incidents = incidents + rec_incidents
            if rec_last_time > last_time:
                last_time = rec_last_time
    return incidents, last_time


def get_path_data(client):
    """
    Get path data from given relative file path, repository and organization corresponding to branch name if given.
    Returns:
        Outputs to XSOAR.
    """
    args = demisto.args()

    relative_path: str = args.get("relative_path", "")
    repo: str = args.get("repository") or client.repository
    organization: str = args.get("organization") or client.user
    branch_name: Optional[str] = args.get("branch_name")

    url_suffix = f"/repos/{organization}/{repo}/contents/{relative_path}"
    url_suffix = f"{url_suffix}?ref={branch_name}" if branch_name else url_suffix

    headers = {"Accept": "application/vnd.github.VERSION.object"}
    try:
        raw_response = client.http_request(method="GET", url_suffix=url_suffix, headers=headers)
    except DemistoException as e:
        if "[404]" in str(e):
            err_msg = "Could not find path."
            if branch_name:
                err_msg += f" Make sure branch {branch_name} exists."
            err_msg += f" Make sure relative path {relative_path} is correct."
            raise DemistoException(err_msg)
        raise e

    # Content is given as str of base64, need to encode and decode in order to retrieve its human readable content.
    file_data = copy.deepcopy(raw_response)
    if "content" in file_data:
        file_data["content"] = codecs.decode(file_data.get("content", "").encode(), "base64").decode("utf-8")
    # Links are duplications of the Git/HTML/URL. Deleting duplicate data from context.
    file_data.pop("_links", None)
    for entry in file_data.get("entries", []):
        entry.pop("_links", None)

    results = CommandResults(
        outputs_prefix="GitHub.PathData",
        outputs_key_field="url",
        outputs=file_data,
        readable_output=tableToMarkdown(f"File Data For File {relative_path}", file_data, removeNull=True),
        raw_response=raw_response,
    )
    return_results(results)


def github_releases_list_command(client):
    """
    Gets releases data of given repository in given organization.
    Returns:
        CommandResults data.
    """
    args: Dict[str, Any] = demisto.args()

    repo: str = args.get("repository") or client.repository
    organization: str = args.get("organization") or client.user
    page_number: Optional[int] = arg_to_number(args.get("page"))
    page_size: Optional[int] = arg_to_number(args.get("page_size"))
    limit = arg_to_number(args.get("limit"))
    if (page_number or page_size) and limit:
        raise DemistoException(
            "page_number and page_size arguments cannot be given with limit argument.\n"
            "If limit is given, please do not use page or page_size arguments."
        )

    results: List[Dict] = []
    if limit:
        page_number = 1
        page_size = 100
        while len(results) < limit:
            url_suffix: str = f"/repos/{organization}/{repo}/releases?per_page={page_size}&page={page_number}"
            response = client.http_request(method="GET", url_suffix=url_suffix)
            # No more releases to bring from GitHub services.
            if not response:
                break
            results.extend(response)
            page_number += 1

        results = results[:limit]
    else:
        page_size = page_size if page_size else DEFAULT_PAGE_SIZE
        page_number = page_number if page_number else DEFAULT_PAGE_NUMBER
        url_suffix = f"/repos/{organization}/{repo}/releases?per_page={page_size}&page={page_number}"
        results = client.http_request(method="GET", url_suffix=url_suffix)

    result: CommandResults = CommandResults(
        outputs_prefix="GitHub.Release",
        outputs_key_field="id",
        outputs=results,
        readable_output=tableToMarkdown(f"Releases Data Of {repo}", results, removeNull=True),
    )
    return_results(result)


def update_comment(client, comment_id: int | str, msg: str) -> dict:
    suffix = f"{client.issue_suffix}/comments/{comment_id}"
    response = client.http_request("PATCH", url_suffix=suffix, data={"body": msg})
    return response


def github_update_comment_command(client):
    args = demisto.args()
    comment_id = args.get("comment_id")
    issue_number = args.get("issue_number")
    body = args.get("body")
    response = update_comment(client, comment_id, body)

    ec_object = format_comment_outputs(response, issue_number)
    ec = {
        "GitHub.Comment(val.IssueNumber === obj.IssueNumber && val.ID === obj.ID)": ec_object,
    }
    human_readable = tableToMarkdown("Updated Comment", ec_object, removeNull=True)
    return_outputs(readable_output=human_readable, outputs=ec, raw_response=response)


def github_delete_comment_command(client):
    args = demisto.args()
    comment_id = args.get("comment_id")
    suffix = f"{client.issue_suffix}/comments/{comment_id}"
    client.http_request("DELETE", url_suffix=suffix)
    return_results(f"comment with ID {comment_id} was deleted successfully")


def fetch_incidents_command(client):
    last_run = demisto.getLastRun()
    if last_run and "start_time" in last_run:
        start_time = datetime.strptime(last_run.get("start_time"), "%Y-%m-%dT%H:%M:%SZ")

    else:
        start_time = datetime.now() - timedelta(days=int(demisto.params().get("fetch_time", "3")))

    incidents, last_time = fetch_incidents_command_rec(client, start_time=start_time, last_time=start_time)

    demisto.setLastRun({"start_time": datetime.strftime(last_time, "%Y-%m-%dT%H:%M:%SZ")})
    demisto.incidents(incidents)


def github_add_assignee_command(client):
    """
    Assigns Github user to a PR

        Args:
            assignee (str): Github username.
            pull_request_number (str): the pull request/issue number.

        Returns:
            CommandResults object with informative printout if adding user was successfull or not
    """
    assigned_users = []
    not_assigned_users = []
    args = demisto.args()
    assignee = args.get("assignee")
    pr_number = args.get("pull_request_number")
    assignee_list = argToList(assignee)
    suffix = f"{client.user_suffix}/issues/{pr_number}/assignees"
    post_data = {"assignees": assignee_list}
    response = client.http_request("POST", url_suffix=suffix, data=post_data)
    assignees_response = response.get("assignees")
    assigned_users_from_pr = [user.get("login") for user in assignees_response]
    for user in assignee_list:
        if user in assigned_users_from_pr:
            assigned_users.append(user)
        else:
            not_assigned_users.append(user)
    message = ""
    if assigned_users:
        message = f"The following users were assigned successfully to PR #{pr_number}: \n{assigned_users}"
    if not_assigned_users:
        message += (
            f"\nThe following users were not assigned to #{pr_number}: \n{not_assigned_users} \n"
            f"Verify that the users exist and that you have the right permissions."
        )
    return_results(
        CommandResults(
            outputs_prefix="GitHub.Assignees",
            outputs_key_field="login",
            outputs=assignees_response,
            raw_response=response,
            readable_output=message,
        )
    )


def github_trigger_workflow_command(client):
    """
    Triggers a GitHub workflow on a given repository and workflow

        Args:
            owner (str): The GitHub owner (organization or username) of the repository.
            repository (str): The GitHub repository name.
            branch (str): The branch to trigger the workflow on.
            workflow (str): The name of your workflow file.
            inputs (str): The inputs of the workflow.

        Returns:
            CommandResults with the workflow run details when the API returns a JSON body,
            or a plain success message when the API returns 204 No Content.
    """
    args = demisto.args()
    owner = args.get("owner") or client.user
    repository = args.get("repository") or client.repository
    branch = args.get("branch", "master")
    workflow = args.get("workflow")
    inputs = json.loads(args.get("inputs", "{}"), strict=False)

    suffix = f"/repos/{owner}/{repository}/actions/workflows/{workflow}/dispatches"
    data = assign_params(ref=branch, inputs=inputs)
    response = client.http_request("POST", url_suffix=suffix, data=data)
    # http_request returns a dict for 200 (JSON body) and a Response object for 204 No Content.
    if isinstance(response, dict):
        outputs = {
            "ID": response.get("workflow_run_id") or response.get("id"),
            "RunUrl": response.get("run_url") or response.get("url"),
            "HtmlUrl": response.get("html_url"),
        }
        return_results(
            CommandResults(
                outputs_prefix="GitHub.WorkflowRun",
                outputs_key_field="ID",
                outputs=outputs,
                raw_response=response,
                readable_output=tableToMarkdown("Triggered Workflow Run", outputs, removeNull=True),
            )
        )
    else:
        return_results(CommandResults(readable_output="Workflow triggered successfully."))


def github_get_workflow_run_command(client):
    """Gets a specific workflow run (dispatched event) in a repository.

    Args:
        owner (str): The GitHub owner (organization or username) of the repository.
        repository (str): The GitHub repository name.
        run_id (str): The unique identifier of the workflow run.

    Returns:
        CommandResults with the workflow run details.
    """
    args = demisto.args()
    owner = args.get("owner") or client.user
    repository = args.get("repository") or client.repository
    run_id = args.get("run_id")

    suffix = f"/repos/{owner}/{repository}/actions/runs/{run_id}"

    response = client.http_request("GET", url_suffix=suffix)

    output = {
        "ID": response.get("id"),
        "Name": response.get("name"),
        "HeadBranch": response.get("head_branch"),
        "HeadSha": response.get("head_sha"),
        "DisplayTitle": response.get("display_title"),
        "RunNumber": response.get("run_number"),
        "Event": response.get("event"),
        "Status": response.get("status"),
        "Conclusion": response.get("conclusion"),
        "WorkflowID": response.get("workflow_id"),
        "CreatedAt": response.get("created_at"),
        "UpdatedAt": response.get("updated_at"),
        "Url": response.get("url"),
        "HtmlUrl": response.get("html_url"),
    }

    return_results(
        CommandResults(
            outputs_prefix="GitHub.WorkflowRun",
            outputs_key_field="ID",
            outputs=output,
            raw_response=response,
            readable_output=tableToMarkdown(f"Workflow Run {run_id}", output, removeNull=True),
        )
    )


def github_cancel_workflow_command(client):
    """
    Cancels a GitHub workflow.

        Args:
            owner (str): The GitHub owner (organization or username) of the repository.
            repository (str): The GitHub repository name.
            workflow_id (str): The workflow id to cancel.

        Returns:
            CommandResults object with informative prints out if triggering the workflow succeeded or not.
    """
    args = demisto.args()
    owner = args.get("owner") or client.user
    repository = args.get("repository") or client.repository
    workflow_id = args.get("workflow_id")

    suffix = f"/repos/{owner}/{repository}/actions/runs/{workflow_id}/cancel"

    response = client.http_request("POST", url_suffix=suffix)

    if response.status_code == 202:
        return_results(CommandResults(readable_output="Workflow canceled successfully."))
    else:
        return_results(
            CommandResults(raw_response=response, readable_output=f"Failed to cancel workflow. {response.json().get('message')}")
        )


def github_list_workflows_command(client):
    """Returns a list of GitHub workflows on a given repository.

    Args:
        owner (str): The GitHub owner (organization or username) of the repository.
        repository (str): The GitHub repository name.
        workflow (str): The name of your workflow file.
        limit (int): Number of workflows to return. Default is 100.

    Returns:
        CommandResults object with an informative printout of the returns workflows.
    """
    args = demisto.args()
    owner = args.get("owner") or client.user
    repository = args.get("repository") or client.repository
    workflow = args.get("workflow")
    limit = int(args.get("limit", 100))

    suffix = f"/repos/{owner}/{repository}/actions/workflows/{workflow}/runs?per_page={limit}"

    response = client.http_request("GET", url_suffix=suffix)

    output_headers = [
        "id",
        "name",
        "head_branch",
        "head_sha",
        "path",
        "display_title",
        "run_number",
        "event",
        "status",
        "conclusion",
        "workflow_id",
        "url",
        "html_url",
        "created_at",
        "updated_at",
    ]

    outputs: list[dict] = []
    for workflow in response.get("workflow_runs", []):
        outputs.append({k: v for k, v in workflow.items() if k in output_headers})

    return_results(
        CommandResults(
            raw_response=response,
            outputs=outputs,
            outputs_key_field="id",
            outputs_prefix="GitHub.Workflow",
            readable_output=tableToMarkdown("GitHub workflows", outputs, removeNull=True),
        )
    )


VALID_CREDENTIAL_PREFIXES = ("ghp_", "github_pat_", "gho_", "ghu_", "ghr_")


def github_revoke_credentials_command(client) -> None:
    """Revoke exposed GitHub credentials (tokens) via the GitHub credential revocation API.

    This endpoint is unauthenticated by design -- sending an Authorization header returns 403.
    Accepts up to 1000 tokens per request. Rate-limited to 60 unauthenticated requests/hour.
    """
    credentials: list[str] = argToList(demisto.args().get("credentials"))
    if not credentials:
        raise DemistoException("The 'credentials' argument is required and must contain at least one token.")

    if len(credentials) > 1000:
        raise DemistoException(f"The GitHub API accepts a maximum of 1000 credentials per request. Received {len(credentials)}.")

    invalid = [c for c in credentials if not c.startswith(VALID_CREDENTIAL_PREFIXES)]
    if invalid:
        raise DemistoException(
            f"{len(invalid)} credential(s) have invalid prefixes. Supported prefixes: {', '.join(VALID_CREDENTIAL_PREFIXES)}"
        )

    headers = {"Accept": "application/vnd.github+json"}
    response = client.http_request(
        "POST", "/credentials/revoke", data={"credentials": credentials}, headers=headers, authenticated=False
    )

    if response.status_code == 202:
        return_results(
            CommandResults(
                readable_output=f"Successfully submitted {len(credentials)} credential(s) for revocation.",
            )
        )
    else:
        raise DemistoException(
            f"Unexpected response from GitHub credential revocation API: [{response.status_code}] {response.reason}"
        )


def github_list_organization_repositories_command(client) -> None:
    args = demisto.args()
    organization = args.get("organization") or client.user
    repo_type = args.get("type", "all")
    page = arg_to_number(args.get("page")) or DEFAULT_PAGE_NUMBER
    per_page = arg_to_number(args.get("per_page")) or DEFAULT_PAGE_SIZE

    url_suffix = f"/orgs/{organization}/repos"
    params: dict[str, Any] = {"type": repo_type, "per_page": per_page, "page": page}
    results = client.http_request(method="GET", url_suffix=url_suffix, params=params)

    return_results(
        CommandResults(
            outputs_prefix="GitHub.Repository",
            outputs_key_field="id",
            outputs=results,
            readable_output=tableToMarkdown(
                "Organization Repositories",
                results,
                headers=["id", "name", "full_name", "private", "default_branch", "updated_at"],
                removeNull=True,
            ),
        )
    )


def github_list_actions_caches_command(client) -> None:
    args = demisto.args()
    owner = args.get("owner") or client.user
    repository = args.get("repository") or client.repository
    page = arg_to_number(args.get("page")) or DEFAULT_PAGE_NUMBER
    per_page = arg_to_number(args.get("per_page")) or DEFAULT_PAGE_SIZE
    ref = args.get("ref")
    key = args.get("key")
    sort = args.get("sort")
    direction = args.get("direction")

    url_suffix = f"/repos/{owner}/{repository}/actions/caches"
    params: dict[str, Any] = {"per_page": per_page, "page": page}
    if ref:
        params["ref"] = ref
    if key:
        params["key"] = key
    if sort:
        params["sort"] = sort
    if direction:
        params["direction"] = direction

    response = client.http_request(method="GET", url_suffix=url_suffix, params=params)
    caches = response.get("actions_caches", [])

    return_results(
        CommandResults(
            outputs_prefix="GitHub.ActionsCache",
            outputs_key_field="id",
            outputs=caches,
            readable_output=tableToMarkdown(
                f"Actions Caches for {owner}/{repository}",
                caches,
                headers=["id", "key", "ref", "size_in_bytes", "last_accessed_at", "created_at"],
                removeNull=True,
            ),
        )
    )


def github_delete_actions_cache_command(client) -> None:
    args = demisto.args()
    owner = args.get("owner") or client.user
    repository = args.get("repository") or client.repository
    cache_id = args.get("cache_id")
    url_suffix = f"/repos/{owner}/{repository}/actions/caches/{cache_id}"
    client.http_request("DELETE", url_suffix=url_suffix)
    return_results(f"Actions cache {cache_id} in {owner}/{repository} was deleted successfully.")


def github_list_actions_artifacts_command(client) -> None:
    args = demisto.args()
    owner = args.get("owner") or client.user
    repository = args.get("repository") or client.repository
    page = arg_to_number(args.get("page")) or DEFAULT_PAGE_NUMBER
    per_page = arg_to_number(args.get("per_page")) or DEFAULT_PAGE_SIZE
    name = args.get("name")

    url_suffix = f"/repos/{owner}/{repository}/actions/artifacts"
    params: dict[str, Any] = {"per_page": per_page, "page": page}
    if name:
        params["name"] = name

    response = client.http_request(method="GET", url_suffix=url_suffix, params=params)
    artifacts = response.get("artifacts", [])

    return_results(
        CommandResults(
            outputs_prefix="GitHub.ActionsArtifact",
            outputs_key_field="id",
            outputs=artifacts,
            readable_output=tableToMarkdown(
                f"Actions Artifacts for {owner}/{repository}",
                artifacts,
                headers=["id", "name", "size_in_bytes", "expired", "created_at", "expires_at"],
                removeNull=True,
            ),
        )
    )


def github_delete_actions_artifact_command(client) -> None:
    args = demisto.args()
    owner = args.get("owner") or client.user
    repository = args.get("repository") or client.repository
    artifact_id = args.get("artifact_id")
    url_suffix = f"/repos/{owner}/{repository}/actions/artifacts/{artifact_id}"
    client.http_request("DELETE", url_suffix=url_suffix)
    return_results(f"Actions artifact {artifact_id} in {owner}/{repository} was deleted successfully.")


""" COMMANDS MANAGER / SWITCH PANEL """

COMMANDS = {
    "test-module": github_test_module,
    "fetch-incidents": fetch_incidents_command,
    # Deprecated commands (kept for backward compatibility)
    "GitHub-create-issue": create_command,
    "GitHub-close-issue": close_command,
    "GitHub-update-issue": update_command,
    "GitHub-list-all-issues": list_all_command,
    "GitHub-list-all-projects": list_all_projects_command,
    "GitHub-search-issues": search_command,
    "GitHub-get-download-count": get_download_count,
    "GitHub-get-stale-prs": get_stale_prs_command,
    "GitHub-get-branch": get_branch_command,
    "GitHub-create-branch": create_branch_command,
    "GitHub-get-team-membership": get_team_membership_command,
    "GitHub-request-review": request_review_command,
    "GitHub-create-comment": create_comment_command,
    "GitHub-list-issue-comments": list_issue_comments_command,
    "GitHub-list-pr-files": list_pr_files_command,
    "GitHub-list-pr-reviews": list_pr_reviews_command,
    "GitHub-get-commit": get_commit_command,
    "GitHub-add-label": add_label_command,
    "GitHub-get-pull-request": get_pull_request_command,
    "GitHub-list-teams": list_teams_command,
    "GitHub-delete-branch": delete_branch_command,
    "GitHub-list-pr-review-comments": list_pr_review_comments_command,
    "GitHub-update-pull-request": update_pull_request_command,
    "GitHub-is-pr-merged": is_pr_merged_command,
    "GitHub-create-pull-request": create_pull_request_command,
    "Github-get-github-actions-usage": get_github_actions_usage,
    "Github-list-files": list_files_command,
    "GitHub-get-file-content": get_file_content_from_repo,
    "GitHub-search-code": search_code_command,
    "GitHub-list-team-members": list_team_members_command,
    "GitHub-list-branch-pull-requests": list_branch_pull_requests_command,
    "Github-get-check-run": get_github_get_check_run,
    "Github-commit-file": commit_file_command,
    "GitHub-create-release": create_release_command,
    "Github-list-issue-events": get_issue_events_command,
    "GitHub-add-issue-to-project-board": add_issue_to_project_board_command,
    "GitHub-get-path-data": get_path_data,
    "GitHub-releases-list": github_releases_list_command,
    "GitHub-update-comment": github_update_comment_command,
    "GitHub-delete-comment": github_delete_comment_command,
    "GitHub-add-assignee": github_add_assignee_command,
    "GitHub-trigger-workflow": github_trigger_workflow_command,
    "GitHub-cancel-workflow": github_cancel_workflow_command,
    "GitHub-list-workflows": github_list_workflows_command,
    "GitHub-delete-file": github_delete_file_command,
    # New lowercase kebab-case commands (canonical names)
    "github-create-issue": create_command,
    "github-close-issue": close_command,
    "github-update-issue": update_command,
    "github-list-all-issues": list_all_command,
    "github-list-all-projects": list_all_projects_command,
    "github-search-issues": search_command,
    "github-get-download-count": get_download_count,
    "github-get-stale-prs": get_stale_prs_command,
    "github-get-branch": get_branch_command,
    "github-create-branch": create_branch_command,
    "github-get-team-membership": get_team_membership_command,
    "github-request-review": request_review_command,
    "github-create-comment": create_comment_command,
    "github-list-issue-comments": list_issue_comments_command,
    "github-list-pr-files": list_pr_files_command,
    "github-list-pr-reviews": list_pr_reviews_command,
    "github-get-commit": get_commit_command,
    "github-add-label": add_label_command,
    "github-get-pull-request": get_pull_request_command,
    "github-list-teams": list_teams_command,
    "github-delete-branch": delete_branch_command,
    "github-list-pr-review-comments": list_pr_review_comments_command,
    "github-update-pull-request": update_pull_request_command,
    "github-is-pr-merged": is_pr_merged_command,
    "github-create-pull-request": create_pull_request_command,
    "github-get-github-actions-usage": get_github_actions_usage,
    "github-list-files": list_files_command,
    "github-get-file-content": get_file_content_from_repo,
    "github-search-code": search_code_command,
    "github-list-team-members": list_team_members_command,
    "github-list-branch-pull-requests": list_branch_pull_requests_command,
    "github-get-check-run": get_github_get_check_run,
    "github-commit-file": commit_file_command,
    "github-create-release": create_release_command,
    "github-list-issue-events": get_issue_events_command,
    "github-add-issue-to-project-board": add_issue_to_project_board_command,
    "github-get-path-data": get_path_data,
    "github-releases-list": github_releases_list_command,
    "github-update-comment": github_update_comment_command,
    "github-delete-comment": github_delete_comment_command,
    "github-add-assignee": github_add_assignee_command,
    "github-trigger-workflow": github_trigger_workflow_command,
    "github-cancel-workflow": github_cancel_workflow_command,
    "github-list-workflows": github_list_workflows_command,
    "github-get-workflow-run": github_get_workflow_run_command,
    "github-delete-file": github_delete_file_command,
    "github-revoke-credentials": github_revoke_credentials_command,
    "github-list-organization-repositories": github_list_organization_repositories_command,
    "github-list-actions-caches": github_list_actions_caches_command,
    "github-delete-actions-cache": github_delete_actions_cache_command,
    "github-list-actions-artifacts": github_list_actions_artifacts_command,
    "github-delete-actions-artifact": github_delete_actions_artifact_command,
}


def get_github_app_token(params: dict, base_url: str, verify: bool) -> str:
    """Returns an installation token for the GitHub App configured on the instance (private key, App ID, installation ID)."""
    creds: dict = params.get("credentials", {}).get("credentials", {})
    private_key = creds.get("sshkey", "") if creds else ""
    if not private_key:
        raise DemistoException("Insert api token or private key")
    integration_id = params.get("integration_id")
    installation_id = params.get("installation_id")
    if not integration_id or not installation_id:
        raise DemistoException("GitHub App authentication requires the GitHub app integration ID and installation ID.")
    try:
        import jwt  # noqa
    except Exception:
        raise DemistoException("You need to update the docker image so that the jwt package could be used")

    generated_jwt_token = create_jwt(private_key, integration_id)
    return get_installation_access_token(base_url, installation_id, generated_jwt_token, verify)


def run_github():
    params = demisto.params()
    cmd = demisto.command()
    LOG(f"command is {cmd}")
    try:
        base_url = params.get("url", "https://api.github.com")
        verify = not params.get("insecure", False)
        token = (params.get("api_token") or {}).get("password", "") or params.get("token") or ""
        if not token and not should_use_ucp_auth():
            # Under the Unified Connector Platform the connector brokers the personal access token and BaseClient
            # injects it on every request.
            token = get_github_app_token(params, base_url, verify)

        client = GitHubIntegrationClient(
            base_url,
            token=token,
            verify=verify,
            proxy=params.get("proxy", False),
            user=params.get("user"),
            repository=params.get("repository"),
        )
        if cmd in COMMANDS:
            COMMANDS[cmd](client)
    except Exception as err:
        demisto.error(traceback.format_exc())
        return_error(f"Failed to execute {cmd} command.\nError:\n{str(err)}")


# python2 uses __builtin__ python3 uses builtins

""" GITHUB IAM """

# Disable insecure warnings
urllib3.disable_warnings()

DEFAULT_OUTGOING_MAPPER = "User Profile - SCIM (Outgoing)"
DEFAULT_INCOMING_MAPPER = "User Profile - SCIM (Incoming)"

IAM_GET_USER_ATTRIBUTES = ["id", "userName", "emails"]


class GitHubIAMClient(GitHubClient):
    def __init__(self, base_url, org, token=None, ok_codes=(), verify=True, proxy=False):
        super().__init__(
            base_url,
            token=token,
            verify=verify,
            proxy=proxy,
            accept="application/json",
            api_version=None,
            headers={"content-type": "application/json"},
            ok_codes=ok_codes,
        )
        self.org = org

    def get_user(self, input_type, user_term):
        uri = f'scim/v2/organizations/{self.org}/Users?filter={input_type} eq "{user_term}"'

        return self._http_request(
            method="GET",
            url_suffix=uri,
        )

    def create_user(self, data):
        uri = f"scim/v2/organizations/{self.org}/Users"
        return self._http_request(
            method="POST",
            url_suffix=uri,
            json_data=data,
        )

    def update_user(self, user_term, data):
        uri = f"scim/v2/organizations/{self.org}/Users/{user_term}"
        return self._http_request(
            method="PUT",
            url_suffix=uri,
            json_data=data,
        )

    def disable_user(self, data):
        uri = f"scim/v2/organizations/{self.org}/Users/{data}"
        return self._http_request(method="DELETE", url_suffix=uri, resp_type="text")


def github_handle_error(e):
    """
    Handles an error from the Github API
    an error example: Error in API call [401] - Unauthorized
    {"message": "Bad credentials", "documentation_url": "https://docs.github.com/rest"}
    The error might contain error_code, error_reason and error_message
    The error_reason and error_message might be the same but usually, the error_reason adds more information that
    the error_message doesn't provide
    examples:
        error_code = 401
        error_message = 'Bad credentials'
        error_reason = 'Unauthorized'
    :param e: the client object
    :return: error_code and  error_message
    """
    try:
        error_code = ""
        error_message = str(e)
        if e.__class__ is DemistoException and e.res is not None:
            error_res = e.res
            if isinstance(error_res, dict):
                error_code = str(error_res.get("status"))
                error_message = str(error_res.get("detail"))
            else:
                error_code = e.res.status_code
                if not e.res.ok and e.res.json():
                    error_message = error_res.json().get("message", "")
                    if not error_message:
                        error_message = error_res.json().get("detail", "")
                    error_reason = error_res.reason
                    if error_reason and error_reason != error_message:
                        error_message += f" {error_reason}"
        return error_code, error_message

    except Exception as e:
        error_code = ""
        error_message = str(e)
        return error_code, error_message


def github_iam_test_module(client):
    """
    Trying to get a user by a fake id,
    if the command returns with no errors the connection is ok
    :param client: the client object
    :return: ok if got a valid accesses token
    """
    message: str = ""
    try:
        result = client.get_user("id", "1234")
        if result:
            message = "ok"
    except DemistoException as e:
        # The url is for the users, it can throw not found for bad url as well, and we do want to catch it.
        if "Not Found" in str(e) and "list-scim-provisioned-identities" in str(e):
            message = "ok"
        else:
            raise e
    return message


def get_user_command(client, args, mapper_in, mapper_out):
    iam_user_profile = IAMUserProfile(
        user_profile=args.get("user-profile"), mapper=mapper_out, incident_type=IAMUserProfile.UPDATE_INCIDENT_TYPE
    )
    try:
        iam_attr, iam_attr_value = iam_user_profile.get_first_available_iam_user_attr(IAM_GET_USER_ATTRIBUTES)
        res = client.get_user(iam_attr, iam_attr_value)

        if res.get("totalResults", 0) == 0:
            error_code, error_message = IAMErrors.USER_DOES_NOT_EXIST
            iam_user_profile.set_result(
                success=False,
                email=iam_attr_value if iam_attr == "emails" else None,
                username=iam_attr_value if iam_attr == "userName" else None,
                error_message=error_message,
                error_code=error_code,
                action=IAMActions.GET_USER,
            )

        else:
            github_user = res.get("Resources")[0]
            email_result = iam_user_profile.get_attribute("emails", user_profile_data=iam_user_profile.mapped_user_profile)
            if (emails := github_user.get("emails")) and not email_result:
                first_email = emails[0].get("value")
                email_result = next((email.get("value") for email in emails if email.get("primary")), first_email)
            iam_user_profile.update_with_app_data(github_user, mapper_in)
            iam_user_profile.set_result(
                success=True,
                iden=github_user.get("id", None),
                email=email_result,
                username=github_user.get("userName", None),
                action=IAMActions.GET_USER,
                details=github_user,
                active=github_user.get("active", None),
            )

        return iam_user_profile

    except Exception as e:
        error_code, error_message = github_handle_error(e)
        iam_user_profile.set_result(success=False, error_code=error_code, error_message=error_message, action=IAMActions.GET_USER)
        return iam_user_profile


def create_user_command(client, args, mapper_out, is_create_enabled, is_update_enabled):
    try:
        iam_user_profile = IAMUserProfile(
            user_profile=args.get("user-profile"), mapper=mapper_out, incident_type=IAMUserProfile.CREATE_INCIDENT_TYPE
        )

        if not is_create_enabled:
            iam_user_profile.set_result(action=IAMActions.CREATE_USER, skip=True, skip_reason="Command is disabled.")

        else:
            iam_attr, iam_attr_value = iam_user_profile.get_first_available_iam_user_attr(IAM_GET_USER_ATTRIBUTES)
            get_user_response = client.get_user(iam_attr, iam_attr_value)

            if get_user_response.get("totalResults", 0) > 0:
                # if user exists - update it
                create_if_not_exists = False
                iam_user_profile = update_user_command(
                    client, args, mapper_out, is_update_enabled, is_create_enabled, create_if_not_exists
                )

            else:
                github_user = iam_user_profile.map_object(
                    mapper_name=mapper_out, incident_type=IAMUserProfile.CREATE_INCIDENT_TYPE
                )
                # make sure the email is transformer to a list
                emails = github_user.get("emails")
                if not isinstance(emails, list):
                    github_user["emails"] = [emails]

                res = client.create_user(github_user)
                user_id = res.get("id", None)
                iam_user_profile.set_result(
                    success=True,
                    iden=user_id,
                    email=res.get("email"),
                    username=res.get("userName"),
                    action=IAMActions.CREATE_USER,
                    details=res,
                    active=True,
                )

        return iam_user_profile

    except Exception as e:
        error_code, error_message = github_handle_error(e)
        iam_user_profile.set_result(
            success=False, error_code=error_code, error_message=error_message, action=IAMActions.CREATE_USER
        )
        return iam_user_profile


def update_user_command(client, args, mapper_out, is_update_enabled, is_create_enabled, create_if_not_exists):
    try:
        iam_user_profile = IAMUserProfile(
            user_profile=args.get("user-profile"), mapper=mapper_out, incident_type=IAMUserProfile.UPDATE_INCIDENT_TYPE
        )

        if not is_update_enabled:
            iam_user_profile.set_result(action=IAMActions.UPDATE_USER, skip=True, skip_reason="Command is disabled.")

        else:
            iam_attr, iam_attr_value = iam_user_profile.get_first_available_iam_user_attr(IAM_GET_USER_ATTRIBUTES)
            get_user_response = client.get_user(iam_attr, iam_attr_value)

            if get_user_response.get("totalResults", 0) == 0:
                # user doesn't exists
                if create_if_not_exists:
                    iam_user_profile = create_user_command(client, args, mapper_out, is_create_enabled, False)
                else:
                    error_code, error_message = IAMErrors.USER_DOES_NOT_EXIST
                    iam_user_profile.set_result(
                        action=IAMActions.UPDATE_USER, error_code=error_code, skip=True, skip_reason=error_message
                    )
            else:
                user_id: str = get_user_response.get("Resources")[0].get("id", "")
                github_user = iam_user_profile.map_object(
                    mapper_name=mapper_out, incident_type=IAMUserProfile.UPDATE_INCIDENT_TYPE
                )
                emails = github_user.get("emails")
                if not isinstance(emails, list):
                    github_user["emails"] = [emails]

                res = client.update_user(user_term=user_id, data=github_user)
                iam_user_profile.set_result(
                    success=True,
                    iden=user_id,
                    email=github_user.get("email"),
                    username=github_user.get("userName"),
                    action=IAMActions.UPDATE_USER,
                    details=res,
                    active=True,
                )

        return iam_user_profile

    except Exception as e:
        error_code, error_message = github_handle_error(e)
        iam_user_profile.set_result(
            success=False, error_code=error_code, error_message=error_message, action=IAMActions.UPDATE_USER
        )
        return iam_user_profile


def disable_user_command(client, args, mapper_out, is_disable_enabled):
    try:
        iam_user_profile = IAMUserProfile(
            user_profile=args.get("user-profile"), mapper=mapper_out, incident_type=IAMUserProfile.UPDATE_INCIDENT_TYPE
        )

        if not is_disable_enabled:
            iam_user_profile.set_result(action=IAMActions.DISABLE_USER, skip=True, skip_reason="Command is disabled.")

        else:
            iam_attr, iam_attr_value = iam_user_profile.get_first_available_iam_user_attr(IAM_GET_USER_ATTRIBUTES)
            get_user_response = client.get_user(iam_attr, iam_attr_value)

            if get_user_response.get("totalResults", 0) == 0:
                error_code, error_message = IAMErrors.USER_DOES_NOT_EXIST
                iam_user_profile.set_result(
                    action=IAMActions.DISABLE_USER, error_code=error_code, skip=True, skip_reason=error_message
                )
            else:
                user_data = get_user_response.get("Resources")[0]
                user_id: str = user_data.get("id", "")
                username: str = user_data.get("userName")
                res = client.disable_user(user_id)
                iam_user_profile.set_result(
                    success=True,
                    iden=user_data.get("id", ""),
                    email=iam_attr_value if iam_attr == "email" else None,
                    action=IAMActions.DISABLE_USER,
                    username=username,
                    details=res,
                    active=False,
                )

        return iam_user_profile
    except Exception as e:
        error_code, error_message = github_handle_error(e)
        iam_user_profile.set_result(
            success=False, error_code=error_code, error_message=error_message, action=IAMActions.DISABLE_USER
        )
        return iam_user_profile


def get_mapping_fields_command():
    scheme = [
        "userName",
        "externalId",
        "title",
        "userType",
        "name",
        "emails",
        "phoneNumbers",
        "urn:scim:schemas:extension:enterprise:1.0",
    ]
    incident_type_scheme = SchemeTypeMapping(type_name=IAMUserProfile.DEFAULT_INCIDENT_TYPE)

    for field in scheme:
        incident_type_scheme.add_field(field, "Field")

    return GetMappingFieldsResponse([incident_type_scheme])


def run_github_iam():  # pragma: no cover
    params = demisto.params()
    args = demisto.args()

    base_url = params.get("url")
    # checks for '/' at the end url, if it is not available add it
    if base_url[-1] != "/":
        base_url += "/"

    token = params.get("creds_token", {}).get("password") or params.get("token")
    org = params.get("org")

    mapper_in = params.get("mapper_in", DEFAULT_INCOMING_MAPPER)
    mapper_out = params.get("mapper_out", DEFAULT_OUTGOING_MAPPER)
    is_create_enabled = params.get("create-user-enabled")
    is_disable_enabled = params.get("disable-user-enabled")
    is_update_enabled = demisto.params().get("update-user-enabled")
    create_if_not_exists = demisto.params().get("create-if-not-exists")

    verify_certificate = not demisto.params().get("insecure", False)

    proxy = demisto.params().get("proxy", False)
    command = demisto.command()

    demisto.debug(f"Command being called is {command}")

    try:
        client = GitHubIAMClient(
            base_url=base_url, org=org, token=token, verify=verify_certificate, proxy=proxy, ok_codes=(200, 201, 204)
        )
        if not org and command == "test-module":
            # The standard connector creates this instance for all its Automation and Remediation users, with or without IAM.
            return_results("ok")

        elif not org and command != "get-mapping-fields":
            raise DemistoException("The organization name is required to run the GitHub IAM commands.")

        elif command == "test-module":
            return_results(github_iam_test_module(client))

        elif command == "iam-get-user":
            user_profile = get_user_command(client, args, mapper_in, mapper_out)
            return_results(user_profile)

        elif command == "iam-create-user":
            user_profile = create_user_command(client, args, mapper_out, is_create_enabled, is_update_enabled)
            return_results(user_profile)

        elif command == "iam-update-user":
            user_profile = update_user_command(
                client, args, mapper_out, is_update_enabled, is_create_enabled, create_if_not_exists
            )
            return_results(user_profile)

        elif command == "iam-disable-user":
            user_profile = disable_user_command(client, args, mapper_out, is_disable_enabled)
            return_results(user_profile)

        elif command == "get-mapping-fields":
            return_results(get_mapping_fields_command())

    except Exception as e:
        # For any other integration command exception, return an error
        return_error(f"Failed to execute {command} command. Exception: {e}. Traceback: {traceback.format_exc()}")


""" GITHUB FEED """

CONTEXT_PREFIX = "GITHUB"
RAW_RESPONSE = []


class GitHubFeedClient(GitHubClient):
    def __init__(self, base_url: str, verify: bool, proxy: bool, owner: str, repo: str, token: str | None = None):
        super().__init__(
            urljoin(base_url, f"/repos/{owner}/{repo}"),
            token=token,
            verify=verify,
            proxy=proxy,
            accept="application/vnd.github+json",
            api_version=None,
            token_required=False,  # public feed repositories can be read without a token
        )

    def get_commits_between_dates(self, since, until) -> list:
        """
        Retrieves the SHA of the base commit of the repository.

        This function fetches all commits of the repository and returns the SHA of the latest commit,
        which represents the base commit of the repository.

        Returns:
            str: The SHA of the base commit of the repository.
        """
        parsed_since = dateparser.parse(since)
        parsed_until = dateparser.parse(until)
        if not (parsed_since and parsed_until):
            response = self._http_request("GET", full_url=f"{self._base_url}/commits", resp_type="response")
        else:
            params = {
                "since": parsed_since.isoformat(),
                "until": parsed_until.isoformat(),
            }
            response = self._http_request("GET", full_url=f"{self._base_url}/commits", params=params, resp_type="response")
        demisto.debug(f"The base get_base_head_commits_sha() raw response: {response}")
        return [commit.get("sha") for commit in self._extract_commits(response)]

    def _extract_commits(self, response) -> list:
        all_commits = []
        if "next" not in response.links:
            all_commits.extend(response.json())
        while "next" in response.links:
            data = response.json()
            all_commits.extend(data)
            response = self._http_request("GET", full_url=response.links["next"]["url"], resp_type="response")
            all_commits.extend(response.json())
            demisto.debug(f"There are many comites currently bringing them all...,  currently exist:{response}")
        return all_commits

    def get_files_between_commits(
        self, base: str, head: str, include_base_commit: bool
    ) -> tuple[list[dict[str, str]], str]:  # pragma: no cover  # noqa: E501
        """
        Retrieves the list of files changed between two commits and the SHA of the base commit.

        This function compares two commits in a repository to determine the files that have changed between them.
        Depending on the `include_base_commit` flag, it adjusts the comparison to include the base commit or not.
        If the comparison fails due to a "Not Found" error, the function handles this specific case by fetching
        the indicators including the first commit in the repository.

        :type base: ``str``
        :param base: The SHA of the base commit.

        :type head: ``str``
        :param head: The SHA of the head commit.

        :type include_base_commit: ``bool``
        :param include_base_commit: Flag to indicate if the base commit should be included in the comparison.

        :return: A tuple containing a list of files changed between the commits and the SHA of the base commit.
        :rtype: ``tuple[list, str]``

        :raises Exception: If an error occurs during the HTTP request.
        """
        url_suffix = f"/compare/{base}...{head}" if not include_base_commit else f"/compare/{base}^...{head}"
        try:
            response = self._http_request("GET", url_suffix)
        except Exception as e:
            if "Not Found" in str(e):
                demisto.debug("in get_files_between_commits func: Case: fetch indicators including the first commit in the repo")
                response = self._http_request("GET", f"/compare/{base}...{head}")
                response["files"] += self._http_request("GET", f"/commits/{base}")["files"]
            else:
                demisto.error(f"in get_files_between_commits func  error message: {e}")
                raise
        demisto.debug(f"The full response from 'get base...head' :{response}")
        if len(response["commits"]) == 0:
            base_sha = response["base_commit"]["sha"]
        else:
            base_sha = response["commits"][-1].get("sha")
        return response["files"], base_sha


def filter_out_files_by_status(commits_files: list, statuses: tuple[str, ...] = ("added", "modified")) -> list[dict]:
    """
    Filters files from a list of commit files based on their GIT status.

    Args:
        commits_files (list): A list of dictionaries representing commit files.
        statuses (tuple): A list of GIT statuses to filter files by.

    Returns:
        list[dict]: A list of dictionaries containing information about files that match the GIT statuses.
    """
    return [commit_file for commit_file in commits_files if commit_file["status"] in statuses]


def get_content_files_from_repo(client: GitHubFeedClient, relevant_files: list[dict], params: dict) -> list:
    """
    Retrieves content of relevant files based on specified extensions.

    Args:
        client (GitHubFeedClient): An instance of the client used for HTTP requests.
        relevant_files (list): A list of dictionaries containing information about files.

    Returns:
        list: A list of file contents fetched via HTTP requests.
    """
    global RAW_RESPONSE
    extensions_to_fetch = argToList(params.get("extensions_to_fetch") or [])

    skipped_file_paths: list[str] = []
    raw_data_files: list[dict] = []

    for relevant_file in relevant_files:
        file_path = relevant_file["filename"]
        if not file_path.endswith(tuple(extensions_to_fetch)):
            skipped_file_paths.append(file_path)
            continue
        file_commit = relevant_file["sha"]
        file_url = relevant_file["contents_url"]
        demisto.debug(f"Getting contents of file: {file_path} in commit: {file_commit} using URL: {file_url}.")
        file_contents = client._http_request(method="GET", full_url=file_url)["content"]
        raw_data_files.append({file_path: base64.b64decode(file_contents).decode("utf-8")})

    demisto.debug(f"Skipped {len(skipped_file_paths)} files: {skipped_file_paths}.")
    demisto.debug(f"List of all files raw data: {raw_data_files}.")
    RAW_RESPONSE = [list(raw_data_file.values()) for raw_data_file in raw_data_files]
    return raw_data_files


def get_commits_files(client: GitHubFeedClient, base_commit, head_commit, is_first_fetch: bool) -> tuple[list[dict], str]:
    """
    Retrieves relevant files modified between commits and the current repository head.

    Args:
        client (GitHubFeedClient): An instance of the client used for interacting with the repository.
        last_commit_fetch (str): The SHA of the last fetched commit.

    Returns:
        tuple[list[dict], str]: A tuple containing a list of relevant file information and the SHA of the current repository head.
    """
    all_commits_files, current_repo_head_sha = client.get_files_between_commits(base_commit, head_commit, is_first_fetch)
    relevant_files = filter_out_files_by_status(all_commits_files)
    return relevant_files, current_repo_head_sha


def parse_and_map_yara_content(content_item: dict[str, str]) -> list:
    """
    Parses YARA rules from a given content item and maps their attributes.

    Args:
        content_item (str): A string containing one or more YARA rules.

    Returns:
        list: A list of dictionaries representing parsed and mapped YARA rules.
              Each dictionary contains attributes such as rule name, description, author, etc.
    """

    text_content = list(content_item.values())[0]
    file_path = list(content_item.keys())[0]
    current_time = datetime.now().isoformat()
    parser = plyara.Plyara()
    parsed_rules = []
    try:
        raw_rules = parser.parse_string(text_content)
        for parsed_rule in raw_rules:
            metadata = {key: value for d in parsed_rule["metadata"] for key, value in d.items()}
            value_ = parsed_rule["rule_name"]
            type_ = "YARA Rule"
            mapper = {
                "value": value_,
                "description": metadata.get("description", ""),
                "author": metadata.get("author", ""),
                "rulereference": metadata.get("reference", ""),
                "sourcetimestamp": metadata.get("date", ""),
                "ruleid": metadata.get("id", ""),
                "rulestrings": make_grid_layout(parsed_rule.get("strings", {})),
                "condition": " ".join(parsed_rule["condition_terms"]),
                "references": file_path,
                "rawrule": f"```\n {plyara.utils.rebuild_yara_rule(parsed_rule)} \n```",
            }
            indicator_obj = {
                "value": value_,
                "type": type_,
                "service": "github",
                "fields": mapper,
                "score": Common.DBotScore.NONE,
                "firstseenbysource": current_time,
                "rawJSON": {"value": value_, "type": type_},
            }
            parsed_rules.append(indicator_obj)
    except Exception as e:
        demisto.error(f"File: {file_path!r} cannot be processed. Error Message: {e}")
    return parsed_rules


def make_grid_layout(list_dict):
    return [
        {"index": d.get("name"), "string": d.get("value"), "type": d.get("type"), "modifiers": d.get("modifiers")}
        for d in list_dict
    ]


def get_yara_indicators(content: list[dict]):
    """
    Retrieves YARA indicators from a list of content items.

    Args:
        content (list): A list of strings containing YARA rules.

    Returns:
        list: A list of dictionaries representing parsed and mapped YARA rules for each content item.
    """
    return [rule for item in content for rule in parse_and_map_yara_content(item)]


def detect_domain_type(domain: str):
    """
    Detects the type of an indicator (e.g., Domain, DomainGlob) using tldextract library.

    Args:
        domain (str): The indicator value to be analyzed.

    Returns:
        Optional[FeedIndicatorType]: The type of the indicator, or None if detection fails.
    """
    try:
        no_cache_extract = tldextract.TLDExtract(cache_dir=False, suffix_list_urls=None)  # type: ignore

        if no_cache_extract(domain).suffix:
            if "*" in domain:
                return FeedIndicatorType.DomainGlob
            return FeedIndicatorType.Domain

    except Exception:
        demisto.debug(f"tldextract failed to detect indicator type. indicator value: {domain}")
    return None


ipv4Regex = (
    r"(?P<ipv4>(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))[:]?(?P<port>\d+)?"
)
ipv4cidrRegex = r"([0-9]{1,3}\.){3}[0-9]{1,3}(\/([1-2][0-9]|3[0-2]|[0-9]))(?!\d)"
ipv6Regex = r"(?:(?:[0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|(?:[0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|(?:[0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|(?:[0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:(?:(:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))"  # noqa: E501
ipv6cidrRegex = r"(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?::[0-9A-Fa-f]{1,4}){1,7}|::|(?:[0-9A-Fa-f]{1,4}:){6}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}|::(?:ffff(?::0{1,4})?:)?(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}|(?:[0-9A-Fa-f]{1,4}:){1,4}:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?:\/(?:12[0-8]|1[0-1]\d|[1-9]\d|[0-9]))(?!\d)"  # noqa: E501

regex_indicators = [
    (ipv4cidrRegex, FeedIndicatorType.CIDR),
    (ipv6Regex, FeedIndicatorType.IPv6),
    (ipv6cidrRegex, FeedIndicatorType.IPv6CIDR),
    (emailRegex, FeedIndicatorType.Email),
    (re.compile(cveRegex, re.M), FeedIndicatorType.CVE),
    (md5Regex, FeedIndicatorType.File),
    (sha1Regex, FeedIndicatorType.File),
    (sha256Regex, FeedIndicatorType.File),
    (sha512Regex, FeedIndicatorType.File),
]

regex_with_groups = [
    (ipv4Regex, FeedIndicatorType.IP, "ipv4"),
    (urlRegex, FeedIndicatorType.URL, "url_with_path"),
    (domainRegex, detect_domain_type, "fqdn"),
]


def extract_text_indicators(content: dict[str, str], params):
    """
    Extracts indicators from text content using predefined regular expressions.

    Args:
        content (str): The text content to extract indicators from.

    Returns:
        list: A list of dictionaries representing extracted indicators.
              Each dictionary contains the indicator value and its type.
    """
    text_content = list(content.values())[0]
    file_path = list(content.keys())[0]
    text_content = text_content.replace("[.]", ".").replace("[@]", "@")  # Refang indicator prior to checking
    indicators: list[dict] = []

    # seen_values tracks every indicator value captured in Pass 1 (specific types).
    # Pass 2 (broader types) skips any value already present here to avoid
    # re-classifying a CIDR/Email/File/CVE as URL, IP, or Domain.
    seen_values: set[str] = set()

    # --- Pass 1: specific-type regexes (CIDR, IPv6CIDR, Email, File, CVE) ---
    # Order: ipv4cidrRegex → ipv6Regex → ipv6cidrRegex → emailRegex → cveRegex → md5/sha1/sha256/sha512
    for regex, type_ in regex_indicators:
        matches = re.finditer(regex, text_content)  # type: ignore
        for match in matches:
            value = match.group(0)
            indicators.append({"value": value, "type": type_})
            seen_values.add(value)

    # --- Pass 2: broader-type regexes (IP, URL, Domain) ---
    # Values already captured in Pass 1 are skipped to prevent type collisions
    # (e.g. a CIDR like 1.0.2.0/23 also matches urlRegex as host+path).
    for regex, type_, group_name in regex_with_groups:
        matches = re.finditer(regex, text_content)  # type: ignore
        for match in matches:
            if regex in (ipv4Regex, urlRegex):
                value = match.group(group_name)
                if value in seen_values:
                    demisto.debug(f"Skipping {value!r} as {type_}. Already captured as a more specific indicator type.")
                    continue
                indicators.append({"value": value, "type": type_})

            elif regex == domainRegex:
                value = match.group(group_name)
                if value in seen_values:
                    demisto.debug(f"Skipping {value!r} as domain. Already captured as a more specific indicator type.")
                    continue
                regex_type = type_(value) if callable(type_) else type_
                if regex_type:
                    indicators.append({"value": value, "type": regex_type})

    indicators_to_xsoar = arrange_iocs_indicator_to_xsoar(file_path, indicators, params)
    return indicators_to_xsoar


def arrange_iocs_indicator_to_xsoar(file_path: str, parsed_indicators: list, params: dict):
    res = []
    owner = params.get("owner", "")
    repo = params.get("repo", "")
    current_time = datetime.now().isoformat()
    for indicator in parsed_indicators:
        value_ = indicator.get("value")
        type_ = indicator.get("type")
        raw_data = {"value": value_, "type": type_}
        indicator_obj = {
            "value": value_,
            "type": type_,
            "service": "github",
            "fields": {"references": file_path, "tags": {"owner": owner, "repo": repo}, "firstseenbysource": current_time},
            "rawJSON": raw_data,
        }
        res.append(indicator_obj)
    return res


def get_stix_indicators(repo_files_content):
    stix_client = STIX2XSOARParser({})
    generator_stix_files = create_stix_generator(repo_files_content)
    indicators = stix_client.load_stix_objects_from_envelope(generator_stix_files)  # type: ignore
    return indicators


def identify_json_structure(json_data) -> Any:
    """
    Identifies the structure of JSON data based on its content.

    Args:
        json_data : The JSON data to identify its structure.

    Returns:
        Union[str, Dict[str, Any], None]: The identified structure of the JSON data.
            Possible values are: "Bundle", "Envelope", or a dictionary with the key "objects".
            Returns None if the structure cannot be identified.
    """
    if isinstance(json_data, dict) and json_data.get("bundle"):
        return "Bundle"
    if isinstance(json_data, dict) and json_data.get("objects"):
        return "Envelope"
    if isinstance(json_data, dict) and all([json_data.get("type"), json_data.get("id")]):
        return "Envelope"
    if isinstance(json_data, list) and all([json_data[0].get("type"), json_data[0].get("id")]):
        return {"objects": json_data}
    return None


def filtering_stix_files(file_names: list, file_contents: list) -> list:
    """
    Filters a list of content files, returning only those in STIX format.

    Args:
        content_files (list): A list of JSON files or dictionaries representing STIX content.

    Returns:
        list: A list of STIX files or dictionaries found in the input list.
    """
    stix_files = []
    for file_name, file_content in zip(file_names, file_contents):
        try:
            json_data = json.loads(file_content)
        except json.JSONDecodeError as e:
            demisto.debug(f"Invalid JSON data in {file_name!r}. Error: {str(e)}.")
            continue

        file_type = identify_json_structure(json_data)
        if file_type in ("Envelope", "Bundle"):
            demisto.debug(f"Identified STIX {file_type} object in {file_name!r}.")
            stix_files.append(json_data)

        elif isinstance(file_type, dict):
            demisto.debug(f"Constructed STIX object in {file_name!r}.")
            stix_files.append(file_type)

        else:
            demisto.debug(f"Could not identify STIX objects in {file_name!r}.")

    return stix_files


def create_stix_generator(content_files: list[dict]):
    """
    Create a generator for iterating over STIX files.

    This function takes a list of JSON files, filters them to include only STIX files, and then
    creates a generator that yields each STIX file or object one at a time.

    Args:
        content_files (list): A list of JSON files.

    Returns:
        Generator: A generator that yields each STIX file from the filtered list, one at a time.
    """
    file_names = [list(content_file.keys())[0] for content_file in content_files]
    file_contents = [list(content_file.values())[0] for content_file in content_files]
    yield from filtering_stix_files(file_names=file_names, file_contents=file_contents)


def github_feed_test_module(client: GitHubFeedClient, params) -> str:
    """Builds the iterator to check that the feed is accessible.
    Args:
        client: GitHubFeedClient object.
    Returns:
        Outputs.
    """
    try:
        dateparser.parse(params.get("fetch_since"))
    except Exception as e:
        return str(f"error in 'First fetch time' parameter: {e}")
    try:
        client._http_request("GET", full_url=client._base_url)
    except Exception as e:
        if "Not Found" in str(e):
            return f"Not Found error please check the 'Owner / Repo' names  The error massage:{e}"
        elif "Bad credentials" in str(e):
            return f"Bad credentials error please check the API Token  The error massage:{e}"
        return str(f"{e}")
    return "ok"


def fetch_indicators(
    client: GitHubFeedClient,
    last_commit_fetch,
    params,
    tlp_color: Optional[str] = None,
    feed_tags: List = [],
    limit: int = -1,
    enrichment_excluded: bool = False,
) -> List[Dict]:
    """
    Fetches indicators from a GitHub repository using the provided client.

    Args:
        client (GitHubFeedClient): The GitHub client used to fetch indicators.
        last_commit_fetch: The last commit fetched from the repository.
            Used as the base SHA only when the feed is configured as incremental
            (``feedIncremental`` = true). When non-incremental, the base is always
            recomputed from the configured "First fetch time" so every cycle
            returns the full current indicator set.
        tlp_color (Optional[str]): The Traffic Light Protocol (TLP) color to assign to the fetched indicators.
        feed_tags (List): Tags to associate with the fetched indicators.
        limit (int): The maximum number of indicators to fetch. Default is -1 (fetch all).

    Returns:
        List[Dict]: A list of dictionaries representing the fetched indicators.
    """
    demisto.debug(f"Before fetch command last commit sha run: {last_commit_fetch}")
    since = params.get("fetch_since", "90 days ago")
    until = "now"
    is_incremental = argToBoolean(params.get("feedIncremental", True))

    if is_incremental and last_commit_fetch:
        base_commit_sha = last_commit_fetch
        is_first_fetch = False
    else:
        base_commit_sha = client.get_commits_between_dates(since, until)[-1]
        is_first_fetch = True

    demisto.debug(
        f"Fetch mode: {'incremental' if is_incremental else 'full'}; "
        f"base_commit_sha={base_commit_sha}; is_first_fetch={is_first_fetch}"
    )

    head_commit = params.get("branch_head", "")
    iterator, last_commit_info = get_indicators(client, params, base_commit_sha, head_commit, is_first_fetch)
    indicators = []
    if limit > 0:
        iterator = iterator[:limit]

    for item in iterator:
        if not item.get("fields"):
            item["fields"] = {}
        if feed_tags:
            item["fields"]["tags"] = feed_tags
        if tlp_color:
            item["fields"]["trafficlightprotocol"] = tlp_color
        if enrichment_excluded:
            item["enrichmentExcluded"] = enrichment_excluded
        indicators.append(item)
    demisto.debug(f"After fetch command last run: {last_commit_info}")
    if last_commit_info:
        demisto.setLastRun({"last_commit": last_commit_info})
    return indicators


def get_indicators(client: GitHubFeedClient, params, base_commit_sha, head_commit, is_first_fetch: bool = True):
    relevant_files, last_commit_info = get_commits_files(client, base_commit_sha, head_commit, is_first_fetch)
    feed_type = params.get("feedType", "")
    repo_files_content = get_content_files_from_repo(client, relevant_files, params)
    try:
        if feed_type == "YARA":
            indicators = get_yara_indicators(repo_files_content)

        elif feed_type == "STIX":
            indicators = get_stix_indicators(repo_files_content)

        elif feed_type == "IOCs":
            indicators = []
            for file in repo_files_content:
                indicators += extract_text_indicators(file, params)

    except Exception as err:
        demisto.error(str(err))
        raise ValueError(f"Could not parse returned data as indicator. \n\nError massage: {err}")
    demisto.debug(f"Fetched {len(indicators)} indicators with values: {[indicator.get('value') for indicator in indicators]}.")
    return indicators, last_commit_info


def get_indicators_command(client: GitHubFeedClient, params: dict, args: dict = {}) -> CommandResults:
    """Wrapper for retrieving indicators from the feed to the war-room.
    Args:
        client: GitHubFeedClient object with request
        params: demisto.params()
    Returns:
        Outputs.
    """
    limit = arg_to_number(args.get("limit"))
    enrichment_excluded = argToBoolean(params.get("enrichmentExcluded", False)) or (
        params.get("tlp_color") == "RED" and is_xsiam_or_xsoar_saas()
    )
    indicators: list = []
    try:
        if limit and limit <= 0:
            raise ValueError("Limit must be a positive number.")
        since = args.get("since", "7 days ago")
        until = args.get("until", "now")
        all_commits = client.get_commits_between_dates(since, until)
        if not all_commits:
            indicators = []
            human_readable = "#### No commits were found in the given time range"
            demisto.debug("No commits were found in the given time range")
        else:
            base_commit_sha = all_commits[-1]
            head_commit_sha = all_commits[0]
            indicators, _ = get_indicators(client, params, base_commit_sha, head_commit_sha)
            hr_indicators = []
            if limit and limit > 0:
                indicators = indicators[:limit]
            for indicator in indicators:
                if enrichment_excluded:
                    indicator["enrichmentExcluded"] = enrichment_excluded

                hr_indicators.append(
                    {
                        "Value": indicator.get("value"),
                        "Type": indicator.get("type"),
                    }
                )

            human_readable = tableToMarkdown(
                "Indicators from GitHubFeed:", hr_indicators, headers=["Type", "Value"], removeNull=True
            )
        if not indicators:
            human_readable = "#### There are no indicators in the given timeframe"
        demisto.debug(f"human_readable for request indicators is: {human_readable}")
        demisto.debug(f"indicators: {indicators}")
        return CommandResults(
            outputs_prefix=CONTEXT_PREFIX + ".Indicators",
            outputs_key_field="githubfeed",
            raw_response=RAW_RESPONSE,
            outputs=indicators,
            readable_output=human_readable,
        )

    except Exception as err:
        demisto.error(str(err))
        raise ValueError(f"get_indicators_command return with error. \n\nError massage: {err}")


def fetch_indicators_command(client: GitHubFeedClient, params: dict, args) -> list[dict]:
    """Wrapper for fetching indicators from the feed to the Indicators tab.
    Args:
        client: GitHubFeedClient object with request
        params: demisto.params()
    Returns:
        Indicators.
    """
    feed_tags = argToList(params.get("feedTags", ""))
    tlp_color = params.get("tlp_color")
    enrichment_excluded = argToBoolean(params.get("enrichmentExcluded", False)) or (
        params.get("tlp_color") == "RED" and is_xsiam_or_xsoar_saas()
    )
    limit = int(params.get("limit", -1))
    last_commit_fetch = demisto.getLastRun().get("last_commit")
    indicators = fetch_indicators(
        client,
        last_commit_fetch,
        params,
        tlp_color=tlp_color,
        feed_tags=feed_tags,
        limit=limit,
        enrichment_excluded=enrichment_excluded,
    )
    return indicators


def run_github_feed():  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    demisto.debug(f"Command being called is: {command}")
    base_url = str(params.get("url"))
    verify_certificate = not params.get("insecure", False)
    proxy = params.get("proxy", False)
    owner = params.get("owner", "")
    repo = params.get("repo", "")
    api_token = (params.get("api_token") or {}).get("password", "")

    try:
        client = GitHubFeedClient(
            base_url=base_url,
            verify=verify_certificate,
            proxy=proxy,
            owner=owner,
            repo=repo,
            token=api_token,
        )

        if command == "test-module":
            return_results(github_feed_test_module(client, params))

        elif command == "github-get-indicators":
            return_results(get_indicators_command(client, params, args))

        elif command == "fetch-indicators":
            indicators = fetch_indicators_command(client, params, args)
            for iter_ in batch(indicators, batch_size=2000):
                demisto.createIndicators(iter_)

        else:
            raise NotImplementedError(f"Command {command} is not implemented.")

    except Exception as e:
        demisto.error(traceback.format_exc())
        return_error(f"Failed to execute {command} command.\nError:\n{e!s}")


""" GITHUB MCP """

GITHUB_BASE_URL = "https://api.githubcopilot.com/mcp"
GITHUB_AUTH_TYPE = AuthMethods.BEARER.value
SERVER_NAME = "GitHub MCP"


""" MAIN FUNCTION """


async def run_github_mcp() -> None:  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    token = params.get("token", {}).get("password")
    if should_use_ucp_auth():
        # MCPApiModule's client is not a BaseClient, so read the brokered token once.
        token = get_ucp_api_key()
    toolsets = argToList(params.get("enabled_toolsets"))
    readonly = argToBoolean(params.get("readonly") or False)
    custom_headers = {
        "X-MCP-Toolsets": ",".join(toolsets),
        "X-MCP-Readonly": str(readonly).lower(),
    }

    demisto.debug(f"Command being called is {command}")

    try:
        client = Client(
            base_url=GITHUB_BASE_URL,
            auth_type=GITHUB_AUTH_TYPE,
            token=token,
            custom_headers=custom_headers,
        )
        demisto.debug(f"Command being called is {command}")

        if command == "test-module":
            result = await client.test_connection()
            return_results(result)

        elif command == "list-tools":
            result = await client.list_tools(SERVER_NAME)
            return_results(result)

        elif command == "call-tool":
            result = await client.call_tool(args["name"], args.get("arguments", ""))
            return_results(result)

        else:
            raise NotImplementedError(f"Command {command} is not implemented")

    except BaseException as eg:
        root_msg = extract_root_error_message(eg)
        return_error(f"Failed to execute {command} command.\nError:\n{root_msg}")


""" GITHUB EVENT COLLECTOR """

VENDOR = "github"
PRODUCT = "github"
LEGACY_PRODUCT = "github-audit"  # dataset of the original GitHub Event Collector (GitHub pack)
DATETIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
MAX_CALLS_PER_FETCH = 10
DEFAULT_LIMIT = 1000
DEFAULT_FIRST_FETCH = "1 minute"
AUDIT_LOGS = "Audit logs"
AUDIT_SOURCE_LOG_TYPE = "audit"
# Event type -> (organization endpoint path, _source_log_type, extra query params)
ALERT_TYPES: dict[str, tuple[str, str, dict]] = {
    "Code scanning alerts": ("code-scanning/alerts", "code_scanning_alert", {}),
    # hide_secret=true is mandatory, otherwise the response carries the raw secret value.
    "Secret scanning alerts": ("secret-scanning/alerts", "secret_scanning_alert", {"hide_secret": "true"}),
    "Dependabot alerts": ("dependabot/alerts", "dependabot_alert", {}),
}
ORG_URL_REGEX = re.compile(r"^(?P<base_url>.+)/orgs/(?P<org>[^/]+)$")


""" HELPERS """


def get_github_timestamp_format(value: Any) -> str:
    """Converts an epoch in milliseconds, a relative time string (e.g. '3 days') or a datetime to the audit-log phrase."""
    if isinstance(value, int):
        value = datetime.fromtimestamp(value / 1000, UTC)
    elif isinstance(value, str):
        value = dateparser.parse(value, settings={"TIMEZONE": "UTC"})
    if not isinstance(value, datetime):
        raise TypeError(f"after is not a valid time {value}")
    return f"created:>{value.strftime(DATETIME_FORMAT)}"


def get_event_types(params: dict) -> list[str]:
    """Returns the selected event types. Defaults to audit logs only."""
    return argToList(params.get("event_types")) or [AUDIT_LOGS]


def get_per_type_limit(limit: Any, event_types_count: int) -> int:
    """Effective per-type limit: min(limit, floor(10 / N) * 100), where N is the number of selected event types."""
    return min(arg_to_number(limit) or DEFAULT_LIMIT, (MAX_CALLS_PER_FETCH // max(event_types_count, 1)) * GITHUB_PAGE_SIZE)


def get_account_url(params: dict) -> str:
    """Returns the organization or enterprise URL. A trailing `/audit-log` (the earlier format) is dropped."""
    return (params.get("url") or "").rstrip("/").removesuffix("/audit-log")


def parse_org_url(url: str) -> tuple[str, str]:
    """Derives the API base URL and the organization from an organization URL."""
    match = ORG_URL_REGEX.match(url or "")
    if not match:
        raise DemistoException(
            "The alert event types require an organization URL in the format "
            "'https://api.github.com/orgs/<organization>'. The enterprise URL supports "
            "the 'Audit logs' event type only."
        )
    return match.group("base_url"), match.group("org")


def parse_github_time(value: str) -> datetime:
    """Parses a GitHub ISO 8601 timestamp."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def get_alert_time(alert: dict) -> str | None:
    """The alert _TIME: updated_at, falling back to created_at when updated_at is null or missing."""
    return alert.get("updated_at") or alert.get("created_at")


def get_alert_identity(alert: dict) -> str:
    """The alert identity used for dedup: repository full name, alert number and updated_at."""
    return f"{(alert.get('repository') or {}).get('full_name')}|{alert.get('number')}|{alert.get('updated_at')}"


def to_alert_event(alert: dict, source_log_type: str, alert_time: str) -> dict:
    """Builds the alert row: the raw alert nested under `alert`, plus _source_log_type, _time and _ENTRY_STATUS."""
    updated_at = alert.get("updated_at")
    is_updated = bool(updated_at and parse_github_time(updated_at) > parse_github_time(alert["created_at"]))
    return {
        "alert": alert,
        "_source_log_type": source_log_type,
        "_time": alert_time,
        "_ENTRY_STATUS": "updated" if is_updated else "new",
    }


""" FETCH LOGIC """


def fetch_audit_logs(client: GitHubClient, url: str, include: str, after: Any, limit: int) -> list[dict]:
    """Fetches audit-log events oldest first after the `after` checkpoint (unchanged paging mechanism)."""
    events: list[dict] = []
    phrase = get_github_timestamp_format(after)
    while len(events) < limit:
        page, _ = client.get_page(
            url, params={"include": include, "order": "asc", "per_page": GITHUB_PAGE_SIZE, "phrase": phrase}
        )
        if not page:
            break
        events.extend(page)
        phrase = get_github_timestamp_format(page[-1]["@timestamp"])
    return events[:limit]


def fetch_alerts(
    client: GitHubClient,
    base_url: str,
    org: str,
    event_type: str,
    state: dict | None,
    limit: int,
    show_first_page: bool = False,
) -> tuple[list[dict], dict]:
    """Fetches one alert type newest first, down to its checkpoint.

    State keys: checkpoint, pending_checkpoint, next_url, ids (identity -> _TIME of alerts sent since the checkpoint).
    show_first_page: with no state, return the first page (most recently updated first, up to the limit) instead of
        only setting the checkpoint. Used by github-get-events, which saves no state.

    Returns:
        The alert events and the new state of this alert type.

    """
    path, source_log_type, extra_params = ALERT_TYPES[event_type]
    first_page_url = f"{base_url}/orgs/{org}/{path}"
    # The page size is lowered so that all the pages of one fetch together stay within the limit.
    max_pages = max(1, math.ceil(limit / GITHUB_PAGE_SIZE))
    first_page_params = {"sort": "updated", "direction": "desc", "per_page": max(1, limit // max_pages)} | extra_params
    if not state:
        if show_first_page:
            page, _ = client.get_page(first_page_url, params=first_page_params)
            return [
                to_alert_event(alert, source_log_type, alert_time)
                for alert in page[:limit]
                if (alert_time := get_alert_time(alert))
            ], {}
        # First fetch of this type: only alerts created or updated from now on are collected.
        return [], {"checkpoint": datetime.now(UTC).strftime(DATETIME_FORMAT), "ids": {}}

    checkpoint = parse_github_time(state["checkpoint"])
    ids: dict[str, str] = dict(state.get("ids") or {})
    newest: str | None = state.get("pending_checkpoint")
    url: str = state.get("next_url") or first_page_url
    next_url: str | None = None
    params: dict | None = None if state.get("next_url") else first_page_params

    events: list[dict] = []
    reached_checkpoint = False
    for _ in range(max_pages):
        page, next_url = client.get_page(url, params=params)
        params = None  # the rel="next" URL already carries the query params
        for alert in page:
            alert_time = get_alert_time(alert)
            if not alert_time:
                demisto.debug(f"Skipping a {event_type} alert with no timestamp: {get_alert_identity(alert)}")
                continue
            if parse_github_time(alert_time) < checkpoint:
                reached_checkpoint = True
                break
            identity = get_alert_identity(alert)
            if identity in ids:
                continue
            ids[identity] = alert_time
            events.append(to_alert_event(alert, source_log_type, alert_time))
            if not newest or parse_github_time(alert_time) > parse_github_time(newest):
                newest = alert_time
        if reached_checkpoint or not next_url:
            break
        url = next_url

    demisto.debug(f"Fetched {len(events)} {event_type}.")
    if reached_checkpoint or not next_url:
        new_checkpoint = newest or state["checkpoint"]
        new_checkpoint_time = parse_github_time(new_checkpoint)
        return events, {
            "checkpoint": new_checkpoint,
            "ids": {identity: t for identity, t in ids.items() if parse_github_time(t) == new_checkpoint_time},
        }
    # Call budget used before reaching the checkpoint: continue from the next URL in the next fetch.
    return events, {"checkpoint": state["checkpoint"], "pending_checkpoint": newest, "next_url": next_url, "ids": ids}


def fetch_alerts_in_range(
    client: GitHubClient, base_url: str, org: str, event_type: str, start: datetime, end: datetime, limit: int
) -> list[dict]:
    """Fetches the newest alerts of one type last updated between start and end. Used by github-get-events."""
    events: list[dict] = []
    state: dict = {"checkpoint": start.strftime(DATETIME_FORMAT)}
    while True:
        # One page per call, so alerts newer than the end time do not use up the limit.
        page, state = fetch_alerts(client, base_url, org, event_type, state, GITHUB_PAGE_SIZE)
        events.extend(event for event in page if start <= parse_github_time(event["_time"]) <= end)
        if len(events) >= limit or not state.get("next_url"):
            return events[:limit]


def collect_events(
    client: GitHubClient,
    params: dict,
    last_run: dict,
    show_first_page: bool = False,
    time_range: tuple[datetime, datetime] | None = None,
) -> tuple[list[dict], list[dict], dict, dict[str, str]]:
    """Collects the selected event types. A type that fails keeps its saved state and does not stop the other types.

    time_range: the start and end times to collect, instead of continuing from the last run. Used by github-get-events.

    Returns:
        The audit events, the alert events, the new last run and the error message of each failed type.

    Raises:
        DemistoException: If every selected type failed.

    """
    event_types = get_event_types(params)
    limit = get_per_type_limit(params.get("limit"), len(event_types))
    url = get_account_url(params)
    new_last_run = dict(last_run)
    failures: dict[str, str] = {}

    audit_events: list[dict] = []
    if AUDIT_LOGS in event_types:
        after = last_run.get("after") or DEFAULT_FIRST_FETCH
        if time_range:
            # The audit-log query excludes the given second, so it starts one second before the start time.
            after = time_range[0] - timedelta(seconds=1)
        try:
            audit_events = fetch_audit_logs(client, f"{url}/audit-log", params.get("include") or "all", after, limit)
        except Exception as e:
            failures[AUDIT_LOGS] = str(e)
        if time_range:
            start_ms, end_ms = (value.timestamp() * 1000 for value in time_range)
            audit_events = [event for event in audit_events if start_ms <= event["@timestamp"] <= end_ms]
        for event in audit_events:
            event["_source_log_type"] = AUDIT_SOURCE_LOG_TYPE
            # The parsing rule that sets _time from created_at covers only the github_github_audit_raw dataset.
            event["_time"] = timestamp_to_datestring(event.get("created_at") or event["@timestamp"], DATETIME_FORMAT, is_utc=True)
        if audit_events:
            # The audit-log checkpoint is taken from audit rows only.
            new_last_run["after"] = audit_events[-1]["@timestamp"]

    alert_events: list[dict] = []
    alerts_state: dict = {}
    alert_types = [event_type for event_type in event_types if event_type in ALERT_TYPES]
    previous_state = last_run.get("alerts_state") or {}
    for event_type in alert_types:
        try:
            base_url, org = parse_org_url(url)
            if time_range:
                alert_events.extend(fetch_alerts_in_range(client, base_url, org, event_type, *time_range, limit))
                continue
            events, alerts_state[event_type] = fetch_alerts(
                client, base_url, org, event_type, previous_state.get(event_type), limit, show_first_page
            )
            # A saved next page can be larger than the limit argument. github-get-events saves no state, so it can cut it.
            alert_events.extend(events[:limit] if show_first_page else events)
        except Exception as e:
            failures[event_type] = str(e)
            if event_type in previous_state:
                alerts_state[event_type] = previous_state[event_type]
    # Only selected types keep state, so a type that is enabled again starts from a new checkpoint.
    new_last_run["alerts_state"] = alerts_state
    if failures:
        demisto.error(f"Failed to fetch: {failures}")
        if len(failures) == len(alert_types) + (AUDIT_LOGS in event_types):
            raise DemistoException(format_failures(failures))
    return audit_events, alert_events, new_last_run, failures


def format_failures(failures: dict[str, str]) -> str:
    """Builds one message from the error of each failed event type."""
    return "Failed to fetch these event types:\n" + "\n".join(f"{event_type}: {error}" for event_type, error in failures.items())


""" COMMANDS """


def build_client(params: dict) -> GitHubClient:
    """Builds the client. Certificates are verified unless "Trust any certificate (not secure)" is checked."""
    return GitHubClient(
        base_url=params.get("url") or "",
        token=(params.get("auth_credendtials") or {}).get("password"),
        verify=not argToBoolean(params.get("insecure") or False),
        proxy=argToBoolean(params.get("proxy") or False),
    )


def github_event_collector_test_module(client: GitHubClient, params: dict) -> str:
    """Makes one call per selected event type."""
    event_types = get_event_types(params)
    url = get_account_url(params)
    alert_types = [event_type for event_type in event_types if event_type in ALERT_TYPES]
    base_url, org = parse_org_url(url) if alert_types else ("", "")
    if AUDIT_LOGS in event_types:
        client.get_page(f"{url}/audit-log", params={"include": params.get("include") or "all", "per_page": 1})
    for event_type in alert_types:
        path, _, extra_params = ALERT_TYPES[event_type]
        client.get_page(f"{base_url}/orgs/{org}/{path}", params={"per_page": 1} | extra_params)
    return "ok"


def get_time_range(args: dict) -> tuple[datetime, datetime] | None:
    """Returns the start_time and end_time arguments in UTC, or None when they are not given."""
    settings = {"TIMEZONE": "UTC", "RETURN_AS_TIMEZONE_AWARE": True}
    start = arg_to_datetime(args.get("start_time"), "start_time", settings=settings)
    end = arg_to_datetime(args.get("end_time"), "end_time", settings=settings)
    if not start:
        if end:
            raise DemistoException("The end_time argument requires the start_time argument.")
        return None
    end = end or datetime.now(UTC)
    if start > end:
        raise DemistoException("The start_time argument must be earlier than the end_time argument.")
    return start.astimezone(UTC), end.astimezone(UTC)


def get_events_command(client: GitHubClient, params: dict, args: dict) -> CommandResults:
    """Runs the fetch collection without saving state. Alert types with no state show their first page."""
    limit = arg_to_number(args.get("limit"), "limit")
    if limit is not None:
        if limit < 1:
            raise DemistoException("The limit argument must be a positive number.")
        params = params | {"limit": limit}
    audit_events, alert_events, _, failures = collect_events(
        client, params, demisto.getLastRun() or {}, show_first_page=True, time_range=get_time_range(args)
    )
    events = audit_events + alert_events
    if argToBoolean(args.get("should_push_events", False)):
        send_events_to_xsiam(events, vendor=VENDOR, product=PRODUCT)
    readable_output = tableToMarkdown("GitHub Events", events, headerTransform=pascalToSpace)
    if failures:
        readable_output += f"\n{format_failures(failures)}"
    # Alert rows have no @timestamp, so no outputs key field is used.
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GitHub.Events",
        outputs=events,
        raw_response=events,
    )


def fetch_events_command(client: GitHubClient, params: dict) -> None:
    """Fetches the selected event types, sends them to XSIAM and saves the last run."""
    audit_events, alert_events, new_last_run, failures = collect_events(client, params, demisto.getLastRun() or {})
    demisto.debug(f"{len(audit_events)=} {len(alert_events)=}")
    send_events_to_xsiam(audit_events + alert_events, vendor=VENDOR, product=PRODUCT)
    demisto.setLastRun(new_last_run)
    if failures:
        # The other types were sent and saved, so the failure is only shown on the instance.
        demisto.updateModuleHealth(format_failures(failures), is_error=True)


def run_github_event_collector() -> None:  # pragma: no cover
    """Main entry point."""
    params = demisto.params()
    command = demisto.command()
    demisto.debug(f"Command being called is {command}")
    try:
        client = build_client(params)
        if command == "test-module":
            return_results(github_event_collector_test_module(client, params))
        elif command == "github-get-events":
            return_results(get_events_command(client, params, demisto.args()))
        elif command == "fetch-events":
            fetch_events_command(client, params)
    except Exception as e:
        return_error(f"Failed to execute {command} command.\nError:\n{e}")


def run_github_audit_log_collector() -> None:
    """Main entry point of the original GitHub Event Collector (GitHub pack), which collects audit logs only.

    It shares the client and the audit-log fetch with the standard connector's collector. The dataset, the rows, the
    command outputs and the parameters stay as they shipped, so existing instances and content are not affected.
    """
    params = demisto.params()
    command = demisto.command()
    demisto.debug(f"Command being called is {command}")
    try:
        url = params.get("url") or ""  # the full audit-log URL
        include = params.get("include") or "all"
        client = GitHubClient(
            base_url=url,
            token=(params.get("auth_credendtials") or {}).get("password"),
            verify=argToBoolean(params.get("verify") or False),  # passed as is: this parameter was never inverted
            proxy=argToBoolean(params.get("proxy") or False),
            api_version=None,
        )
        if command == "test-module":
            client.get_page(url, params={"include": include, "per_page": 1})
            return_results("ok")
        elif command in ("github-get-events", "fetch-events"):
            after = demisto.getLastRun().get("after") or DEFAULT_FIRST_FETCH
            limit = arg_to_number(params.get("limit")) or sys.maxsize  # an empty limit collects everything available
            events = fetch_audit_logs(client, url, include, after, limit)
            demisto.debug(f"{len(events)=}")
            if command == "fetch-events":
                send_events_to_xsiam(events, vendor=VENDOR, product=LEGACY_PRODUCT)
                if events:
                    demisto.setLastRun({"after": events[-1]["@timestamp"]})
            else:
                return_results(
                    CommandResults(
                        readable_output=tableToMarkdown("Github Logs", events, headerTransform=pascalToSpace),
                        outputs_prefix="Github.Logs",
                        outputs_key_field="@timestamp",
                        outputs=events,
                        raw_response=events,
                    )
                )
                if argToBoolean(demisto.args().get("should_push_events", False)):
                    send_events_to_xsiam(events, vendor=VENDOR, product=LEGACY_PRODUCT)
    except Exception as e:
        return_error(f"Failed to execute {command} command.\nError:\n{e}")


from CommonServerUserPython import *  # noqa: E402  # pylint: disable=wrong-import-position
