import pytest
from CommonServerPython import DemistoException
import GitHubApiModule
import json
import demistomock as demisto
import GitHubApiModule as GitHub
import requests_mock
from CommonServerPython import CommandResults
import GitHubApiModule as GitHubIAMUCP
from IAMApiModule import *
from requests import Session
from requests.models import Response
import base64
from freezegun import freeze_time
from pytest_mock import MockerFixture
from unittest.mock import AsyncMock
import datetime
import GitHubApiModule as GitHubEventCollectorUCP


BASE_URL = "https://api.github.com"


def test_client_legacy_auth_headers(mocker):
    """
    Given: no UCP auth
    When: creating the client with a token
    Then: the Bearer token, Accept and API version headers are set
    """
    mocker.patch.object(GitHubApiModule, "should_use_ucp_auth", return_value=False)
    client = GitHubApiModule.GitHubClient(BASE_URL, token="token")
    assert client._headers == {
        "Accept": "application/vnd.github.v3+json",
        "X-GitHub-Api-Version": GitHubApiModule.GITHUB_API_VERSION,
        "Authorization": "Bearer token",
    }


def test_client_legacy_auth_requires_token(mocker):
    """
    Given: no UCP auth
    When: creating the client without a token
    Then: a clear error is raised
    """
    mocker.patch.object(GitHubApiModule, "should_use_ucp_auth", return_value=False)
    with pytest.raises(DemistoException, match="API Token is required"):
        GitHubApiModule.GitHubClient(BASE_URL)


def test_client_ucp_auth_skips_legacy_header(mocker):
    """
    Given: UCP auth
    When: creating the client without a token
    Then: no Authorization header is set, so the one BaseClient injects is not overwritten
    """
    mocker.patch.object(GitHubApiModule, "should_use_ucp_auth", return_value=True)
    client = GitHubApiModule.GitHubClient(BASE_URL)
    assert "Authorization" not in client._headers
    assert client._headers["X-GitHub-Api-Version"] == GitHubApiModule.GITHUB_API_VERSION


@pytest.mark.parametrize(
    "link, expected_next", [('<https://api.github.com/x?after=C>; rel="next"', "https://api.github.com/x?after=C"), (None, None)]
)
def test_get_page(mocker, requests_mock, link, expected_next):
    """
    Given: a response with and without a Link header
    When: getting a page
    Then: the list and the rel="next" URL are returned
    """
    mocker.patch.object(GitHubApiModule, "should_use_ucp_auth", return_value=False)
    url = f"{BASE_URL}/orgs/my-org/dependabot/alerts"
    requests_mock.get(url, json=[{"number": 1}], headers={"link": link} if link else {})
    page, next_url = GitHubApiModule.GitHubClient(BASE_URL, token="token").get_page(url, params={"per_page": 100})
    assert page == [{"number": 1}]
    assert next_url == expected_next
    assert requests_mock.last_request.qs == {"per_page": ["100"]}
    assert requests_mock.last_request.headers["X-GitHub-Api-Version"] == GitHubApiModule.GITHUB_API_VERSION


@pytest.mark.parametrize("credentials", [{"type": "api_key", "api_key": {"key": "pat"}}, {"type": "api_key", "key": "pat"}])
def test_get_ucp_api_key(mocker, credentials):
    """
    Given: UCP api_key credentials, nested or top level
    When: reading the brokered key
    Then: the `key` value is returned
    """
    mocker.patch.object(GitHubApiModule, "get_ucp_credentials", return_value=credentials)
    assert GitHubApiModule.get_ucp_api_key() == "pat"


def test_get_ucp_api_key_empty(mocker):
    """
    Given: UCP credentials without a key
    When: reading the brokered key
    Then: a clear error is raised
    """
    mocker.patch.object(GitHubApiModule, "get_ucp_credentials", return_value={"type": "api_key", "api_key": {}})
    with pytest.raises(DemistoException, match="API token from the connector is empty"):
        GitHubApiModule.get_ucp_api_key()


# ---------- GitHub ----------

REGULAR_BASE_URL = "https://api.github.com"

MOCK_PARAMS = {"user": "test", "repository": "hello-world", "token": "testtoken"}


def github_client(base_url=REGULAR_BASE_URL, user="demisto", repository="demisto-sdk", token="token"):
    return GitHub.GitHubIntegrationClient(base_url, token=token, verify=True, proxy=False, user=user, repository=repository)


def load_test_data(json_path):
    with open(json_path) as f:
        return json.load(f)


def test_search_code(requests_mock, mocker):
    raw_response = load_test_data("./test_data/search_code_response.json")
    requests_mock.get(f"{REGULAR_BASE_URL}/search/code?q=create_artifacts%2borg%3ademisto&page=0&per_page=10", json=raw_response)

    mocker.patch.object(demisto, "params", return_value=MOCK_PARAMS)
    mocker.patch.object(demisto, "args", return_value={"query": "create_artifacts+org:demisto", "limit": "10"})
    mocker.patch.object(demisto, "command", return_value="GitHub-search-code")
    mocker.patch.object(demisto, "results")

    GitHubApiModule.run_github()

    results = demisto.results.call_args[0][0]
    assert results["Contents"] == raw_response
    assert len(results["EntryContext"]["GitHub.CodeSearchResults(val.html_url && val.html_url == obj.html_url)"]) == 7
    assert "Repository Name" in results["HumanReadable"]


def test_list_branch_pull_requests_command(requests_mock):
    test_list_branch_pull_requests_command_response = load_test_data("./test_data/get-branch-pull-requests-response.json")
    requests_mock.get(
        "https://api.github.com/repos/demisto/content/pulls?head=demisto:Update-Docker-Image",
        json=test_list_branch_pull_requests_command_response["response"],
    )
    formatted_outputs = GitHubApiModule.list_branch_pull_requests(
        github_client(), branch_name="Update-Docker-Image", repository="content", organization="demisto"
    )
    assert formatted_outputs == test_list_branch_pull_requests_command_response["expected"]


def mock_http_request(method, url_suffix, params=None, data=None, headers=None, is_raw_response=False):
    if url_suffix == "/search/issues":
        return {"items": [{"repository_url": "", "limit": params.get("per_page")}]}
    elif url_suffix == "/orgs/demisto/teams/content/members" and params.get("page") == 1:
        return [{"login": "test1", "id": "12345"}]
    elif url_suffix == "/orgs/demisto/teams/content/members" and params.get("page") == 2:
        return []
    return None


SEARCH_CASES = [(200, 100), (40, 100)]

LIST_TEAM_MEMBERS_CASES = [(200, {"page": 1, "per_page": 100}), (40, {"page": 1, "per_page": 40})]

RETURN_ERROR_TARGET = "GitHubApiModule.return_error"


@pytest.mark.parametrize("params, expected_result", [({"credentials": {"password": "1234"}}, "Insert api token or private key")])
def test_missing_params(mocker, params, expected_result):
    """
    Given:
      - Case 1: credentials with no sshkey.
    When:
      - all the required parameters are missing.
    Then:
      - Ensure the exception message as expected.
      - Case 1: Should return "Insert api token or private key" error message.
    """

    mocker.patch.object(demisto, "params", return_value=params)
    return_error_mock = mocker.patch(RETURN_ERROR_TARGET)
    GitHubApiModule.run_github()
    assert return_error_mock.call_count == 1
    # call_args last call with a tuple of args list and kwargs
    err_msg = return_error_mock.call_args[0][0]
    assert expected_result in err_msg


@pytest.mark.parametrize("limit, expected_result", SEARCH_CASES)
def test_search_command(mocker, limit, expected_result):
    """
    Given:
        There are some issues to fetch from GitHub
    When:
        search_command is running
    Then:
        Assert that the limit <= 100
    """
    mocker.patch.object(demisto, "params", return_value=MOCK_PARAMS)
    mocker.patch.object(demisto, "args", return_value={"query": "Hello", "limit": limit})
    mocker.patch.object(GitHub.GitHubIntegrationClient, "http_request", side_effect=mock_http_request)
    mocker_output = mocker.patch("GitHubApiModule.return_outputs")
    from GitHubApiModule import search_command

    search_command(github_client())

    assert mocker_output.call_args.args[2].get("items")[0].get("limit") == expected_result


@pytest.mark.parametrize("maximum_users, expected_result1", LIST_TEAM_MEMBERS_CASES)
def test_list_team_members_command(mocker, maximum_users, expected_result1):
    """
    Given:
        when we want to list the team members and to limit the number of users to return
    When:
        list_team_members_command is running
    Then:
        Assert that the number of users in single page is compatible with the maximum_users number and with the github
        page size limit
    """
    mocker.patch.object(demisto, "params", return_value=MOCK_PARAMS)
    mocker.patch.object(
        demisto, "args", return_value={"organization": "demisto", "team_slug": "content", "maximum_users": maximum_users}
    )
    mock_list_members = mocker.patch.object(GitHub.GitHubIntegrationClient, "http_request", side_effect=mock_http_request)
    from GitHubApiModule import list_team_members_command

    list_team_members_command(github_client())

    url_suffix = "/orgs/demisto/teams/content/members"
    mock_list_members.call_args_list[0]("GET", url_suffix, expected_result1)


def test_get_issue_events_command(mocker):
    """
    Given:
        'issue_number': Issue number in GitHub.
    When:
        Wanting to retrieve events for given issue number.
    Then:
        Assert expected CommandResults object is returned.
    """
    client = github_client()
    client.issue_suffix = ""
    mock_response = load_test_data("test_data/search_issue_events_response.json")
    mocker.patch.object(GitHub.GitHubIntegrationClient, "http_request", return_value=mock_response)
    mocker_output = mocker.patch("GitHubApiModule.return_results")
    GitHub.get_issue_events_command(client)
    result: CommandResults = mocker_output.call_args[0][0]
    assert result.outputs == mock_response
    assert result.outputs_key_field == "id"
    assert result.outputs_prefix == "GitHub.IssueEvent"


PROJECTS_TEST = [
    {"number": 22, "Number": 22, "Columns": {}, "Issues": [], "ID": 11111111, "Name": "Project_1"},
    {"number": 23, "Number": 23, "Columns": {}, "Issues": [], "ID": 2222222, "Name": "Project_2"},
    {"number": 24, "Number": 24, "Columns": {}, "Issues": [], "ID": 3333333, "Name": "Project_2"},
]


def get_project_d(client, project=None):
    return project


def test_list_all_projects_command(mocker, requests_mock):
    """
    Given:
        'project_filter': Numbers of projects to filter.
    When:
        Running the list_all_projects_command function.
    Then:
        Assert that only the filtered projects are returned.
    """
    mocker.patch.object(demisto, "args", return_value={"project_filter": "22,24"})
    requests_mock.get(f"{REGULAR_BASE_URL}/projects?per_page=100", json=PROJECTS_TEST)
    mocker.patch("GitHubApiModule.get_project_details", side_effect=get_project_d)
    mocker_output = mocker.patch("GitHubApiModule.return_results")

    client = github_client()
    client.project_suffix = "/projects"

    GitHubApiModule.list_all_projects_command(client)
    result: CommandResults = mocker_output.call_args[0][0]

    assert len(result.outputs) == 2
    assert result.outputs[0]["Number"] == 22
    assert result.outputs[1]["Number"] == 24


def test_add_issue_to_project_board_command(mocker, requests_mock):
    """
    Given:
        'issue_unique_id': The issue ID to add.
        'column_id': The column ID to add to.
    When:
        Running the add_issue_to_project_board_command function.
    Then:
        The card is posted with the projects preview media type and a success message is returned.
    """
    mocker.patch.object(demisto, "args", return_value={"column_id": "column_id", "issue_unique_id": "11111"})
    mock_req = requests_mock.post(f"{REGULAR_BASE_URL}/projects/columns/column_id/cards", json={})
    mocker_results = mocker.patch("GitHubApiModule.return_results")

    GitHubApiModule.add_issue_to_project_board_command(github_client())

    assert mocker_results.call_args[0][0] == "The issue was successfully added to column ID column_id."
    assert mock_req.last_request.json() == {"content_id": 11111, "content_type": "Issue"}
    assert mock_req.last_request.headers["Accept"] == GitHub.PROJECTS_PREVIEW
    assert mock_req.last_request.headers["Authorization"] == "Bearer token"


def test_add_issue_to_project_board_command_error(mocker, requests_mock):
    """
    Given:
        A column that does not exist.
    When:
        Running the add_issue_to_project_board_command function.
    Then:
        The error names the issue and column and includes GitHub's message.
    """
    mocker.patch.object(demisto, "args", return_value={"column_id": "column_id", "issue_unique_id": "11111"})
    requests_mock.post(
        f"{REGULAR_BASE_URL}/projects/columns/column_id/cards", status_code=404, json={"message": "Column not found."}
    )

    with pytest.raises(
        DemistoException, match="Failed to add the issue with ID 11111 to column with ID column_id: .*Column not found."
    ):
        GitHubApiModule.add_issue_to_project_board_command(github_client())


def test_get_path_data_command(requests_mock, mocker):
    """
    Given:
    - Demisto args

    When:
    - Calling 'GitHub-get-path-data' command.

    Then:
    - Ensure expected CommandResults object is returned.

    """
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "branch_name": "Update-Docker-Image",
            "repository": "content",
            "organization": "demisto",
            "relative_path": "Packs/BitcoinAbuse/pack_metadata.json",
        },
    )
    test_get_file_data_command_response = load_test_data("./test_data/get_path_data_response.json")
    mock_req = requests_mock.get(
        "https://api.github.com/repos/demisto/content/contents/Packs/BitcoinAbuse/pack_metadata.json?ref=Update-Docker-Image",
        json=test_get_file_data_command_response["response"],
    )
    mocker_results = mocker.patch("GitHubApiModule.return_results")
    GitHubApiModule.get_path_data(github_client())

    # per-call headers are added to the client's headers, so the token is still sent
    assert mock_req.last_request.headers["Accept"] == "application/vnd.github.VERSION.object"
    assert mock_req.last_request.headers["Authorization"] == "Bearer token"

    command_results: CommandResults = mocker_results.call_args[0][0]
    assert command_results.outputs_prefix == "GitHub.PathData"
    assert command_results.outputs_key_field == "url"
    assert command_results.raw_response == test_get_file_data_command_response["response"]
    assert command_results.outputs == test_get_file_data_command_response["expected"]


def test_releases_list_command(requests_mock, mocker):
    """
    Given:
    - Demisto args

    When:
    - Calling 'GitHub-releases_list' command.

    Then:
    - Ensure expected CommandResults object is returned.

    """
    mocker.patch.object(demisto, "args", return_value={"repository": "demisto-sdk", "organization": "demisto", "limit": 2})
    test_releases_list_command_data = load_test_data("./test_data/releases_get_response.json")
    requests_mock.get(
        f"{REGULAR_BASE_URL}/repos/demisto/demisto-sdk/releases?per_page=100&page=1",
        json=test_releases_list_command_data["response"],
    )
    mocker_results = mocker.patch("GitHubApiModule.return_results")
    GitHubApiModule.github_releases_list_command(github_client())

    command_results: CommandResults = mocker_results.call_args[0][0]
    assert command_results.outputs_prefix == "GitHub.Release"
    assert command_results.outputs_key_field == "id"
    assert command_results.outputs == test_releases_list_command_data["expected"]


def test_get_branch(requests_mock, mocker):
    """
    Given:
        A branch name that does not have an author or parents
    When:
        Running the get_branch_command function.
    Then:
        Assert that the flow succeeded and that the output is as expected
    """
    mocker.patch.object(demisto, "args", return_value={"branch_name": "my-branch"})
    raw_response = load_test_data("./test_data/get_branch_response.json")
    requests_mock.get(f"{REGULAR_BASE_URL}/repos/user/repo/branches/my-branch", json=raw_response)
    mocker_results = mocker.patch("GitHubApiModule.return_outputs")

    GitHubApiModule.get_branch_command(github_client(user="user", repository="repo"))
    return_outputs_res: CommandResults = mocker_results.call_args.kwargs.get("outputs")
    assert return_outputs_res == {
        "GitHub.Branch(val.Name === obj.Name && val.CommitSHA === obj.CommitSHA)": {
            "Name": "my_branch",
            "CommitSHA": "dsfsdf",
            "CommitNodeID": "45678=",
            "CommitAuthorID": None,
            "CommitAuthorLogin": None,
            "CommitParentSHA": ["dfg", "srdtfy"],
            "Protected": False,
        }
    }


@pytest.mark.parametrize(
    "mock_params, expected_url",
    [
        ({"url": "example.com", "token": "testtoken"}, "example.com"),
        ({"token": "testtoken"}, "https://api.github.com"),
    ],
)
def test_url_parameter_value(mocker, mock_params, expected_url):
    mocker.patch.object(demisto, "params", return_value=mock_params)
    mocker.patch.object(demisto, "command", return_value="test-module")
    command = mocker.MagicMock()
    mocker.patch.dict(GitHub.COMMANDS, {"test-module": command})

    GitHubApiModule.run_github()

    assert command.call_args[0][0]._base_url == expected_url


def test_list_issue_comments_no_since(mocker):
    """
    Given:
        A call to list_issue_comments
    When:
        No since date was provided
    Then:
        The url_suffix argument provided to the http request should not include a since parameter
    """
    patched_request = mocker.patch.object(GitHub.GitHubIntegrationClient, "http_request")
    client = github_client()
    client.issue_suffix = "test"
    issue_number = 1234
    since_date = None
    GitHubApiModule.list_issue_comments(client, issue_number, since_date)
    request_args = patched_request.call_args
    assert "since" not in request_args.kwargs["url_suffix"]


def test_list_issue_comments_since(mocker):
    """
    Given:
        A call to list_issue_comments
    When:
        since date was provided
    Then:
        The url_suffix argument provided to the http request should include a since parameter
    """
    patched_request = mocker.patch.object(GitHub.GitHubIntegrationClient, "http_request")
    client = github_client()
    client.issue_suffix = "test"
    issue_number = 1234
    since_date = "2022-10-01"
    GitHubApiModule.list_issue_comments(client, issue_number, since_date)
    request_args = patched_request.call_args
    assert "since" in request_args.kwargs["params"]


@pytest.mark.parametrize(
    "args, response_content, expected_result",
    [
        (
            {"assignee": "user1", "pull_request_number": "1"},
            b'{"message": "success"}',
            "The following users were assigned successfully to PR #1: \n['user1']",
        ),
        (
            {"assignee": "user1, user2", "pull_request_number": "1"},
            b'{"message": "success"}',
            "The following users were assigned successfully to PR #1: \n['user1', 'user2']",
        ),
        (
            {"assignee": "user3", "pull_request_number": "1"},
            b'{"message": "success"}',
            "\nThe following users were not assigned to #1: \n['user3'] \nVerify that the users exist and that you have the "
            "right permissions.",
        ),
    ],
)
def test_assignee(mocker, args, response_content, expected_result):
    """
    Given:
      - Case 1: one valid user to be assigned to PR
      - Case 2: two valid users to be assigned to a PR
      - Case 3: invalid user to be assigned to a PR
    When:
      - Calling the 'github_add_assignee_command' funciton
    Then:
      - Ensure the correct behaviour
      - Case 1: Should return Success for one provided user
      - Case 2: Should return Success for two provided users
      - Case 3: Should return that assignment failed for provided user
    """
    mocker.patch.object(demisto, "args", return_value=args)
    mocker.patch.object(
        GitHub.GitHubIntegrationClient, "http_request", return_value={"assignees": [{"login": "user1"}, {"login": "user2"}]}
    )
    mocker_results = mocker.patch("GitHubApiModule.return_results")
    GitHub.github_add_assignee_command(github_client(user="user", repository="repo"))
    mocker_results.assert_called_once()
    assert mocker_results.call_args_list[0].args[0].readable_output == expected_result


def test_github_trigger_workflow(mocker):
    """
    Given:
      - A workflow name and the API returns 204 No Content.
    When:
      - Calling the 'github_trigger_workflow_command' function
    Then:
      - Ensure a plain success message is returned.
    """
    client = github_client(base_url="https://github.com", token="123456")
    mock_args = {
        "owner": "demisto",
        "repository": "test",
        "workflow": "nightly.yml",
        "inputs": '{"release_changes": "* Fixed an issue.\n* Added a feature."}',
    }
    mocker.patch.object(demisto, "args", return_value=mock_args)
    mocker_results = mocker.patch("GitHubApiModule.return_results")

    with requests_mock.Mocker() as m:
        mock_req = m.post("https://github.com/repos/demisto/test/actions/workflows/nightly.yml/dispatches", status_code=204)
        GitHub.github_trigger_workflow_command(client)

    # the token comes from the client now that commands no longer build their own Authorization header
    assert mock_req.last_request.headers["Authorization"] == "Bearer 123456"
    assert mock_req.last_request.headers["Accept"] == "application/vnd.github.v3+json"
    assert "X-GitHub-Api-Version" not in mock_req.last_request.headers
    mocker_results.assert_called_once()
    assert mocker_results.call_args[0][0].readable_output == "Workflow triggered successfully."


def test_github_trigger_workflow_with_run_details(mocker):
    """
    Given:
      - A workflow name and the API returns 200 with a JSON body.
    When:
      - Calling the 'github_trigger_workflow_command' function
    Then:
      - Ensure the workflow run details are returned in the CommandResults outputs.
    """
    client = github_client(base_url="https://github.com", token="123456")
    mock_args = {
        "owner": "demisto",
        "repository": "test",
        "workflow": "nightly.yml",
        "inputs": "{}",
    }
    mocker.patch.object(demisto, "args", return_value=mock_args)
    mocker_results = mocker.patch("GitHubApiModule.return_results")
    json_response = {"workflow_run_id": 9876, "run_url": "https://api.github.com/repos/demisto/test/actions/runs/9876"}

    with requests_mock.Mocker() as m:
        m.post(
            "https://github.com/repos/demisto/test/actions/workflows/nightly.yml/dispatches",
            status_code=200,
            json=json_response,
        )
        GitHub.github_trigger_workflow_command(client)

    mocker_results.assert_called_once()
    result: CommandResults = mocker_results.call_args[0][0]
    assert result.outputs_prefix == "GitHub.WorkflowRun"
    assert result.outputs["ID"] == 9876


def test_github_get_workflow_run(mocker):
    """
    Given:
      - A workflow run ID.
    When:
      - Calling the 'github_get_workflow_run_command' function
    Then:
      - Ensure the correct workflow run details are returned.
    """
    client = github_client(base_url="https://github.com", user="demisto", repository="test", token="123456")
    mock_args = {"owner": "demisto", "repository": "test", "run_id": "1212121"}
    mocker.patch.object(demisto, "args", return_value=mock_args)
    mocker_results = mocker.patch("GitHubApiModule.return_results")
    json_response = load_test_data("test_data/get_workflow_run_response.json")

    with requests_mock.Mocker() as m:
        m.get("https://github.com/repos/demisto/test/actions/runs/1212121", json=json_response)
        GitHub.github_get_workflow_run_command(client)

    mocker_results.assert_called_once()
    result: CommandResults = mocker_results.call_args[0][0]
    assert result.outputs_prefix == "GitHub.WorkflowRun"
    assert result.outputs["ID"] == 1212121
    assert result.outputs["Status"] == "completed"
    assert result.outputs["Conclusion"] == "success"
    assert result.outputs["Event"] == "workflow_dispatch"
    assert result.outputs["HeadBranch"] == "master"


def test_github_cancel_workflow(mocker):
    """
    Given:
      - A workflow ID.
    When:
      - Calling the 'github_cancel_workflow' function
    Then:
      - Ensure workflow canceled successfully.
    """
    client = github_client(base_url="https://github.com", token="123456")
    mock_args = {"owner": "demisto", "repository": "test", "workflow_id": "1234"}
    mocker.patch.object(demisto, "args", return_value=mock_args)
    mocker_results = mocker.patch("GitHubApiModule.return_results")

    with requests_mock.Mocker() as m:
        m.post("https://github.com/repos/demisto/test/actions/runs/1234/cancel", status_code=202)
        GitHub.github_cancel_workflow_command(client)

    mocker_results.assert_called_once()
    assert mocker_results.call_args[0][0].readable_output == "Workflow canceled successfully."


def test_github_list_workflow(mocker):
    """
    Given:
      - A workflow name.
    When:
      - Calling the 'github_list_workflows_command' function
    Then:
      - Ensure the correctness of the response.
    """
    client = github_client(base_url="https://github.com", user="demisto", repository="master", token="123456")
    mocker.patch.object(demisto, "args", return_value={"workflow": "nightly.yml", "limit": 1})
    mocker_results = mocker.patch("GitHubApiModule.return_results")
    json_response = load_test_data("test_data/list_workflow.json")

    with requests_mock.Mocker() as m:
        m.get("/repos/demisto/master/actions/workflows/nightly.yml/runs?per_page=1", json=json_response)
        GitHub.github_list_workflows_command(client)

    mocker_results.assert_called_once()
    assert mocker_results.call_args[0][0].outputs[0]["head_branch"] == "master"


def test_http_request():
    """
    Given:
      - A body of a post request
    When:
      - Calling the 'http_request' function
    Then:
      - Ensure the correctness of the request body.
    """

    client = github_client()

    # Test HTTP request with data equal to 'dictionary'
    with requests_mock.Mocker() as m:
        mock_req = m.post(f"{REGULAR_BASE_URL}/test", json={})
        response = client.http_request("POST", "/test", data={"test_key": "test_value"})
    assert response == {}
    assert mock_req.last_request.text == '{"test_key": "test_value"}'

    # Test HTTP request with data equal to empty 'dictionary'
    with requests_mock.Mocker() as m:
        mock_req = m.post(f"{REGULAR_BASE_URL}/test", json={})
        response = client.http_request("POST", "/test", data={})
    assert response == {}
    assert not mock_req.last_request.text

    # Test HTTP request with data equal to 'null'
    with requests_mock.Mocker() as m:
        mock_req = m.post(f"{REGULAR_BASE_URL}/test", json={})
        response = client.http_request("POST", "/test", data="null")
    assert response == {}
    assert mock_req.last_request.text == '"null"'

    # Test HTTP request with data equal to 'None'
    with requests_mock.Mocker() as m:
        mock_req = m.post(f"{REGULAR_BASE_URL}/test", json={})
        response = client.http_request("POST", "/test", data=None)
    assert response == {}
    assert not mock_req.last_request.text


@pytest.mark.parametrize(
    "response_json, expected_error_message",
    [
        pytest.param(
            {"message": "Validation Failed", "errors": ["Custom string error"]},
            "Error: Custom string error. Validation Failed",
            id="errors_is_a_list_of_strings",
        ),
        pytest.param(
            {"message": "Validation Failed", "errors": "Custom string error"},
            "Error in API call to the GitHub Integration [422] - Unprocessable Entity. Validation Failed",
            id="errors_is_a_string",
        ),
        pytest.param(
            {"message": "Validation Failed", "errors": []},
            "Error in API call to the GitHub Integration [422] - Unprocessable Entity. Validation Failed",
            id="errors_is_an_empty_list",
        ),
        pytest.param(
            {"message": "Validation Failed", "errors": [{"code": "unrecognized_code", "field": "title"}]},
            "Error in API call to the GitHub Integration [422] - Unprocessable Entity. Validation Failed",
            id="errors_is_a_list_of_dicts_with_an_unrecognized_code",
        ),
        pytest.param(
            {
                "message": "Validation Failed",
                "errors": [{"code": "missing_field", "field": "title"}],
                "documentation_url": "https://docs.github.com",
            },
            'Error: the field: "title" requires a value. Validation Failed see: https://docs.github.com',
            id="errors_is_a_list_of_dicts_with_a_missing_field_code",
        ),
        pytest.param(
            {"message": "Validation Failed", "errors": [{"code": "invalid", "field": "q", "message": "invalid query"}]},
            "Error: invalid query - invalid query. Validation Failed",
            id="errors_is_a_list_of_dicts_with_an_invalid_query_code",
        ),
        pytest.param(
            {"message": "Validation Failed", "errors": [{"code": "missing", "resource": "Issue"}]},
            "Error: Issue does not exist. Validation Failed",
            id="errors_is_a_list_of_dicts_with_a_missing_resource_code",
        ),
    ],
)
def test_http_request_error_handling(response_json, expected_error_message):
    """
    Given:
      - An error response (status code >= 400) from the GitHub API, where the 'errors' field is either
        a list of strings, a plain string, an empty list, or a list of error objects.
    When:
      - Calling the 'http_request' function.
    Then:
      - Ensure a DemistoException with the expected message is raised, and that non-dict 'errors' values
        do not raise an AttributeError (calling '.get()' on a str).
    """
    client = github_client()

    with (
        requests_mock.Mocker() as m,
        pytest.raises(DemistoException) as exception_info,
    ):
        m.get(f"{REGULAR_BASE_URL}/test", json=response_json, status_code=422, reason="Unprocessable Entity")
        client.http_request("GET", "/test")

    assert str(exception_info.value) == expected_error_message


def test_http_request_error_handling_non_json_response():
    """
    Given:
      - An error response (status code >= 400) from the GitHub API with a body that is not valid JSON.
    When:
      - Calling the 'http_request' function.
    Then:
      - Ensure a DemistoException with the generic error message is raised.
    """
    client = github_client()

    with (
        requests_mock.Mocker() as m,
        pytest.raises(DemistoException) as exception_info,
    ):
        m.get(f"{REGULAR_BASE_URL}/test", text="<html>Bad Gateway</html>", status_code=502, reason="Bad Gateway")
        client.http_request("GET", "/test")

    assert str(exception_info.value) == "Error in API call to GitHub Integration [502] - Bad Gateway"


def test_github_revoke_credentials_success(mocker):
    """
    Given:
      - A list of valid GitHub credential tokens.
    When:
      - Calling the 'github_revoke_credentials_command' function.
    Then:
      - Ensure the revocation request succeeds with a 202 status code.
      - Ensure the Authorization header is NOT sent.
    """
    client = github_client(token="should_not_be_sent")

    mock_args = {"credentials": "ghp_abc123,github_pat_xyz456"}
    mocker.patch.object(demisto, "args", return_value=mock_args)
    mocker_results = mocker.patch("GitHubApiModule.return_results")

    with requests_mock.Mocker() as m:
        mock_req = m.post(f"{REGULAR_BASE_URL}/credentials/revoke", status_code=202)
        GitHub.github_revoke_credentials_command(client)

    mocker_results.assert_called_once()
    assert mocker_results.call_args[0][0].readable_output == "Successfully submitted 2 credential(s) for revocation."
    assert "Authorization" not in mock_req.last_request.headers
    assert mock_req.last_request.headers["Accept"] == "application/vnd.github+json"
    body = json.loads(mock_req.last_request.text)
    assert body == {"credentials": ["ghp_abc123", "github_pat_xyz456"]}


def test_github_revoke_credentials_invalid_prefix(mocker):
    """
    Given:
      - A credential with an unsupported prefix.
    When:
      - Calling the 'github_revoke_credentials_command' function.
    Then:
      - Ensure a DemistoException is raised with an appropriate message.
    """
    mock_args = {"credentials": "ghp_valid,invalid_token_abc"}
    mocker.patch.object(demisto, "args", return_value=mock_args)

    with pytest.raises(DemistoException, match="invalid prefixes"):
        GitHub.github_revoke_credentials_command(github_client())


def test_github_revoke_credentials_empty(mocker):
    """
    Given:
      - An empty credentials argument.
    When:
      - Calling the 'github_revoke_credentials_command' function.
    Then:
      - Ensure a DemistoException is raised indicating credentials are required.
    """
    mock_args = {"credentials": ""}
    mocker.patch.object(demisto, "args", return_value=mock_args)

    with pytest.raises(DemistoException, match="'credentials' argument is required"):
        GitHub.github_revoke_credentials_command(github_client())


def test_github_revoke_credentials_too_many(mocker):
    """
    Given:
      - More than 1000 credentials.
    When:
      - Calling the 'github_revoke_credentials_command' function.
    Then:
      - Ensure a DemistoException is raised about the 1000 token limit.
    """
    tokens = [f"ghp_token{i}" for i in range(1001)]
    mock_args = {"credentials": ",".join(tokens)}
    mocker.patch.object(demisto, "args", return_value=mock_args)

    with pytest.raises(DemistoException, match="maximum of 1000 credentials"):
        GitHub.github_revoke_credentials_command(github_client())


def test_list_organization_repositories_command(requests_mock, mocker):
    """
    Given:
        Organization name and default args.
    When:
        Calling github-list-organization-repositories.
    Then:
        Ensure expected CommandResults are returned with GitHub.Repository prefix.
    """
    mocker.patch.object(demisto, "args", return_value={"organization": "my-org"})
    test_data = load_test_data("./test_data/list_org_repos_response.json")
    requests_mock.get(
        f"{REGULAR_BASE_URL}/orgs/my-org/repos",
        json=test_data,
    )
    mocker_results = mocker.patch("GitHubApiModule.return_results")
    GitHubApiModule.github_list_organization_repositories_command(github_client(user="test", repository="hello-world"))

    command_results: CommandResults = mocker_results.call_args[0][0]
    assert command_results.outputs_prefix == "GitHub.Repository"
    assert command_results.outputs_key_field == "id"
    assert len(command_results.outputs) == 2
    assert command_results.outputs[0]["name"] == "repo-alpha"


def test_list_actions_caches_command(requests_mock, mocker):
    """
    Given:
        Owner, repository, and default args.
    When:
        Calling github-list-actions-caches.
    Then:
        Ensure expected CommandResults are returned with GitHub.ActionsCache prefix.
    """
    mocker.patch.object(demisto, "args", return_value={"owner": "my-org", "repository": "my-repo"})
    test_data = load_test_data("./test_data/list_actions_caches_response.json")
    requests_mock.get(
        f"{REGULAR_BASE_URL}/repos/my-org/my-repo/actions/caches",
        json=test_data,
    )
    mocker_results = mocker.patch("GitHubApiModule.return_results")
    GitHubApiModule.github_list_actions_caches_command(github_client(user="test", repository="hello-world"))

    command_results: CommandResults = mocker_results.call_args[0][0]
    assert command_results.outputs_prefix == "GitHub.ActionsCache"
    assert command_results.outputs_key_field == "id"
    assert len(command_results.outputs) == 2
    assert command_results.outputs[0]["key"] == "npm-cache-linux-abc123"


def test_delete_actions_cache_command(requests_mock, mocker):
    """
    Given:
        Owner, repository, and cache_id.
    When:
        Calling github-delete-actions-cache.
    Then:
        Ensure DELETE request is sent and success message is returned.
    """
    mocker.patch.object(demisto, "args", return_value={"owner": "my-org", "repository": "my-repo", "cache_id": "501"})
    requests_mock.delete(
        f"{REGULAR_BASE_URL}/repos/my-org/my-repo/actions/caches/501",
        status_code=204,
    )
    mocker_results = mocker.patch("GitHubApiModule.return_results")
    GitHubApiModule.github_delete_actions_cache_command(github_client(user="test", repository="hello-world"))

    result = mocker_results.call_args[0][0]
    assert "501" in result
    assert "deleted successfully" in result


def test_list_actions_artifacts_command(requests_mock, mocker):
    """
    Given:
        Owner, repository, and default args.
    When:
        Calling github-list-actions-artifacts.
    Then:
        Ensure expected CommandResults are returned with GitHub.ActionsArtifact prefix.
    """
    mocker.patch.object(demisto, "args", return_value={"owner": "my-org", "repository": "my-repo"})
    test_data = load_test_data("./test_data/list_actions_artifacts_response.json")
    requests_mock.get(
        f"{REGULAR_BASE_URL}/repos/my-org/my-repo/actions/artifacts",
        json=test_data,
    )
    mocker_results = mocker.patch("GitHubApiModule.return_results")
    GitHubApiModule.github_list_actions_artifacts_command(github_client(user="test", repository="hello-world"))

    command_results: CommandResults = mocker_results.call_args[0][0]
    assert command_results.outputs_prefix == "GitHub.ActionsArtifact"
    assert command_results.outputs_key_field == "id"
    assert len(command_results.outputs) == 2
    assert command_results.outputs[0]["name"] == "build-output"


def test_delete_actions_artifact_command(requests_mock, mocker):
    """
    Given:
        Owner, repository, and artifact_id.
    When:
        Calling github-delete-actions-artifact.
    Then:
        Ensure DELETE request is sent and success message is returned.
    """
    mocker.patch.object(demisto, "args", return_value={"owner": "my-org", "repository": "my-repo", "artifact_id": "801"})
    requests_mock.delete(
        f"{REGULAR_BASE_URL}/repos/my-org/my-repo/actions/artifacts/801",
        status_code=204,
    )
    mocker_results = mocker.patch("GitHubApiModule.return_results")
    GitHubApiModule.github_delete_actions_artifact_command(github_client(user="test", repository="hello-world"))

    result = mocker_results.call_args[0][0]
    assert "801" in result
    assert "deleted successfully" in result


@pytest.mark.parametrize(
    "use_ucp, params, expected_header",
    [
        (True, {"user": "owner", "repository": "repo"}, None),
        (False, {"user": "owner", "repository": "repo", "api_token": {"password": "legacy-token"}}, "Bearer legacy-token"),
    ],
)
def test_main_auth_source(mocker, use_ucp, params, expected_header):
    """
    Given: the integration runs under the Unified Connector Platform or with a legacy API token
    When: run_github builds the client
    Then: under UCP no token is fixed on the client (BaseClient injects the brokered one per request),
          otherwise the API Token parameter is sent as a Bearer token
    """
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(GitHub, "should_use_ucp_auth", return_value=use_ucp)
    command = mocker.MagicMock()
    mocker.patch.dict(GitHub.COMMANDS, {"test-module": command})

    GitHub.run_github()

    client = command.call_args[0][0]
    assert client._headers.get("Authorization") == expected_header
    assert (client.user, client.repository, client.issue_suffix) == ("owner", "repo", "/repos/owner/repo/issues")


def test_ucp_token_is_injected_per_request(mocker, requests_mock):
    """
    Given: the integration runs under the Unified Connector Platform and the brokered token changes between requests
           (a GitHub App installation token that was refreshed)
    When: two requests are sent with the same client
    Then: each request carries the token current at the time it is sent
    """
    mocker.patch.object(GitHub, "should_use_ucp_auth", return_value=True)
    mocker.patch("CommonServerPython.should_use_ucp_auth", return_value=True)
    tokens = iter(["ghs_first", "ghs_refreshed"])

    def inject(self, ctx):
        ctx.headers["Authorization"] = f"Bearer {next(tokens)}"
        return "method-id"

    mocker.patch.object(GitHub.GitHubIntegrationClient, "_inject_ucp_credentials", inject)
    mock_req = requests_mock.get(f"{REGULAR_BASE_URL}/test", json={})
    client = github_client(token=None)

    client.http_request("GET", "/test")
    client.http_request("GET", "/test")

    assert [r.headers["Authorization"] for r in mock_req.request_history] == ["Bearer ghs_first", "Bearer ghs_refreshed"]


def test_unauthenticated_request_skips_ucp_credentials(mocker, requests_mock):
    """
    Given: the integration runs under the Unified Connector Platform
    When: an unauthenticated request (credential revocation) is followed by a regular one
    Then: only the regular request gets the brokered credentials, so skipping is scoped to the one request
    """
    mocker.patch.object(GitHub, "should_use_ucp_auth", return_value=True)
    mocker.patch("CommonServerPython.should_use_ucp_auth", return_value=True)
    inject = mocker.patch.object(GitHub.GitHubIntegrationClient, "_inject_ucp_credentials", return_value="method-id")
    requests_mock.post(f"{REGULAR_BASE_URL}/credentials/revoke", status_code=202)
    requests_mock.get(f"{REGULAR_BASE_URL}/test", json={})
    client = github_client(token=None)

    client.http_request("POST", "/credentials/revoke", data={"credentials": ["ghp_x"]}, authenticated=False)
    assert inject.call_count == 0

    client.http_request("GET", "/test")
    assert inject.call_count == 1


def test_legacy_github_app_token(mocker):
    """
    Given: an instance configured with a GitHub App private key, App ID and installation ID, and no API token
    When: run_github builds the client
    Then: the installation token is requested (honoring the certificate setting) and sent as the Bearer token
    """
    params = {
        "url": "https://ghes.example.com/api/v3",
        "credentials": {"credentials": {"sshkey": "-----BEGIN RSA PRIVATE KEY-----"}},
        "integration_id": "123",
        "installation_id": "456",
        "insecure": True,
    }
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(GitHub, "should_use_ucp_auth", return_value=False)
    mocker.patch.object(GitHub, "create_jwt", return_value="app-jwt")
    get_token = mocker.patch.object(GitHub, "get_installation_access_token", return_value="ghs_installation")
    command = mocker.MagicMock()
    mocker.patch.dict(GitHub.COMMANDS, {"test-module": command})

    GitHub.run_github()

    get_token.assert_called_once_with("https://ghes.example.com/api/v3", "456", "app-jwt", False)
    assert command.call_args[0][0]._headers["Authorization"] == "Bearer ghs_installation"


@pytest.mark.parametrize("missing", ["integration_id", "installation_id"])
def test_legacy_github_app_token_missing_ids(mocker, missing):
    """
    Given: a GitHub App private key without the integration ID or the installation ID
    When: run_github builds the client
    Then: a clear error is returned instead of calling GitHub with an incomplete URL
    """
    params = {"credentials": {"credentials": {"sshkey": "key"}}, "integration_id": "123", "installation_id": "456"}
    del params[missing]
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(GitHub, "should_use_ucp_auth", return_value=False)
    get_token = mocker.patch.object(GitHub, "get_installation_access_token")
    return_error_mock = mocker.patch(RETURN_ERROR_TARGET)

    GitHub.run_github()

    get_token.assert_not_called()
    assert "requires the GitHub app integration ID and installation ID" in return_error_mock.call_args[0][0]


# ---------- GitHubIAM ----------

BASE_MOCK_URL = "https://test.com"
MOCK_ORG = "test123"


def mock_client():
    client = GitHubApiModule.GitHubIAMClient(base_url=BASE_MOCK_URL, org=MOCK_ORG, token="token", verify=False)
    return client


create_inp_schme = {"familyName": "J13", "givenName": "MJ", "userName": "TestID@networks.com", "emails": "TestID@networks.com"}

demisto.callingContext = {"context": {"IntegrationInstance": "Test", "IntegrationBrand": "Test"}}

GITHUB_CREATE_USER_OUTPUT = {
    "emails": [{"value": "TestID@networks.com", "type": "work", "primary": True}],
    "roles": [],
    "userName": "TestID@networks.com",
    "name": {"givenName": "MJ", "familyName": "J13"},
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    "id": "12345",
    "active": True,
    "meta": {
        "resourceType": "User",
        "created": "2020-11-23T09:26:31.000-08:00",
        "lastModified": "2020-11-23T09:26:31.000-08:00",
        "location": "https://api.github.com/scim/v2/abc",
    },
}

GITHUB_UPDATE_USER_OUTPUT = {
    "schemas": ["urn:ietf:paramsListResponse"],
    "totalResults": 1,
    "itemsPerPage": 1,
    "startIndex": 1,
    "Resources": [
        {
            "emails": [{"value": "TestID@networks.com", "type": "work", "primary": True}],
            "roles": [],
            "name": {"familyName": "J13", "givenName": "MJ"},
            "userName": "TestID@networks.com",
            "schemas": ["urn:ietf:User"],
            "id": "12345",
            "active": True,
            "meta": {
                "resourceType": "User",
                "created": "2020-11-23T09:26:31.000-08:00",
                "lastModified": "2020-11-23T09:26:31.000-08:00",
                "location": "//l",
            },
        }
    ],
}


def get_outputs_from_user_profile(user_profile):
    entry_context = user_profile.to_entry()
    outputs = entry_context.get("Contents")

    return outputs


def test_create_user_command(mocker):
    args = {"user-profile": {"emails": "mock@mock.com"}}
    client = mock_client()

    mocker.patch.object(client, "create_user", return_value=GITHUB_CREATE_USER_OUTPUT)
    mocker.patch.object(client, "get_user", return_value={"totalResults": 0})

    iam_user_profile = GitHubApiModule.create_user_command(client, args, "mapper_out", True, True)
    outputs = get_outputs_from_user_profile(iam_user_profile)

    assert outputs.get("action") == IAMActions.CREATE_USER
    assert outputs.get("success") is True
    assert outputs.get("active") is True
    assert outputs.get("id") == "12345"
    assert outputs.get("username") == "TestID@networks.com"


def test_get_user_command__existing_user(mocker):
    client = mock_client()
    args = {"user-profile": {"emails": "mock@mock.com"}}

    mocker.patch.object(client, "get_user", return_value=GITHUB_UPDATE_USER_OUTPUT)
    mocker.patch.object(GitHubApiModule.IAMUserProfile, "update_with_app_data", return_value={})

    iam_user_profile = GitHubApiModule.get_user_command(client, args, "mapper_in", "mapper_out")
    outputs = get_outputs_from_user_profile(iam_user_profile)

    assert outputs.get("action") == IAMActions.GET_USER
    assert outputs.get("success") is True
    assert outputs.get("active") is True
    assert outputs.get("id") == "12345"
    assert outputs.get("username") == "TestID@networks.com"


@pytest.mark.parametrize(
    "args, mock_url",
    [
        (
            {"user-profile": {"emails": "mock@mock.com"}},
            f'{BASE_MOCK_URL}/scim/v2/organizations/{MOCK_ORG}/Users?filter=emails eq "mock@mock.com"',
        ),
        (
            {"user-profile": {"userName": "TestID@networks.com", "emails": "mock@mock.com"}},
            f'{BASE_MOCK_URL}/scim/v2/organizations/{MOCK_ORG}/Users?filter=userName eq "TestID@networks.com"',
        ),
        (
            {"user-profile": {"id": 12345, "userName": "TestID@networks.com", "emails": "mock@mock.com"}},
            f'{BASE_MOCK_URL}/scim/v2/organizations/{MOCK_ORG}/Users?filter=id eq "12345"',
        ),
    ],
)
def test_get_user_command_by_order(mocker, args, mock_url, requests_mock):
    """
    Given:
    - Cortex XSOAR arguments.

    When:
    - Executing get-user command.
    Cases:
    case a: User profile has email data.
    case b: User profile has email and username data.
    case c: User profile has email, username and id data.

    Then:
    - Ensure expected data is returned, and expected mocked URL is called.
    """
    client = mock_client()
    requests_mock.get(mock_url, json=GITHUB_UPDATE_USER_OUTPUT)
    mocker.patch.object(GitHubApiModule.IAMUserProfile, "update_with_app_data", return_value={})

    iam_user_profile = GitHubApiModule.get_user_command(client, args, "mapper_in", "mapper_out")
    outputs = get_outputs_from_user_profile(iam_user_profile)

    assert outputs.get("action") == IAMActions.GET_USER
    assert outputs.get("success") is True
    assert outputs.get("active") is True
    assert outputs.get("id") == "12345"
    assert outputs.get("username") == "TestID@networks.com"


def test_get_user_command__non_existing_user(mocker):
    client = mock_client()
    args = {"user-profile": {"emails": "mock@mock.com"}}

    mocker.patch.object(client, "get_user", return_value={})

    iam_user_profile = GitHubApiModule.get_user_command(client, args, "mapper_in", "mapper_out")
    outputs = get_outputs_from_user_profile(iam_user_profile)

    assert outputs.get("action") == IAMActions.GET_USER
    assert outputs.get("success") is False
    assert outputs.get("errorCode") == IAMErrors.USER_DOES_NOT_EXIST[0]
    assert outputs.get("errorMessage") == IAMErrors.USER_DOES_NOT_EXIST[1]


def test_get_user_command__bad_response(mocker):
    client = mock_client()
    args = {"user-profile": {"emails": "mock@mock.com"}}

    bad_response = Response()
    bad_response.status_code = 500
    bad_response._content = b'{"errorCode": "mock_error_code", "errorSummary": "mock_error_summary", "message": "Not Found"}'

    mocker.patch.object(Session, "request", return_value=bad_response)

    iam_user_profile = GitHubApiModule.get_user_command(client, args, "mapper_in", "mapper_out")
    outputs = get_outputs_from_user_profile(iam_user_profile)

    assert outputs.get("action") == IAMActions.GET_USER
    assert outputs.get("success") is False
    assert outputs.get("errorCode") == 500
    assert outputs.get("errorMessage") == "Not Found"


def test_create_user_command__user_already_exists(mocker):
    client = mock_client()
    args = {"user-profile": {"emails": "mock@mock.com"}}

    mocker.patch.object(client, "get_user", return_value=GITHUB_UPDATE_USER_OUTPUT)
    mocker.patch.object(client, "update_user", return_value=GITHUB_UPDATE_USER_OUTPUT)

    iam_user_profile = GitHubApiModule.create_user_command(client, args, "mapper_out", True, True)
    outputs = get_outputs_from_user_profile(iam_user_profile)

    assert outputs.get("action") == IAMActions.UPDATE_USER
    assert outputs.get("success") is True


def test_update_user_command__non_existing_user(mocker):
    client = mock_client()
    args = {"user-profile": {"emails": "mock@mock.com"}}

    mocker.patch.object(client, "get_user", return_value={"totalResults": 0})
    mocker.patch.object(client, "create_user", return_value=GITHUB_CREATE_USER_OUTPUT)

    iam_user_profile = GitHubApiModule.update_user_command(
        client, args, "mapper_out", is_update_enabled=True, is_create_enabled=True, create_if_not_exists=True
    )
    outputs = get_outputs_from_user_profile(iam_user_profile)

    assert outputs.get("action") == IAMActions.CREATE_USER
    assert outputs.get("success") is True
    assert outputs.get("active") is True
    assert outputs.get("id") == "12345"
    assert outputs.get("username") == "TestID@networks.com"


def test_update_user_command__command_is_disabled(mocker):
    client = mock_client()
    args = {"user-profile": {"emails": "mock@mock.com"}}

    mocker.patch.object(client, "get_user", return_value={"totalResults": 0})
    mocker.patch.object(client, "update_user", return_value=GITHUB_UPDATE_USER_OUTPUT)

    user_profile = GitHubApiModule.update_user_command(
        client, args, "mapper_out", is_update_enabled=False, is_create_enabled=False, create_if_not_exists=False
    )
    outputs = get_outputs_from_user_profile(user_profile)

    assert outputs.get("action") == IAMActions.UPDATE_USER
    assert outputs.get("success") is True
    assert outputs.get("skipped") is True
    assert outputs.get("reason") == "Command is disabled."


@pytest.mark.parametrize("use_ucp, token, expected_auth", [(True, None, None), (False, "legacy-token", "Bearer legacy-token")])
def test_iam_client_headers(mocker, use_ucp, token, expected_auth):
    """
    Given: GitHub IAM under the Unified Connector Platform (no token) or with a legacy token
    When: creating the IAM client
    Then: JSON accept and content-type headers are kept, no API version header is sent (GHES compatibility),
     and the Authorization header is set only outside UCP (BaseClient injects it under UCP)
    """
    mocker.patch.object(GitHubIAMUCP, "should_use_ucp_auth", return_value=use_ucp)
    client = GitHubIAMUCP.GitHubIAMClient(base_url=BASE_MOCK_URL, org=MOCK_ORG, token=token)
    assert client._headers["Accept"] == "application/json"
    assert client._headers["content-type"] == "application/json"
    assert "X-GitHub-Api-Version" not in client._headers
    assert client._headers.get("Authorization") == expected_auth


def test_iam_client_requires_token(mocker):
    """
    Given: GitHub IAM outside the Unified Connector Platform without a token
    When: creating the IAM client
    Then: a clear error is raised
    """
    mocker.patch.object(GitHubIAMUCP, "should_use_ucp_auth", return_value=False)
    with pytest.raises(DemistoException, match="API Token is required"):
        GitHubIAMUCP.GitHubIAMClient(base_url=BASE_MOCK_URL, org=MOCK_ORG)


@pytest.mark.parametrize("token, expected_auth", [("", None), ("feed-token", "Bearer feed-token")])
def test_feed_client_headers(mocker, token, expected_auth):
    """
    Given: Github Feed outside the Unified Connector Platform, with or without a token
    When: creating the Feed client
    Then: unauthenticated access still works without a token, no API version header is sent, and the repo path is set
    """
    mocker.patch.object(GitHubIAMUCP, "should_use_ucp_auth", return_value=False)
    client = GitHubIAMUCP.GitHubFeedClient(
        base_url="https://api.github.com", verify=True, proxy=False, owner="o", repo="r", token=token
    )
    assert client._headers["Accept"] == "application/vnd.github+json"
    assert "X-GitHub-Api-Version" not in client._headers
    assert client._headers.get("Authorization") == expected_auth
    assert client._base_url == "https://api.github.com/repos/o/r"


# ---------- GitHubFeed ----------


def util_load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.loads(f.read())


def util_load_txt(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def mock_client_feed():
    """
    Create a mock client for testing.
    """
    from GitHubApiModule import GitHubFeedClient

    return GitHubFeedClient(
        base_url="example.com",
        verify=False,
        proxy=False,
        owner="",
        repo="",
    )


def test_get_content_files_from_repo(mocker):
    """
    Given:
     - A list of relevant files to fetch content from.
     - Parameters specifying the feed type and extensions to fetch.
     - A mock response for the content files from the repository.
    When:
     - Calling get_content_files_from_repo to fetch the content of the relevant files.
    Then:
     - Assert one HTTP request is made to get the contents of the file with the relevant extension.
     - Assert the returned content of the relevant files matches the expected results.
    """
    from GitHubApiModule import get_content_files_from_repo

    client = mock_client_feed()
    params = {"feedType": "IOCs", "extensions_to_fetch": ["txt"]}
    relevant_files = util_load_json("test_data/relevant-files.json")
    return_data = {
        "content": base64.b64encode(
            b"2023-02-08 (WEDNESDAY) - COBALT STRIKE FROM ICEDID (BOKBOT) INFECTION\n\n"
            b"REFERENCE:\n\n"
            b"- https://twitter.com/Unit42_Intel/status/1623707361184477185\n\n"
            b"NOTES:\n\n"
            b"- IcedID infection generated using a OneNote file reported earlier today\n\n"
            b"ICEDID TRAFFIC:\n\n"
            b"- 80.66.88[.]143 port 80 - ehonlionetodo[.]com\n"
            b"- GET /\n"
            b"COBALT STRIKE TRAFFIC:\n\n"
            b"- 167.172.154[.]189 port 80 - GET /36.ps1\n"
        ).decode("utf-8")
    }
    mock_http_request = mocker.patch.object(client, "_http_request", return_value=return_data)
    content_files = get_content_files_from_repo(client, relevant_files, params)

    assert mock_http_request.call_count == 1  # One .txt file in all relevant committed files
    assert mock_http_request.call_args.kwargs == {"method": "GET", "full_url": relevant_files[1]["contents_url"]}
    assert content_files == util_load_json("test_data/get_content-files-from-repo-result.json")


def test_get_commit_files(mocker):
    """
    Given:
     - A base commit SHA, a head commit SHA, and a flag indicating if it is the first fetch.
     - A mock response for the list of all commit files between the base and head commits.
    When:
     - Calling get_commits_files to retrieve the relevant files and the current repo head SHA.
    Then:
     - Returns the list of relevant files and the current repo head SHA matching the expected results.
    """
    from GitHubApiModule import get_commits_files

    client = mock_client_feed()
    base = "ad3e0503765479e9ee09bac5dee726eb918b9ebd"
    head = "9a611449423b9992c126c20e47c5de4f58fc1c0e"
    is_first_fetch = True
    all_commits_files = util_load_json("test_data/all-commit-files-res.json")
    current_repo_head_sha = "ad3e0503765479e9ee09bac5dee726eb918b9ebd"
    mocker.patch.object(
        client,
        "get_files_between_commits",
        return_value=(all_commits_files, current_repo_head_sha),
    )
    relevant_files, current_repo_head_sha = get_commits_files(client, base, head, is_first_fetch)
    assert relevant_files == util_load_json("test_data/relevant-files.json")


def test_filter_out_files_by_status():
    """
    Given:
     - A list of dictionaries representing commit files, each containing a status and a filename.
    When:
     - Filtering out files by their status using the filter_out_files_by_status function.
    Then:
     - Returns a list of URLs for files that are added or modified.
    """
    from GitHubApiModule import filter_out_files_by_status

    commits_files = [
        {"status": "added", "filename": "http://example.com/file1"},
        {"status": "modified", "filename": "http://example.com/file2"},
        {"status": "removed", "filename": "http://example.com/file3"},
        {"status": "renamed", "filename": "http://example.com/file4"},
        {"status": "added", "filename": "http://example.com/file5"},
    ]

    expected_output = [
        {"status": "added", "filename": "http://example.com/file1"},
        {"status": "modified", "filename": "http://example.com/file2"},
        {"status": "added", "filename": "http://example.com/file5"},
    ]
    actual_output = filter_out_files_by_status(commits_files)
    assert actual_output == expected_output, f"Expected {expected_output}, but got {actual_output}"


@freeze_time("2024-05-12T15:30:49.330015")
def test_parse_and_map_yara_content(mocker):
    """
    Given:
     - YARA rule files as input from different sources.
     rule-1 = classic yara rule
     rule-2 = broken yara rule
     rule-3 = yara rule has a unique structure that contains curly brackets inside the rule strings field
     list_rules_input = Several different rules from a single file
    When:
     - Parsing and mapping YARA content using the parse_and_map_yara_content function.
    Then:
     - Returns the parsed YARA rules in JSON format matching the expected results.
    """
    from GitHubApiModule import parse_and_map_yara_content

    mocker.patch.object(demisto, "error")
    rule_1_input = {"example.com": util_load_txt("test_data/yara-rule-1.yar")}
    rule_2_input = {"example.com": util_load_txt("test_data/yara-rule-2.yar")}
    rule_3_input = {"example.com": util_load_txt("test_data/yara-rule-3.yar")}
    list_rules_input = {"example.com": util_load_txt("test_data/test-split-yara-1.yar")}

    parsed_rule1 = parse_and_map_yara_content(rule_1_input)
    parsed_rule2 = parse_and_map_yara_content(rule_2_input)
    parsed_rule3 = parse_and_map_yara_content(rule_3_input)
    list_parsed_rules = parse_and_map_yara_content(list_rules_input)

    assert parsed_rule1 == util_load_json("test_data/yara-rule-1-res.json")
    assert parsed_rule2 == util_load_json("test_data/yara-rule-2-res.json")
    assert parsed_rule3 == util_load_json("test_data/yara-rule-3-res.json")
    assert list_parsed_rules == util_load_json("test_data/list-parsed-rules-res.json")


def test_parse_and_map_yara_content_invalid_rule(mocker):
    """
    Given:
     - An invalid YARA rule file as input.
    When:
     - Parsing and mapping the YARA content using the parse_and_map_yara_content function.
    Then:
     - Ensure that an empty list is returned and an error is logged.
    """
    from GitHubApiModule import parse_and_map_yara_content

    demisto_error_mock = mocker.patch.object(demisto, "error")

    yara_rule_file = {"invalid-yara-rule.yar": "invalid yara rule"}

    parsed_rules = parse_and_map_yara_content(yara_rule_file)

    assert parsed_rules == []
    assert demisto_error_mock.call_args[0][0] == (
        "File: 'invalid-yara-rule.yar' cannot be processed. Error Message: Unknown text invalid for token of type ID on line 1"
    )


@freeze_time("2024-05-12T15:30:49.330015")
def test_extract_text_indicators():
    """
    Given:
     - A dictionary containing file paths and their respective contents with IOC indicators.
     - Parameters specifying the repository owner and name.
    When:
     - Calling extract_text_indicators to extract IOC indicators from the file contents.
    Then:
     - Returns the extracted IOC indicators matching the expected results.
    """
    from GitHubApiModule import extract_text_indicators

    ioc_indicators_input = {"example.com": util_load_txt("test_data/test-ioc-indicators.txt")}
    params = {"owner": "example.owner", "repo": "example.repo"}
    res_indicators = extract_text_indicators(ioc_indicators_input, params)
    assert res_indicators == util_load_json("test_data/iocs-res.json")


@pytest.mark.parametrize(
    "cidr, expected_value",
    [
        # Two-digit prefix lengths must not be truncated to one digit
        ("1.1.1.1/12", "1.1.1.1/12"),
        ("192.168.0.0/16", "192.168.0.0/16"),
        ("10.0.0.0/24", "10.0.0.0/24"),
        ("172.16.0.0/32", "172.16.0.0/32"),
        # Single-digit prefix lengths must still match
        ("10.0.0.0/8", "10.0.0.0/8"),
        ("1.1.1.1/1", "1.1.1.1/1"),
        ("1.1.1.1/2", "1.1.1.1/2"),
    ],
)
def test_ipv4_cidr_regex_full_prefix_length(cidr: str, expected_value: str):
    """
    Given:
     - An IPv4 CIDR string with a multi-digit prefix length (e.g. /12, /16, /24, /32).
    When:
     - The ipv4cidrRegex is applied via re.search.
    Then:
     - The full CIDR value including the complete prefix length is matched,
       not a truncated single-digit prefix.
    """
    import re

    from GitHubApiModule import ipv4cidrRegex

    match = re.search(ipv4cidrRegex, cidr)
    assert match is not None, f"Expected a match for {cidr!r}"
    assert match.group(0) == expected_value, f"For input {cidr!r}: expected {expected_value!r} but got {match.group(0)!r}"


@pytest.mark.parametrize(
    "cidr, expected_value",
    [
        # Three-digit prefix lengths must not be truncated
        ("2001:db8::/128", "2001:db8::/128"),
        ("2001:db8::/112", "2001:db8::/112"),
        ("::ffff:192.168.1.0/120", "::ffff:192.168.1.0/120"),
        # Two-digit prefix lengths must not be truncated to one digit
        ("2001:db8::/64", "2001:db8::/64"),
        ("2001:db8::/48", "2001:db8::/48"),
        ("2001:db8::/32", "2001:db8::/32"),
        ("fe80::/10", "fe80::/10"),
        # Single-digit prefix lengths must still match
        ("2001:db8::/8", "2001:db8::/8"),
        ("2001:db8::/1", "2001:db8::/1"),
        ("::/0", "::/0"),
        # Loopback
        ("::1/128", "::1/128"),
        # Full address
        ("2001:0db8:85a3::8a2e:0370:7334/64", "2001:0db8:85a3::8a2e:0370:7334/64"),
        # Invalid: literal 'd' instead of digit -- must NOT match
        ("::ffff:1dd.1dd.1dd.1dd/128", None),
        # Invalid: non-dot separator -- must NOT match
        ("::ffff:1.1.1_1/128", None),
    ],
)
def test_ipv6_cidr_regex_full_prefix_length(cidr: str, expected_value: str):
    """
    Given:
     - An IPv6 CIDR string with various prefix lengths and formats.
    When:
     - The ipv6cidrRegex is applied via re.search.
    Then:
     - Valid CIDRs are matched with the complete prefix length.
     - Malformed strings with literal 'd' digits or non-dot separators are not matched.
    """
    import re

    from GitHubApiModule import ipv6cidrRegex

    match = re.search(ipv6cidrRegex, cidr)
    got = match.group(0) if match else None
    assert got == expected_value, f"For input {cidr!r}: expected {expected_value!r} but got {got!r}"


def test_cidr_not_duplicated_as_url():
    """
    Given:
     - Text content containing IPv4 CIDR indicators (e.g. 1.1.1.1/24).
    When:
     - Calling extract_text_indicators.
    Then:
     - Each CIDR value appears exactly once, typed as CIDR, not duplicated as URL.
    """
    from GitHubApiModule import extract_text_indicators

    content = {"feed.txt": "Malicious ranges: 1.1.1.1/24 and 192.168.0.0/16"}
    params = {"owner": "owner", "repo": "repo"}
    indicators = extract_text_indicators(content, params)

    cidr_values = [i["value"] for i in indicators if i["type"] == "CIDR"]
    url_values = [i["value"] for i in indicators if i["type"] == "URL"]

    assert "1.1.1.1/24" in cidr_values
    assert "192.168.0.0/16" in cidr_values
    # CIDRs must not also appear as URLs
    assert "1.1.1.1/24" not in url_values
    assert "192.168.0.0/16" not in url_values
    # Each CIDR must appear exactly once
    assert cidr_values.count("1.1.1.1/24") == 1
    assert cidr_values.count("192.168.0.0/16") == 1


def test_get_stix_indicators():
    """
    Given:
        - Output of the STIX feed API
    When:
        - When calling the 'get_stix_indicators' method
    Then:
        - Returns a list of the STIX indicators parsed from "STIX2XSOARParser client"
    """
    from GitHubApiModule import get_stix_indicators

    with open("test_data/taxii_test.json", encoding="utf-8") as f:
        file_name_contents = [{"taxii_test.json": f.read()}]
        res_indicators = get_stix_indicators(file_name_contents)
    assert res_indicators == util_load_json("test_data/taxii_test_res.json")


def test_negative_limit(mocker):
    """
    Given:
        - A negative limit.
    When:
        - Calling get_indicators.
    Then:
        - Ensure ValueError is raised with the right message.
    """
    mocker.patch.object(demisto, "error")
    from GitHubApiModule import get_indicators_command

    args = {"limit": "-1"}
    client = mock_client_feed()

    with pytest.raises(ValueError) as ve:
        get_indicators_command(client, {}, args)
    assert ve.value.args[0] == "get_indicators_command return with error. \n\nError massage: Limit must be a positive number."


def test_fetch_indicators(mocker):
    """
    Given:
     - A mock client and parameters specifying the fetch time frame.
     - Mocked responses for base and head commit SHAs, and indicators.
    When:
     - Calling fetch_indicators to retrieve indicators from the GitHub feed.
    Then:
     - Returns the list of indicators matching the expected results.
    """
    import GitHubApiModule as FeedGitHub

    client = mock_client_feed()
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "setLastRun")
    params = {"fetch_since": "15 days ago"}
    mocker.patch.object(
        client,
        "get_commits_between_dates",
        return_value="046a799ebe004e1bff686d6b774387b3bdb3d1ce",
    )
    mocker.patch.object(
        FeedGitHub,
        "get_indicators",
        return_value=(
            util_load_json("test_data/iterator-test.json"),
            "9a611449423b9992c126c20e47c5de4f58fc1c0e",
        ),
    )
    results = FeedGitHub.fetch_indicators(client, None, params)
    assert results == util_load_json("test_data/fetch-indicators-res.json")


def test_fetch_indicators_enrichment_excluded(mocker):
    """
    Given:
     - A mock client and parameters specifying the fetch time frame.
     - Mocked responses for base and head commit SHAs, and indicators.
     - Enrichment excluded marked as true
    When:
     - Calling fetch_indicators to retrieve indicators from the GitHub feed.
    Then:
     - Returns the list of indicators matching the expected results.
     - All returned indicators have 'enrichmentExcluded' set to True
    """
    import GitHubApiModule as FeedGitHub

    client = mock_client_feed()
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "setLastRun")
    params = {"fetch_since": "15 days ago", "enrichmentExcluded": True}
    mocker.patch.object(
        client,
        "get_commits_between_dates",
        return_value="046a799ebe004e1bff686d6b774387b3bdb3d1ce",
    )
    mocker.patch.object(
        FeedGitHub,
        "get_indicators",
        return_value=(
            util_load_json("test_data/iterator-test.json"),
            "9a611449423b9992c126c20e47c5de4f58fc1c0e",
        ),
    )
    results = FeedGitHub.fetch_indicators_command(client, params, {})
    expected: list = util_load_json("test_data/fetch-indicators-res.json")
    for ind in expected:
        ind["enrichmentExcluded"] = True

    assert results == expected


@freeze_time("2024-05-20T11:05:36.984413")
def test_get_indicators_command(mocker):
    """
    Given:
     - A mock client and parameters to retrieve indicators from the GitHub feed.
     - Mocked responses for base and head commit SHAs, and indicators.
    When:
     - Calling get_indicators_command to retrieve and format indicators.
    Then:
     - Returns the human-readable output matching the expected results.
    """

    import GitHubApiModule as FeedGitHub
    from CommonServerPython import tableToMarkdown

    client = mock_client_feed()
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "error")
    mocker.patch.object(
        client,
        "get_commits_between_dates",
        return_value=[
            "9a611449423b9992c126c20e47c5de4f58fc1c0e",
            "aabaf42225cb4d18e338bc5c8c934f25be814704",
            "046a799ebe004e1bff686d6b774387b3bdb3d1ce",
        ],
    )
    mocker.patch.object(
        FeedGitHub,
        "get_indicators",
        return_value=(util_load_json("test_data/iterator-test.json"), None),
    )
    results = FeedGitHub.get_indicators_command(client, params={}, args={"limit": ""})
    hr_indicators = util_load_json("test_data/hr-indicators.json")
    human_readable = tableToMarkdown(
        "Indicators from GitHubFeed:",
        hr_indicators,
        headers=["Type", "Value"],
        removeNull=True,
    )
    assert results.readable_output == human_readable


def test_extract_commits(mocker):
    """
    Given:
     - A mock response object with commit data.
     - Mocked responses for paginated commit data.
    When:
     - Calling _extract_commits to retrieve and aggregate commit information.
    Then:
     - Returns a list of all commits from the paginated responses.
    """
    client = mock_client_feed()
    mocker.patch.object(demisto, "debug")

    mock_response_single = mocker.MagicMock()
    mock_response_single.links = {}
    mock_response_single.json.return_value = [{"sha": "commit1"}, {"sha": "commit2"}]

    mock_response_page1 = mocker.MagicMock()
    mock_response_page2 = mocker.MagicMock()
    mock_response_page1.links = {"next": {"url": "http://example.com/page2"}}
    mock_response_page1.json.return_value = [{"sha": "commit1"}, {"sha": "commit2"}]
    mock_response_page2.links = {}
    mock_response_page2.json.return_value = [{"sha": "commit3"}, {"sha": "commit4"}]

    mocker.patch.object(client, "_http_request", side_effect=[mock_response_page2])

    commits_single = client._extract_commits(mock_response_single)
    assert commits_single == [{"sha": "commit1"}, {"sha": "commit2"}]

    commits_multiple = client._extract_commits(mock_response_page1)
    expected_commits = [
        {"sha": "commit1"},
        {"sha": "commit2"},
        {"sha": "commit3"},
        {"sha": "commit4"},
    ]
    assert commits_multiple == expected_commits


@freeze_time("2024-05-20T11:05:36.984413")
def test_arrange_iocs_indicator_to_xsoar():
    """
    Given:
     - A file path, a list of parsed indicators, and additional parameters.
    When:
     - Calling arrange_iocs_indicator_to_xsoar to format the indicators.
    Then:
     - Returns a list of formatted indicators with expected fields and values.
    """
    from GitHubApiModule import arrange_iocs_indicator_to_xsoar

    file_path = "test_file.txt"
    parsed_indicators = [
        {"value": "example.com", "type": "Domain"},
        {"value": "123.456.789.0", "type": "IP"},
    ]
    params = {"owner": "example_owner", "repo": "example_repo"}
    expected_result = [
        {
            "value": "example.com",
            "type": "Domain",
            "service": "github",
            "fields": {
                "references": "test_file.txt",
                "tags": {"owner": "example_owner", "repo": "example_repo"},
                "firstseenbysource": "2024-05-20T11:05:36.984413",
            },
            "rawJSON": {"value": "example.com", "type": "Domain"},
        },
        {
            "value": "123.456.789.0",
            "type": "IP",
            "service": "github",
            "fields": {
                "references": "test_file.txt",
                "tags": {"owner": "example_owner", "repo": "example_repo"},
                "firstseenbysource": "2024-05-20T11:05:36.984413",
            },
            "rawJSON": {"value": "123.456.789.0", "type": "IP"},
        },
    ]
    result = arrange_iocs_indicator_to_xsoar(file_path, parsed_indicators, params)
    assert result == expected_result


def test_identify_json_structure():
    """
    Given:
     - A dictionary containing JSON data with different structures.
    When:
     - Calling identify_json_structure to identify the structure.
    Then:
     - Returns the identified structure based on the provided JSON data.
    """
    from GitHubApiModule import identify_json_structure

    json_data_bundle = {"bundle": {"type": "bundle", "id": "bundle--12345678-1234-5678-1234-567812345678"}}
    assert identify_json_structure(json_data_bundle) == "Bundle"

    json_data_envelope = {"objects": [{"type": "indicator", "id": "indicator--12345678-1234-5678-1234-567812345678"}]}
    assert identify_json_structure(json_data_envelope) == "Envelope"

    json_data_envelope_alt = {"type": "indicator", "id": "indicator--12345678-1234-5678-1234-567812345678"}
    assert identify_json_structure(json_data_envelope_alt) == "Envelope"

    json_data_list = [{"type": "indicator", "id": "indicator--12345678-1234-5678-1234-567812345678"}]
    assert identify_json_structure(json_data_list) == {"objects": json_data_list}

    json_data_unknown = {"unknown_key": "unknown_value"}
    assert identify_json_structure(json_data_unknown) is None


def test_filtering_stix_files():
    """
    Given:
     - A list of content files containing both STIX and non-STIX files.
    When:
     - Calling filtering_stix_files to filter out only the STIX files.
    Then:
     - Returns a list containing only the STIX files from the input list.
    """
    from GitHubApiModule import filtering_stix_files

    file_names = ["fileA.json", "fileB.json", "fileC.json"]
    file_contents = [
        '{"type": "indicator", "id": "indicator--12345678-1234-5678-1234-567812345678"}',  # STIX format
        '{"bundle": {"type": "bundle", "id": "bundle--12345678-1234-5678-1234-567812345678"}}',  # STIX format
        '{"type": "non-stix", "id": "non-stix--12345678-1234-5678-1234-567812345678"}',  # Non-STIX format
    ]
    expected_result = [
        {"type": "indicator", "id": "indicator--12345678-1234-5678-1234-567812345678"},
        {"bundle": {"type": "bundle", "id": "bundle--12345678-1234-5678-1234-567812345678"}},
        {"type": "non-stix", "id": "non-stix--12345678-1234-5678-1234-567812345678"},
    ]
    assert filtering_stix_files(file_names=file_names, file_contents=file_contents) == expected_result


def test_fetch_indicators_command_with_tlp_color_red(mocker):
    """
    Given: params with tlp_color set to RED and enrichmentExcluded set to False.
    When: Calling fetch_indicators_command with the provided parameters.
    Then: Verify that the fetch_indicators function is called with the expected parameters.
    """
    from GitHubApiModule import fetch_indicators_command

    client_mock = mock_client_feed()
    params = {"feedTags": "tag1,tag2", "tlp_color": "RED", "enrichmentExcluded": False, "limit": "50"}
    args = {}
    mocker.patch("GitHubApiModule.is_xsiam_or_xsoar_saas", return_value=True)
    mocker.patch.object(demisto, "params", return_value=params)
    fetch_indicators_mock = mocker.patch("GitHubApiModule.fetch_indicators")

    # Call the function under test
    fetch_indicators_command(client_mock, params, args)

    # Assertion - verify the output
    assert fetch_indicators_mock.call_args.kwargs.get("enrichment_excluded") is True


def test_get_indicators_command_with_tlp_color_red(mocker):
    from GitHubApiModule import get_indicators_command

    client_mock = mock_client_feed()
    params = {"feedTags": "tag1,tag2", "tlp_color": "RED", "enrichmentExcluded": False, "limit": "50"}
    args = {}
    mocker.patch("GitHubApiModule.GitHubFeedClient.get_commits_between_dates", return_value=["test_hash"])
    mocker.patch("GitHubApiModule.is_xsiam_or_xsoar_saas", return_value=True)
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch("GitHubApiModule.get_indicators", return_value=([{"name": "test_ind"}], None))

    command_res = get_indicators_command(client_mock, params, args)
    assert command_res.outputs[0].get("enrichmentExcluded") is True


def test_fetch_indicators_non_incremental_uses_first_fetch_each_cycle(mocker):
    """
    Given:
     - feedIncremental disabled.
     - A previously stored last_commit (simulating not the first cycle).
    When:
     - Calling fetch_indicators.
    Then:
     - The base commit SHA is derived from `fetch_since`, NOT from the stored last_commit.
     - get_commits_between_dates is called with the configured fetch_since window.
    """
    import GitHubApiModule as FeedGitHub

    client = mock_client_feed()
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "setLastRun")
    params = {"fetch_since": "15 days ago", "feedIncremental": "false"}

    commits_mock = mocker.patch.object(
        client,
        "get_commits_between_dates",
        return_value=[
            "head_sha",
            "mid_sha",
            "fresh_base_sha_from_fetch_since",
        ],
    )
    get_indicators_mock = mocker.patch.object(
        FeedGitHub,
        "get_indicators",
        return_value=(util_load_json("test_data/iterator-test.json"), "new_head_sha"),
    )

    FeedGitHub.fetch_indicators(client, "stored_last_commit_must_be_ignored", params)

    commits_mock.assert_called_once_with("15 days ago", "now")
    base_sha_arg = get_indicators_mock.call_args.args[2]
    is_first_fetch_arg = get_indicators_mock.call_args.args[4]
    assert base_sha_arg == "fresh_base_sha_from_fetch_since"
    assert is_first_fetch_arg is True


def test_fetch_indicators_incremental_uses_last_commit(mocker):
    """
    Given:
     - feedIncremental enabled.
     - A previously stored last_commit.
    When:
     - Calling fetch_indicators.
    Then:
     - The base commit SHA is the stored last_commit.
     - get_commits_between_dates is NOT called.
    """
    import GitHubApiModule as FeedGitHub

    client = mock_client_feed()
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "setLastRun")
    params = {"fetch_since": "15 days ago", "feedIncremental": "true"}

    commits_mock = mocker.patch.object(client, "get_commits_between_dates")
    get_indicators_mock = mocker.patch.object(
        FeedGitHub,
        "get_indicators",
        return_value=(util_load_json("test_data/iterator-test.json"), "new_head_sha"),
    )

    FeedGitHub.fetch_indicators(client, "stored_last_commit", params)

    commits_mock.assert_not_called()
    base_sha_arg = get_indicators_mock.call_args.args[2]
    is_first_fetch_arg = get_indicators_mock.call_args.args[4]
    assert base_sha_arg == "stored_last_commit"
    assert is_first_fetch_arg is False


def test_fetch_indicators_incremental_first_run_falls_back_to_fetch_since(mocker):
    """
    Given:
     - feedIncremental enabled.
     - No stored last_commit (first cycle).
    When:
     - Calling fetch_indicators.
    Then:
     - Base SHA is derived from fetch_since, is_first_fetch=True.
    """
    import GitHubApiModule as FeedGitHub

    client = mock_client_feed()
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "setLastRun")
    params = {"fetch_since": "15 days ago", "feedIncremental": "true"}

    commits_mock = mocker.patch.object(
        client,
        "get_commits_between_dates",
        return_value=["head_sha", "base_sha"],
    )
    get_indicators_mock = mocker.patch.object(
        FeedGitHub,
        "get_indicators",
        return_value=(util_load_json("test_data/iterator-test.json"), "new_head_sha"),
    )

    FeedGitHub.fetch_indicators(client, None, params)

    commits_mock.assert_called_once_with("15 days ago", "now")
    base_sha_arg = get_indicators_mock.call_args.args[2]
    is_first_fetch_arg = get_indicators_mock.call_args.args[4]
    assert base_sha_arg == "base_sha"
    assert is_first_fetch_arg is True


def test_fetch_indicators_setlastrun_called_in_both_modes(mocker):
    """
    Given:
     - Either incremental or non-incremental mode.
    When:
     - fetch_indicators completes with a valid head commit.
    Then:
     - setLastRun is called with the new head commit.
    """
    import GitHubApiModule as FeedGitHub

    client = mock_client_feed()
    mocker.patch.object(demisto, "debug")
    set_last_run_mock = mocker.patch.object(demisto, "setLastRun")
    mocker.patch.object(
        client,
        "get_commits_between_dates",
        return_value=["head", "base"],
    )
    mocker.patch.object(
        FeedGitHub,
        "get_indicators",
        return_value=(util_load_json("test_data/iterator-test.json"), "new_head_sha"),
    )

    FeedGitHub.fetch_indicators(client, "ignored", {"fetch_since": "15 days ago", "feedIncremental": "false"})
    FeedGitHub.fetch_indicators(client, None, {"fetch_since": "15 days ago", "feedIncremental": "true"})

    assert set_last_run_mock.call_count == 2
    for call in set_last_run_mock.call_args_list:
        assert call.args[0] == {"last_commit": "new_head_sha"}


# ---------- GitHubMCP ----------


class TestGitHubMCPMain:
    """Test class for GitHubMCP main function."""

    @pytest.mark.asyncio
    async def test_main_test_module_success(self, mocker: MockerFixture):
        """
        Given: A test-module command with valid parameters and successful client connection.
        When: The main function is called with test-module command.
        Then: The client test_connection method is called and results are returned successfully.
        """

        # Mock demisto functions
        mock_params = mocker.patch("GitHubApiModule.demisto.params")
        mock_args = mocker.patch("GitHubApiModule.demisto.args")
        mock_command = mocker.patch("GitHubApiModule.demisto.command")
        mocker.patch("GitHubApiModule.demisto.debug")
        mock_return_results = mocker.patch("GitHubApiModule.return_results")
        mock_arg_to_list = mocker.patch("GitHubApiModule.argToList")
        mock_arg_to_boolean = mocker.patch("GitHubApiModule.argToBoolean")

        # Mock Client class
        mock_client_class = mocker.patch("GitHubApiModule.Client")
        mock_client_instance = AsyncMock()
        mock_client_class.return_value = mock_client_instance
        mock_client_instance.test_connection.return_value = "Connection successful"

        # Set up test data
        mock_params.return_value = {
            "token": {"password": "test-token"},
            "enabled_toolsets": "toolset1,toolset2",
            "readonly": "true",
        }
        mock_args.return_value = {}
        mock_command.return_value = "test-module"
        mock_arg_to_list.return_value = ["toolset1", "toolset2"]
        mock_arg_to_boolean.return_value = True

        # Execute
        await GitHubApiModule.run_github_mcp()

        # Verify
        mock_client_class.assert_called_once()
        mock_client_instance.test_connection.assert_called_once()
        mock_return_results.assert_called_once_with("Connection successful")

    @pytest.mark.asyncio
    async def test_main_list_tools_success(self, mocker: MockerFixture):
        """
        Given: A list-tools command with valid parameters.
        When: The main function is called with list-tools command.
        Then: The client list_tools method is called and tools are returned successfully.
        """

        # Mock demisto functions
        mock_params = mocker.patch("GitHubApiModule.demisto.params")
        mock_args = mocker.patch("GitHubApiModule.demisto.args")
        mock_command = mocker.patch("GitHubApiModule.demisto.command")
        mocker.patch("GitHubApiModule.demisto.debug")
        mock_return_results = mocker.patch("GitHubApiModule.return_results")
        mock_arg_to_list = mocker.patch("GitHubApiModule.argToList")
        mock_arg_to_boolean = mocker.patch("GitHubApiModule.argToBoolean")

        # Mock Client class
        mock_client_class = mocker.patch("GitHubApiModule.Client")
        mock_client_instance = AsyncMock()
        mock_client_class.return_value = mock_client_instance
        mock_client_instance.list_tools.return_value = {"tools": ["tool1", "tool2"]}

        # Set up test data
        mock_params.return_value = {"token": {"password": "test-token"}, "enabled_toolsets": "toolset1", "readonly": "false"}
        mock_args.return_value = {}
        mock_command.return_value = "list-tools"
        mock_arg_to_list.return_value = ["toolset1"]
        mock_arg_to_boolean.return_value = False

        # Execute
        await GitHubApiModule.run_github_mcp()

        # Verify
        mock_client_instance.list_tools.assert_called_once()
        mock_return_results.assert_called_once_with({"tools": ["tool1", "tool2"]})

    @pytest.mark.asyncio
    async def test_main_call_tool_with_arguments(self, mocker: MockerFixture):
        """
        Given: A call-tool command with tool name and arguments provided.
        When: The main function is called with call-tool command.
        Then: The client call_tool method is called with the correct parameters and result is returned.
        """

        # Mock demisto functions
        mock_params = mocker.patch("GitHubApiModule.demisto.params")
        mock_args = mocker.patch("GitHubApiModule.demisto.args")
        mock_command = mocker.patch("GitHubApiModule.demisto.command")
        mocker.patch("GitHubApiModule.demisto.debug")
        mock_return_results = mocker.patch("GitHubApiModule.return_results")
        mock_arg_to_list = mocker.patch("GitHubApiModule.argToList")
        mock_arg_to_boolean = mocker.patch("GitHubApiModule.argToBoolean")

        # Mock Client class
        mock_client_class = mocker.patch("GitHubApiModule.Client")
        mock_client_instance = AsyncMock()
        mock_client_class.return_value = mock_client_instance
        mock_client_instance.call_tool.return_value = {"result": "tool executed"}

        # Set up test data
        mock_params.return_value = {"token": {"password": "test-token"}, "enabled_toolsets": "", "readonly": "false"}
        mock_args.return_value = {"name": "test-tool", "arguments": '{"param1": "value1"}'}
        mock_command.return_value = "call-tool"
        mock_arg_to_list.return_value = []
        mock_arg_to_boolean.return_value = False

        # Execute
        await GitHubApiModule.run_github_mcp()

        # Verify
        mock_client_instance.call_tool.assert_called_once_with("test-tool", '{"param1": "value1"}')
        mock_return_results.assert_called_once_with({"result": "tool executed"})

    @pytest.mark.asyncio
    async def test_main_call_tool_without_arguments(self, mocker: MockerFixture):
        """
        Given: A call-tool command with tool name but no arguments provided.
        When: The main function is called with call-tool command.
        Then: The client call_tool method is called with empty arguments and result is returned.
        """

        # Mock demisto functions
        mock_params = mocker.patch("GitHubApiModule.demisto.params")
        mock_args = mocker.patch("GitHubApiModule.demisto.args")
        mock_command = mocker.patch("GitHubApiModule.demisto.command")
        mocker.patch("GitHubApiModule.demisto.debug")
        mocker.patch("GitHubApiModule.return_results")
        mock_arg_to_list = mocker.patch("GitHubApiModule.argToList")
        mock_arg_to_boolean = mocker.patch("GitHubApiModule.argToBoolean")

        # Mock Client class
        mock_client_class = mocker.patch("GitHubApiModule.Client")
        mock_client_instance = AsyncMock()
        mock_client_class.return_value = mock_client_instance
        mock_client_instance.call_tool.return_value = {"result": "tool executed"}

        # Set up test data
        mock_params.return_value = {"token": {"password": "test-token"}, "enabled_toolsets": "", "readonly": "false"}
        mock_args.return_value = {"name": "test-tool"}
        mock_command.return_value = "call-tool"
        mock_arg_to_list.return_value = []
        mock_arg_to_boolean.return_value = False

        # Execute
        await GitHubApiModule.run_github_mcp()

        # Verify
        mock_client_instance.call_tool.assert_called_once_with("test-tool", "")

    @pytest.mark.asyncio
    async def test_main_unknown_command(self, mocker: MockerFixture):
        """
        Given: An unknown command that is not implemented.
        When: The main function is called with the unknown command.
        Then: A NotImplementedError is raised and return_error is called with appropriate message.
        """

        # Mock demisto functions
        mock_params = mocker.patch("GitHubApiModule.demisto.params")
        mock_args = mocker.patch("GitHubApiModule.demisto.args")
        mock_command = mocker.patch("GitHubApiModule.demisto.command")
        mocker.patch("GitHubApiModule.demisto.debug")
        mock_return_error = mocker.patch("GitHubApiModule.return_error")
        mock_arg_to_list = mocker.patch("GitHubApiModule.argToList")
        mock_arg_to_boolean = mocker.patch("GitHubApiModule.argToBoolean")

        # Mock Client class
        mock_client_class = mocker.patch("GitHubApiModule.Client")
        mock_client_instance = AsyncMock()
        mock_client_class.return_value = mock_client_instance

        # Mock extract_root_error_message
        mock_extract_error = mocker.patch("GitHubApiModule.extract_root_error_message")
        mock_extract_error.return_value = "Command unknown-command is not implemented"

        # Set up test data
        mock_params.return_value = {"token": {"password": "test-token"}, "enabled_toolsets": "", "readonly": "false"}
        mock_args.return_value = {}
        mock_command.return_value = "unknown-command"
        mock_arg_to_list.return_value = []
        mock_arg_to_boolean.return_value = False

        # Execute
        await GitHubApiModule.run_github_mcp()

        # Verify
        mock_return_error.assert_called_once_with(
            "Failed to execute unknown-command command.\nError:\nCommand unknown-command is not implemented"
        )

    @pytest.mark.asyncio
    async def test_main_client_exception(self, mocker: MockerFixture):
        """
        Given: A test-module command where the client raises an exception.
        When: The main function is called and client test_connection fails.
        Then: The exception is caught and return_error is called with formatted error message.
        """

        # Mock demisto functions
        mock_params = mocker.patch("GitHubApiModule.demisto.params")
        mock_args = mocker.patch("GitHubApiModule.demisto.args")
        mock_command = mocker.patch("GitHubApiModule.demisto.command")
        mocker.patch("GitHubApiModule.demisto.debug")
        mock_return_error = mocker.patch("GitHubApiModule.return_error")
        mock_arg_to_list = mocker.patch("GitHubApiModule.argToList")
        mock_arg_to_boolean = mocker.patch("GitHubApiModule.argToBoolean")

        # Mock Client class
        mock_client_class = mocker.patch("GitHubApiModule.Client")
        mock_client_instance = AsyncMock()
        mock_client_class.return_value = mock_client_instance
        mock_client_instance.test_connection.side_effect = Exception("Connection failed")

        # Mock extract_root_error_message
        mock_extract_error = mocker.patch("GitHubApiModule.extract_root_error_message")
        mock_extract_error.return_value = "Connection failed"

        # Set up test data
        mock_params.return_value = {"token": {"password": "test-token"}, "enabled_toolsets": "", "readonly": "false"}
        mock_args.return_value = {}
        mock_command.return_value = "test-module"
        mock_arg_to_list.return_value = []
        mock_arg_to_boolean.return_value = False

        # Execute
        await GitHubApiModule.run_github_mcp()

        # Verify
        mock_return_error.assert_called_once_with("Failed to execute test-module command.\nError:\nConnection failed")

    @pytest.mark.asyncio
    async def test_main_ucp_token(self, mocker: MockerFixture):
        """
        Given: the integration runs under the Unified Connector Platform, with no token in params
        When: the main function builds the client
        Then: the token brokered by UCP is passed to the client
        """
        mocker.patch("GitHubApiModule.demisto.params", return_value={"enabled_toolsets": "repos"})
        mocker.patch("GitHubApiModule.demisto.args", return_value={})
        mocker.patch("GitHubApiModule.demisto.command", return_value="test-module")
        mocker.patch("GitHubApiModule.demisto.debug")
        mocker.patch("GitHubApiModule.return_results")
        mocker.patch("GitHubApiModule.should_use_ucp_auth", return_value=True)
        mocker.patch("GitHubApiModule.get_ucp_api_key", return_value="ucp-token")
        mock_client_class = mocker.patch("GitHubApiModule.Client")
        mock_client_class.return_value = AsyncMock()

        await GitHubApiModule.run_github_mcp()

        assert mock_client_class.call_args.kwargs["token"] == "ucp-token"


# ---------- GitHubEventCollector ----------

ORG_URL = "https://api.github.com/orgs/my-org"
ORG_AUDIT_LOG_URL = f"{ORG_URL}/audit-log"
ENTERPRISE_URL = "https://api.github.com/enterprises/my-ent"
BASE_URL_collector = "https://api.github.com"


class FakeClient:
    """Returns the queued (page, next_url) tuples in order and records each call."""

    def __init__(self, responses: list):
        self.responses = list(responses)
        self.calls: list = []

    def get_page(self, full_url, params=None):
        self.calls.append((full_url, params))
        return self.responses.pop(0)


def make_alert(number: int, updated_at: str | None, created_at: str = "2026-01-01T00:00:00Z") -> dict:
    return {"number": number, "repository": {"full_name": "my-org/repo"}, "created_at": created_at, "updated_at": updated_at}


@freeze_time("2021-11-15T00:00:00Z")
def test_get_github_timestamp_format():
    """Given: an epoch in ms, a relative time string, a datetime and an invalid value
    When: converting to the audit-log phrase
    Then: the phrase is 'created:>' plus the UTC time, and an invalid value raises
    """
    assert GitHubEventCollectorUCP.get_github_timestamp_format(1636934400000) == "created:>2021-11-15T00:00:00Z"
    assert GitHubEventCollectorUCP.get_github_timestamp_format("3 days ago") == "created:>2021-11-12T00:00:00Z"
    assert (
        GitHubEventCollectorUCP.get_github_timestamp_format(datetime.datetime(2021, 11, 15, 12, tzinfo=datetime.UTC))
        == "created:>2021-11-15T12:00:00Z"
    )
    with pytest.raises(TypeError, match="after is not a valid time"):
        GitHubEventCollectorUCP.get_github_timestamp_format("foo")


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({}, ["Audit logs"]),
        ({"event_types": None}, ["Audit logs"]),
        ({"event_types": ["Audit logs", "Dependabot alerts"]}, ["Audit logs", "Dependabot alerts"]),
        ({"event_types": "Code scanning alerts"}, ["Code scanning alerts"]),
    ],
)
def test_get_event_types(params, expected):
    """Given: the event_types param unset, None (UCP), a list or a string
    When: resolving the selected event types
    Then: audit logs are the default, otherwise the selection is returned as a list
    """
    assert GitHubEventCollectorUCP.get_event_types(params) == expected


@pytest.mark.parametrize(
    ("limit", "count", "expected"),
    [(None, 1, 1000), ("5000", 1, 1000), ("1000", 2, 500), ("1000", 3, 300), ("1000", 4, 200), ("50", 4, 50)],
)
def test_get_per_type_limit(limit, count, expected):
    """Given: a configured limit and a number of selected event types
    When: computing the per-type limit
    Then: it is min(limit, floor(10 / N) * 100), with a default of 1000
    """
    assert GitHubEventCollectorUCP.get_per_type_limit(limit, count) == expected


@pytest.mark.parametrize("url", [ORG_URL, f"{ORG_URL}/", ORG_AUDIT_LOG_URL, f"{ORG_AUDIT_LOG_URL}/"])
def test_get_account_url(url):
    """Given: an organization URL, with or without a trailing slash or the earlier `/audit-log` suffix
    When: reading the configured URL
    Then: the organization URL is returned without the suffix
    """
    assert GitHubEventCollectorUCP.get_account_url({"url": url}) == ORG_URL


def test_parse_org_url():
    """Given: an organization and an enterprise URL
    When: deriving the base URL and organization
    Then: the organization URL is parsed and the enterprise URL raises a clear error
    """
    assert GitHubEventCollectorUCP.parse_org_url(ORG_URL) == (BASE_URL_collector, "my-org")
    with pytest.raises(GitHubEventCollectorUCP.DemistoException, match="organization URL"):
        GitHubEventCollectorUCP.parse_org_url(ENTERPRISE_URL)


@pytest.mark.parametrize(
    ("updated_at", "expected_status", "expected_time"),
    [
        (None, "new", "2026-01-01T00:00:00Z"),
        ("2026-01-01T00:00:00Z", "new", "2026-01-01T00:00:00Z"),
        ("2026-01-02T00:00:00Z", "updated", "2026-01-02T00:00:00Z"),
    ],
)
def test_to_alert_event(updated_at, expected_status, expected_time):
    """Given: alerts with a missing, equal and later updated_at
    When: building the alert row
    Then: the raw alert is nested under 'alert', and _time / _ENTRY_STATUS follow the design rules
    """
    alert = make_alert(1, updated_at)
    assert GitHubEventCollectorUCP.to_alert_event(alert, "dependabot_alert", GitHubEventCollectorUCP.get_alert_time(alert)) == {
        "alert": alert,
        "_source_log_type": "dependabot_alert",
        "_time": expected_time,
        "_ENTRY_STATUS": expected_status,
    }


def test_fetch_audit_logs_pages_by_last_timestamp():
    """Given: two audit-log pages followed by an empty page
    When: fetching audit logs with a limit of 3
    Then: each next request filters after the last @timestamp, the limit applies, and the rows are returned as received
    """
    client = FakeClient(
        [
            ([{"@timestamp": 1636934400000, "created_at": 1636934399000}, {"@timestamp": 1636934460000}], None),
            ([{"@timestamp": 1636934520000}, {"@timestamp": 1636934580000}], None),
        ]
    )
    events = GitHubEventCollectorUCP.fetch_audit_logs(client, ORG_AUDIT_LOG_URL, "all", 1636934400000, 3)
    assert events == [
        {"@timestamp": 1636934400000, "created_at": 1636934399000},
        {"@timestamp": 1636934460000},
        {"@timestamp": 1636934520000},
    ]
    assert client.calls[0] == (
        ORG_AUDIT_LOG_URL,
        {"include": "all", "order": "asc", "per_page": 100, "phrase": "created:>2021-11-15T00:00:00Z"},
    )
    assert client.calls[1][1]["phrase"] == "created:>2021-11-15T00:01:00Z"


@freeze_time("2026-02-01T00:00:00Z")
def test_fetch_alerts_first_fetch_sets_checkpoint():
    """Given: an alert type with no state
    When: fetch-events fetches it
    Then: no API call is made and the checkpoint is set to the current time
    """
    client = FakeClient([])
    events, state = GitHubEventCollectorUCP.fetch_alerts(client, BASE_URL_collector, "my-org", "Dependabot alerts", None, 1000)
    assert events == []
    assert state == {"checkpoint": "2026-02-01T00:00:00Z", "ids": {}}
    assert client.calls == []


def test_fetch_alerts_first_page_for_get_events():
    """Given: an alert type with no state and show_first_page (github-get-events)
    When: fetching it
    Then: one call fetches the first page, most recently updated first and capped by the limit, and no state is returned
    """
    page = [make_alert(3, "2026-01-09T00:00:00Z"), make_alert(2, "2026-01-08T00:00:00Z"), make_alert(1, None)]
    client = FakeClient([(page, "https://api.github.com/next")])
    events, state = GitHubEventCollectorUCP.fetch_alerts(
        client, BASE_URL_collector, "my-org", "Secret scanning alerts", None, 2, show_first_page=True
    )
    assert [event["alert"]["number"] for event in events] == [3, 2]
    assert state == {}
    assert client.calls == [
        (
            f"{BASE_URL_collector}/orgs/my-org/secret-scanning/alerts",
            {"sort": "updated", "direction": "desc", "per_page": 2, "hide_secret": "true"},
        )
    ]


def test_fetch_alerts_stops_at_checkpoint_and_dedups():
    """Given: a state with a checkpoint and an already-sent alert at the checkpoint
    When: fetching secret scanning alerts newest first
    Then: hide_secret=true is sent, the duplicate and older alerts are skipped,
          and the checkpoint moves to the newest alert with only its identity kept
    """
    sent = make_alert(1, "2026-01-05T00:00:00Z")
    state = {
        "checkpoint": "2026-01-05T00:00:00Z",
        "ids": {GitHubEventCollectorUCP.get_alert_identity(sent): "2026-01-05T00:00:00Z"},
    }
    newest = make_alert(2, "2026-01-07T00:00:00Z")
    client = FakeClient([([newest, sent, make_alert(3, "2026-01-04T00:00:00Z")], "https://next")])

    events, new_state = GitHubEventCollectorUCP.fetch_alerts(
        client, BASE_URL_collector, "my-org", "Secret scanning alerts", state, 1000
    )

    assert [event["alert"]["number"] for event in events] == [2]
    assert client.calls == [
        (
            f"{BASE_URL_collector}/orgs/my-org/secret-scanning/alerts",
            {"sort": "updated", "direction": "desc", "per_page": 100, "hide_secret": "true"},
        )
    ]
    assert new_state == {
        "checkpoint": "2026-01-07T00:00:00Z",
        "ids": {GitHubEventCollectorUCP.get_alert_identity(newest): "2026-01-07T00:00:00Z"},
    }


def test_fetch_alerts_budget_used_then_resumes():
    """Given: a call budget of one page and more pages before the checkpoint
    When: fetching twice
    Then: the first fetch stores the next URL and a pending checkpoint, and the second fetch continues
          from that URL and promotes the pending checkpoint once the old checkpoint is reached
    """
    state = {"checkpoint": "2026-01-01T00:00:00Z", "ids": {}}
    page1 = [make_alert(3, "2026-01-09T00:00:00Z"), make_alert(2, "2026-01-08T00:00:00Z")]
    next_url = "https://api.github.com/next?after=CURSOR"
    client = FakeClient([(page1, next_url)])

    events, state = GitHubEventCollectorUCP.fetch_alerts(client, BASE_URL_collector, "my-org", "Code scanning alerts", state, 100)

    assert len(events) == 2
    assert state == {
        "checkpoint": "2026-01-01T00:00:00Z",
        "pending_checkpoint": "2026-01-09T00:00:00Z",
        "next_url": next_url,
        "ids": {GitHubEventCollectorUCP.get_alert_identity(alert): alert["updated_at"] for alert in page1},
    }

    client = FakeClient([([make_alert(1, "2026-01-02T00:00:00Z"), make_alert(0, "2025-12-31T00:00:00Z")], None)])
    events, state = GitHubEventCollectorUCP.fetch_alerts(client, BASE_URL_collector, "my-org", "Code scanning alerts", state, 100)

    assert [event["alert"]["number"] for event in events] == [1]
    assert client.calls == [(next_url, None)]
    assert state == {
        "checkpoint": "2026-01-09T00:00:00Z",
        "ids": {GitHubEventCollectorUCP.get_alert_identity(page1[0]): "2026-01-09T00:00:00Z"},
    }


def test_collect_events_audit_and_alerts():
    """Given: audit logs and Dependabot alerts selected, with saved alert state
    When: collecting events
    Then: the audit checkpoint is taken from audit rows only, the audit rows get _source_log_type and _time (from
          created_at, or @timestamp when it is missing), and the alert state is updated
    """
    client = FakeClient(
        [
            ([{"@timestamp": 1619510200000, "created_at": 1619510199000}, {"@timestamp": 1619510300000}], None),
            ([], None),
            ([make_alert(1, "2026-01-03T00:00:00Z")], None),
        ]
    )
    params = {"url": ORG_URL, "event_types": ["Audit logs", "Dependabot alerts"]}
    last_run = {"after": 1619510000000, "alerts_state": {"Dependabot alerts": {"checkpoint": "2026-01-01T00:00:00Z", "ids": {}}}}

    audit, alerts, new_last_run, _ = GitHubEventCollectorUCP.collect_events(client, params, last_run)

    assert [(event["_source_log_type"], event["_time"]) for event in audit] == [
        ("audit", "2021-04-27T07:56:39Z"),
        ("audit", "2021-04-27T07:58:20Z"),
    ]
    assert [event["_source_log_type"] for event in alerts] == ["dependabot_alert"]
    assert new_last_run["after"] == 1619510300000
    assert new_last_run["alerts_state"]["Dependabot alerts"]["checkpoint"] == "2026-01-03T00:00:00Z"


def test_collect_events_alerts_only_keeps_audit_checkpoint_and_drops_deselected_state():
    """Given: only code scanning alerts selected, a saved audit checkpoint and state for a deselected alert type
    When: collecting events (first fetch of code scanning)
    Then: the audit log is not called, its checkpoint is kept, and only the selected type keeps state
    """
    client = FakeClient([])
    params = {"url": ORG_URL, "event_types": ["Code scanning alerts"]}
    last_run = {"after": 1619510000000, "alerts_state": {"Dependabot alerts": {"checkpoint": "2026-01-01T00:00:00Z", "ids": {}}}}

    audit, alerts, new_last_run, _ = GitHubEventCollectorUCP.collect_events(client, params, last_run)

    assert audit == alerts == []
    assert client.calls == []
    assert new_last_run["after"] == 1619510000000
    assert list(new_last_run["alerts_state"]) == ["Code scanning alerts"]


class FailingClient(FakeClient):
    """Raises for every URL that contains one of the failing paths."""

    def __init__(self, responses: list, failing_paths: tuple):
        super().__init__(responses)
        self.failing_paths = failing_paths

    def get_page(self, full_url, params=None):
        if any(path in full_url for path in self.failing_paths):
            raise DemistoException("Error in API call [403] - Forbidden")
        return super().get_page(full_url, params)


@pytest.mark.parametrize(
    ("failing_path", "failed_type", "sent"),
    [("dependabot", "Dependabot alerts", ["audit"]), ("audit-log", "Audit logs", ["dependabot_alert"])],
)
def test_fetch_events_one_failing_type_does_not_stop_the_others(mocker, failing_path, failed_type, sent):
    """Given: audit logs and Dependabot alerts selected, and one of them returning 403
    When: fetching events
    Then: the other type is sent and its state is saved, the failed type keeps its state, and the instance shows the error
    """
    alerts_state = {"Dependabot alerts": {"checkpoint": "2026-01-01T00:00:00Z", "ids": {}}}
    mocker.patch.object(
        GitHubEventCollectorUCP.demisto, "getLastRun", return_value={"after": 1619510000000, "alerts_state": alerts_state}
    )
    set_last_run = mocker.patch.object(GitHubEventCollectorUCP.demisto, "setLastRun")
    health = mocker.patch.object(GitHubEventCollectorUCP.demisto, "updateModuleHealth")
    send = mocker.patch.object(GitHubEventCollectorUCP, "send_events_to_xsiam")
    response = {
        "dependabot": [([{"@timestamp": 1619510300000}], None), ([], None)],
        "audit-log": [([make_alert(1, "2026-01-03T00:00:00Z")], None)],
    }[failing_path]
    client = FailingClient(response, (failing_path,))

    GitHubEventCollectorUCP.fetch_events_command(client, {"url": ORG_URL, "event_types": ["Audit logs", "Dependabot alerts"]})

    assert [event["_source_log_type"] for event in send.call_args[0][0]] == sent
    new_last_run = set_last_run.call_args[0][0]
    if failed_type == "Audit logs":
        assert new_last_run["after"] == 1619510000000
        assert new_last_run["alerts_state"]["Dependabot alerts"]["checkpoint"] == "2026-01-03T00:00:00Z"
    else:
        assert new_last_run == {"after": 1619510300000, "alerts_state": alerts_state}
    assert f"{failed_type}: Error in API call [403]" in health.call_args[0][0]
    assert health.call_args[1] == {"is_error": True}


def test_fetch_events_all_types_failing_raises(mocker):
    """Given: every selected event type returning 403
    When: fetching events
    Then: an error is raised, and nothing is sent or saved
    """
    mocker.patch.object(GitHubEventCollectorUCP.demisto, "getLastRun", return_value={})
    set_last_run = mocker.patch.object(GitHubEventCollectorUCP.demisto, "setLastRun")
    send = mocker.patch.object(GitHubEventCollectorUCP, "send_events_to_xsiam")
    with pytest.raises(DemistoException, match="403"):
        GitHubEventCollectorUCP.fetch_events_command(FailingClient([], ("audit-log",)), {"url": ORG_URL})
    send.assert_not_called()
    set_last_run.assert_not_called()


@pytest.mark.parametrize(("limit", "page_sizes"), [(50, [50]), (100, [100]), (150, [75, 75]), (1000, [100] * 10)])
def test_fetch_alerts_stays_within_the_limit(limit, page_sizes):
    """Given: more new alerts than the limit
    When: fetching alerts
    Then: the requested pages together hold no more alerts than the limit
    """
    client = FakeClient([([], f"https://api.github.com/next{number}") for number in range(len(page_sizes))])
    GitHubEventCollectorUCP.fetch_alerts(
        client, BASE_URL_collector, "my-org", "Dependabot alerts", {"checkpoint": "2026-01-01T00:00:00Z"}, limit
    )
    # Later pages use the rel="next" URL, which carries the page size of the first page.
    assert client.calls[0][1]["per_page"] == page_sizes[0]
    assert len(client.calls) == len(page_sizes)
    assert sum(page_sizes) <= limit


@pytest.mark.parametrize("command", ["test-module", "iam-get-user"])
def test_iam_without_organization(mocker, command):
    """Given: the standard connector without an organization name
    When: testing the connection or running an IAM command
    Then: the test passes without an API call, and the command returns a clear error
    """
    mocker.patch.object(GitHubIAMUCP.demisto, "params", return_value={"url": BASE_MOCK_URL, "creds_token": {"password": "token"}})
    mocker.patch.object(GitHubIAMUCP.demisto, "command", return_value=command)
    mocker.patch.object(GitHubIAMUCP.demisto, "args", return_value={})
    request = mocker.patch.object(GitHubIAMUCP.GitHubIAMClient, "_http_request")
    results = mocker.patch.object(GitHubIAMUCP, "return_results")
    error = mocker.patch.object(GitHubIAMUCP, "return_error")
    GitHubIAMUCP.run_github_iam()
    request.assert_not_called()
    if command == "test-module":
        results.assert_called_once_with("ok")
        error.assert_not_called()
    else:
        assert "organization name is required" in error.call_args[0][0]


def test_test_module_alert_type_with_enterprise_url():
    """Given: an enterprise Server URL with an alert type selected
    When: testing the connection
    Then: the test fails with a clear error before any API call
    """
    client = FakeClient([])
    with pytest.raises(GitHubEventCollectorUCP.DemistoException, match="organization URL"):
        GitHubEventCollectorUCP.github_event_collector_test_module(
            client, {"url": ENTERPRISE_URL, "event_types": ["Audit logs", "Dependabot alerts"]}
        )
    assert client.calls == []


def test_test_module_checks_each_selected_type():
    """Given: audit logs and secret scanning alerts selected with an organization URL
    When: testing the connection
    Then: one call is made per selected type, with hide_secret=true for secret scanning
    """
    client = FakeClient([([], None), ([], None)])
    params = {"url": ORG_URL, "event_types": ["Audit logs", "Secret scanning alerts"]}
    assert GitHubEventCollectorUCP.github_event_collector_test_module(client, params) == "ok"
    assert client.calls == [
        (ORG_AUDIT_LOG_URL, {"include": "all", "per_page": 1}),
        (f"{BASE_URL_collector}/orgs/my-org/secret-scanning/alerts", {"per_page": 1, "hide_secret": "true"}),
    ]


def test_get_events_command_saves_no_state(mocker):
    """Given: no saved state and Dependabot alerts selected
    When: running github-get-events
    Then: the first page is returned and the last run is not touched
    """
    mocker.patch.object(GitHubEventCollectorUCP.demisto, "getLastRun", return_value={})
    set_last_run = mocker.patch.object(GitHubEventCollectorUCP.demisto, "setLastRun")
    client = FakeClient([([make_alert(1, "2026-01-03T00:00:00Z")], None)])
    result = GitHubEventCollectorUCP.get_events_command(client, {"url": ORG_URL, "event_types": ["Dependabot alerts"]}, {})
    assert len(result.outputs) == 1
    assert result.outputs_key_field is None
    set_last_run.assert_not_called()


def test_get_events_command_time_range_and_limit(mocker):
    """Given: a saved last run, and start_time, end_time and limit arguments
    When: running github-get-events for audit logs and Dependabot alerts
    Then: only events inside the range are returned, up to the limit per type, and the last run is ignored
    """
    mocker.patch.object(
        GitHubEventCollectorUCP.demisto, "getLastRun", return_value={"after": 1, "alerts_state": {"Dependabot alerts": {}}}
    )
    base_ms = 1767225600000  # 2026-01-01T00:00:00Z
    audit = [{"@timestamp": base_ms + offset} for offset in (-500, 0, 86400000, 86400001)]
    client = FakeClient(
        [
            (audit, None),
            ([make_alert(5, "2026-01-03T00:00:00Z")], "https://api.github.com/next"),  # newer than the end time
            (
                [
                    make_alert(4, "2026-01-02T00:00:00Z"),
                    make_alert(3, "2026-01-01T12:00:00Z"),
                    make_alert(2, "2026-01-01T06:00:00Z"),
                    make_alert(1, "2025-12-31T00:00:00Z"),
                ],
                None,
            ),
        ]
    )
    params = {"url": ORG_URL, "event_types": ["Audit logs", "Dependabot alerts"]}
    args = {"start_time": "2026-01-01T00:00:00Z", "end_time": "2026-01-02T02:00:00+02:00", "limit": "4"}
    outputs = GitHubEventCollectorUCP.get_events_command(client, params, args).outputs
    assert [event["@timestamp"] for event in outputs if "@timestamp" in event] == [base_ms, base_ms + 86400000]
    assert [event["alert"]["number"] for event in outputs if "alert" in event] == [4, 3, 2]
    assert client.calls[0][1]["phrase"] == "created:>2025-12-31T23:59:59Z"


def test_get_events_command_limit_with_saved_state(mocker):
    """Given: a saved alert checkpoint and a limit lower than the page size
    When: running github-get-events
    Then: no more alerts than the limit are returned
    """
    state = {"checkpoint": "2026-01-01T00:00:00Z", "ids": {}}
    mocker.patch.object(
        GitHubEventCollectorUCP.demisto, "getLastRun", return_value={"alerts_state": {"Dependabot alerts": state}}
    )
    client = FakeClient([([make_alert(number, "2026-01-02T00:00:00Z") for number in range(3)], None)])
    params = {"url": ORG_URL, "event_types": ["Dependabot alerts"]}
    assert len(GitHubEventCollectorUCP.get_events_command(client, params, {"limit": "2"}).outputs) == 2


@pytest.mark.parametrize(
    ("args", "error"),
    [
        ({"end_time": "2026-01-01T00:00:00Z"}, "requires the start_time"),
        ({"start_time": "2026-01-02T00:00:00Z", "end_time": "2026-01-01T00:00:00Z"}, "must be earlier"),
        ({"start_time": "not a time"}, "Invalid date"),
        ({"limit": "0"}, "positive number"),
    ],
)
def test_get_events_command_invalid_arguments(mocker, args, error):
    """Given: invalid github-get-events arguments
    When: running the command
    Then: a clear error is raised and no API call is made
    """
    mocker.patch.object(GitHubEventCollectorUCP.demisto, "getLastRun", return_value={})
    client = FakeClient([])
    with pytest.raises((DemistoException, ValueError), match=error):
        GitHubEventCollectorUCP.get_events_command(client, {"url": ORG_URL}, args)
    assert client.calls == []


@pytest.mark.parametrize(("insecure", "expected_verify"), [(True, False), ("true", False), (False, True), (None, True)])
def test_build_client_verify_is_not_insecure(mocker, insecure, expected_verify):
    """Given: the 'insecure' param ("Trust any certificate (not secure)") checked, unchecked or unset
    When: building the client
    Then: certificates are verified unless the box is checked
    """
    mocker.patch.object(GitHubEventCollectorUCP, "should_use_ucp_auth", return_value=False)
    mocker.patch.object(GitHubEventCollectorUCP.GitHubClient, "__init__", return_value=None)
    GitHubEventCollectorUCP.build_client({"url": ORG_URL, "auth_credendtials": {"password": "token"}, "insecure": insecure})
    assert GitHubEventCollectorUCP.GitHubClient.__init__.call_args.kwargs["verify"] is expected_verify


LEGACY_PARAMS = {
    "url": "https://api.github.com/orgs/my-org/audit-log",
    "auth_credendtials": {"password": "token"},
    "limit": "2",
    "include": "web",
}


def run_legacy_collector(mocker, requests_mock, command, pages, params=None, args=None, last_run=None):
    """Runs the original GitHub Event Collector's entry point and returns its server calls and the API mock."""
    mocker.patch.object(GitHubApiModule, "should_use_ucp_auth", return_value=False)
    mocker.patch.object(demisto, "command", return_value=command)
    mocker.patch.object(demisto, "params", return_value=LEGACY_PARAMS | (params or {}))
    mocker.patch.object(demisto, "args", return_value=args or {})
    mocker.patch.object(demisto, "getLastRun", return_value=last_run or {})
    api = requests_mock.get(LEGACY_PARAMS["url"], [{"json": page} for page in pages])
    return {
        "api": api,
        "send": mocker.patch.object(GitHubApiModule, "send_events_to_xsiam"),
        "set_last_run": mocker.patch.object(demisto, "setLastRun"),
        "results": mocker.patch.object(GitHubApiModule, "return_results"),
        "run": GitHubApiModule.run_github_audit_log_collector(),
    }


def test_legacy_collector_fetch_keeps_dataset_and_rows(mocker, requests_mock):
    """Given: an instance of the original event collector with a limit of 2 and three available events
    When: fetch-events runs
    Then: the unchanged rows go to the github-audit product, the checkpoint is the last sent row,
          and no X-GitHub-Api-Version header is sent
    """
    page = [{"@timestamp": ts, "action": "a"} for ts in (1619510200000, 1619510300000, 1619510400000)]
    mocks = run_legacy_collector(mocker, requests_mock, "fetch-events", [page], last_run={"after": 1619510100000})
    mocks["send"].assert_called_once_with(page[:2], vendor="github", product="github-audit")
    mocks["set_last_run"].assert_called_once_with({"after": 1619510300000})
    request = mocks["api"].request_history[0]
    assert request.qs == {"include": ["web"], "order": ["asc"], "per_page": ["100"], "phrase": ["created:>2021-04-27t07:55:00z"]}
    assert request.headers["Authorization"] == "Bearer token"
    assert "X-GitHub-Api-Version" not in request.headers


def test_legacy_collector_no_events_keeps_last_run(mocker, requests_mock):
    """Given: no new events
    When: fetch-events runs
    Then: the last run is not changed
    """
    mocks = run_legacy_collector(mocker, requests_mock, "fetch-events", [[]], last_run={"after": 1619510100000})
    mocks["set_last_run"].assert_not_called()


@pytest.mark.parametrize("should_push", ["True", "False"])
def test_legacy_collector_get_events_keeps_outputs(mocker, requests_mock, should_push):
    """Given: github-get-events of the original event collector
    When: it runs with an empty limit and should_push_events true or false
    Then: all pages are returned under Github.Logs, and are sent only when should_push_events is true
    """
    pages = [[{"@timestamp": 1619510200000}], [{"@timestamp": 1619510300000}], []]
    mocks = run_legacy_collector(
        mocker, requests_mock, "github-get-events", pages, params={"limit": None}, args={"should_push_events": should_push}
    )
    result = mocks["results"].call_args[0][0]
    assert (result.outputs_prefix, result.outputs_key_field) == ("Github.Logs", "@timestamp")
    assert result.outputs == pages[0] + pages[1]
    assert mocks["send"].called is (should_push == "True")
    mocks["set_last_run"].assert_not_called()
