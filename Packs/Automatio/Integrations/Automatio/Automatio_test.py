import json

import demistomock as demisto
import pytest
from CommonServerPython import DemistoException, EntryType

API = "https://automatio.ai/api/v1/"


def load(name):
    with open(f"test_data/{name}.json") as file:
        return json.load(file)


@pytest.fixture
def client():
    from Automatio import Client

    return Client(base_url=API, api_key="made-up-key", verify=True, proxy=False)


def test_module_reads_the_key(client, requests_mock):
    """
    Given a key the API accepts, when the instance is tested, then the key's record is read and nothing is spent.
    """
    from Automatio import test_module as run_test_module

    call = requests_mock.get(API + "me", json={"key": {"id": "1"}})
    assert run_test_module(client) == "ok"
    assert call.last_request.headers["Authorization"] == "Bearer made-up-key"
    assert call.last_request.headers["User-Agent"].startswith("automatio-xsoar/")


@pytest.mark.parametrize(
    "status, body, expected",
    [
        (401, {"error": "Invalid API key"}, "rejected the API key"),
        (402, {"error": "No credits left.", "remedy": {"action": "Add credits."}}, "402: No credits left. Add credits."),
        (403, {"error": "Not allowed.", "remedy": {"action": "Not allowed."}}, "403: Not allowed.$"),
        (429, {"error": "Slow down."}, "^Slow down.$"),
        (502, None, "Automatio API error 502"),
    ],
)
def test_errors_show_the_reason(client, requests_mock, status, body, expected):
    """
    Given an error answer, when a command calls the API, then the person reads the API's reason and what fixes it.
    """
    if body is None:
        requests_mock.post(API + "tools/web_search", status_code=status, text="<html>", reason="Bad Gateway")
    else:
        requests_mock.post(API + "tools/web_search", status_code=status, json=body)
    from Automatio import web_search_command

    with pytest.raises(DemistoException, match=expected):
        web_search_command(client, {"query": "x"})


@pytest.mark.parametrize(
    "value, expected",
    [
        ("https://example.com/a?b=c", "https://example.com/a?b=c"),
        ("example.com", "https://example.com"),
        ("hxxps://example[.]com/login", "https://example.com/login"),
        ("hXXp://www(.)example[dot]com", "http://www.example.com"),
        ("hxxps[://]example[.]com", "https://example.com"),
        ("http[:]//example.com", "http://example.com"),
    ],
)
def test_web_url_accepts_defanged(value, expected):
    from Automatio import web_url

    assert web_url(value) == expected


@pytest.mark.parametrize("value", ["", None, "ftp://example.com", "javascript://example.com", "localhost", "https://"])
def test_web_url_refuses(value):
    from Automatio import web_url

    with pytest.raises(ValueError, match="is not a web address"):
        web_url(value)


def test_web_search(client, requests_mock):
    """
    Given more results than the limit, when the web is searched, then only the first ones come back.
    """
    from Automatio import web_search_command

    call = requests_mock.post(API + "tools/web_search", json=load("web_search"))
    result = web_search_command(client, {"query": "example domains", "country": "us", "limit": "2"})
    assert call.last_request.json() == {"query": "example domains", "country": "us"}
    assert result.outputs["Query"] == "example domains"
    assert [row["Title"] for row in result.outputs["Result"]] == ["IANA-managed Reserved Domains", "Example Domains"]
    assert "Date" not in result.outputs["Result"][0]
    assert result.outputs["Result"][1]["Date"] == "Sep 27, 2026"


def test_web_search_without_results(client, requests_mock):
    from Automatio import web_search_command

    requests_mock.post(API + "tools/web_search", json={"success": True, "data": {"results": []}})
    result = web_search_command(client, {"query": "nothing"})
    assert result.outputs == {"Query": "nothing", "Result": []}
    assert "No entries" in result.readable_output


def test_tool_that_failed(client, requests_mock):
    """
    Given an answer that says the tool failed, when a page is read, then the command fails with that reason.
    """
    from Automatio import page_read_command

    requests_mock.post(API + "tools/web_read_url", json={"success": False, "error": "The page did not load."})
    with pytest.raises(DemistoException, match="The page did not load."):
        page_read_command(client, {"url": "https://example.com"})


def test_page_read_keeps_the_page_inert(client, requests_mock):
    """
    Given a page whose text holds a code fence, an image and a link, when it is read, then all of it stays inside
    one longer fence, so the War Room neither loads the image nor shows a link.
    """
    from Automatio import page_read_command

    text = "```\n![x](https://example.com/pixel.png)\n[Sign in](https://example.com/login)"
    requests_mock.post(API + "tools/web_read_url", json={"success": True, "data": {"title": "T", "content": text}})
    result = page_read_command(client, {"url": "hxxps://example[.]com"})
    assert result.outputs == {"RequestedURL": "https://example.com", "URL": "https://example.com", "Title": "T", "Content": text}
    assert f"\n````\n{text}\n````\n" in result.readable_output


def test_page_screenshot(client, requests_mock):
    """
    Given a screenshot on public storage, when it is fetched, then the picture is returned and the key stays home.
    """
    from Automatio import page_screenshot_command

    answer = load("web_screenshot")
    call = requests_mock.post(API + "tools/web_screenshot", json=answer)
    picture = requests_mock.get(answer["data"]["screenshotUrl"], content=b"png")
    summary, file = page_screenshot_command(client, {"url": "example.com", "device": "mobile", "full_page": "true"})
    assert call.last_request.json() == {"url": "https://example.com", "device": "mobile", "fullPage": True}
    assert "Authorization" not in picture.last_request.headers
    assert summary.outputs["ScreenshotURL"] == answer["data"]["screenshotUrl"]
    assert file["Type"] == EntryType.IMAGE
    assert file["File"] == "example.com.png"


def test_page_screenshot_without_picture(client, requests_mock):
    from Automatio import page_screenshot_command

    requests_mock.post(API + "tools/web_screenshot", json={"success": True, "data": {"title": "T"}})
    with pytest.raises(DemistoException, match="no screenshot"):
        page_screenshot_command(client, {"url": "example.com"})


def test_task_run_starts_then_waits_then_answers(client, requests_mock, mocker):
    """
    Given a new task, when the command runs, then it starts one task, polls that same task and returns its answer.
    """
    from Automatio import task_run_command

    mocker.patch.object(demisto, "demistoVersion", return_value={"version": "6.12.0", "buildNumber": "1"})
    start = requests_mock.post(API + "agent", status_code=202, json={"jobId": "job-1", "status": "running"})
    first = task_run_command({"goal": " Who runs example.com? ", "timeout_in_seconds": "600"}, client)
    body = start.last_request.json()
    assert body["goal"] == "Who runs example.com?"
    assert len(body["idempotencyKey"]) == 36
    assert "model" not in body
    assert "job-1" in first.readable_output
    next_args = first.scheduled_command._args
    assert next_args["task_id"] == "job-1"

    requests_mock.get(API + "agent/job-1", json={"jobId": "job-1", "status": "running", "creditsSpent": 1})
    assert task_run_command(next_args, client).scheduled_command

    requests_mock.get(API + "agent/job-1", json=load("task"))
    done = task_run_command(next_args, client)
    assert start.call_count == 1
    assert done.scheduled_command is None
    assert done.outputs["Status"] == "completed"
    assert done.outputs["Goal"] == "Who runs example.com?"
    assert "### Answer\nIANA runs example.com." in done.readable_output


@pytest.mark.parametrize(
    "task, note",
    [
        ({"status": "completed", "stoppedEarly": "credit_limit", "result": "Half"}, "reached its credit limit"),
        ({"status": "completed", "stoppedEarly": "a_new_reason", "result": "Half"}, "ended early"),
        ({"status": "completed", "resultWithheld": "google_data", "result": None}, "kept the answer back"),
        ({"status": "awaiting_input"}, "Open the task in Automatio"),
        ({"status": "failed"}, "The task failed."),
        ({"status": "cancelled"}, "The task was cancelled."),
        ({"status": "running"}, "still running"),
    ],
)
def test_task_get_says_what_happened(client, requests_mock, task, note):
    from Automatio import task_get_command

    requests_mock.get(API + "agent/job-1", json={"jobId": "job-1", "creditsSpent": 5, **task})
    result = task_get_command(client, {"task_id": "job-1"})
    assert note in result.readable_output
    assert result.outputs["ID"] == "job-1"


def test_task_waiting_for_an_answer_ends_the_polling(client, requests_mock, mocker):
    from Automatio import task_run_command

    mocker.patch.object(demisto, "demistoVersion", return_value={"version": "6.12.0", "buildNumber": "1"})
    requests_mock.get(API + "agent/job-1", json={"jobId": "job-1", "status": "awaiting_input"})
    result = task_run_command({"goal": "x", "task_id": "job-1"}, client)
    assert result.scheduled_command is None
    assert result.outputs["Status"] == "awaiting_input"


def test_task_cancel(client, requests_mock):
    from Automatio import task_cancel_command

    call = requests_mock.post(API + "agent/job-1/cancel", json={"jobId": "job-1", "status": "cancelled", "cancelled": True})
    assert "The task was cancelled." in task_cancel_command(client, {"task_id": "job-1"}).readable_output
    assert call.call_count == 1


@pytest.mark.parametrize("value", ["", None, "../me", "a/b", "a?b"])
def test_task_id_cannot_change_the_address(client, value):
    from Automatio import task_get_command

    with pytest.raises(ValueError, match="id of a task"):
        task_get_command(client, {"task_id": value})


def test_empty_input(client):
    from Automatio import task_run_command, web_search_command

    with pytest.raises(ValueError, match="search query"):
        web_search_command(client, {"query": " "})
    with pytest.raises(ValueError, match="what the agent should do"):
        task_run_command({"goal": " "}, client)
