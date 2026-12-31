import importlib
import json
from pathlib import Path

import demistomock as demisto
import httpx
import pytest
from CommonServerPython import DemistoException, EntryType

API = "https://automatio.ai/api/v1/"


def load(name):
    file_path = Path(__file__).parent / "test_data" / f"{name}.json"
    with open(file_path) as file:
        return json.load(file)


class FakeServer:
    """Answers below the HTTP client, so a test sees each request as it would leave the machine."""

    def __init__(self):
        self.answers = {}
        self.requests = []

    def on(self, method, url, status=200, **answer):
        """An answer is what httpx.Response takes, or an exception under the name error."""
        self.answers[(method, url)] = (status, answer)

    async def handle(self, request):
        self.requests.append(request)
        status, answer = self.answers[(request.method, str(request.url))]
        if "error" in answer:
            raise answer["error"]
        return httpx.Response(status, **answer)

    def sent(self, method, url):
        return [request for request in self.requests if (request.method, str(request.url)) == (method, url)]


@pytest.fixture
def server(mocker):
    fake = FakeServer()

    async def handle(_transport, request):
        return await fake.handle(request)

    mocker.patch.object(httpx.AsyncHTTPTransport, "handle_async_request", handle)
    # ContentClient logs each failed request here, and the mock of demisto would print it.
    log = mocker.patch.object(demisto, "error")
    yield fake
    assert "made-up-key" not in str(log.call_args_list)


@pytest.fixture
def client():
    from Automatio import Client

    return Client(base_url=API, api_key="made-up-key", verify=True, proxy=False)


def test_module_reads_the_key(client, server):
    """
    Given a key the API accepts, when the instance is tested, then the key's record is read and nothing is spent.
    """
    from Automatio import test_module as run_test_module

    server.on("GET", API + "me", json={"key": {"id": "1"}})
    assert run_test_module(client) == "ok"
    (request,) = server.requests
    assert request.headers["Authorization"] == "Bearer made-up-key"
    assert request.headers["User-Agent"].startswith("automatio-xsoar/")


@pytest.mark.parametrize(
    "status, body, expected",
    [
        (401, {"error": "Invalid API key"}, "rejected the API key"),
        (402, {"error": "No credits left.", "remedy": {"action": "Add credits."}}, "402: No credits left. Add credits."),
        (403, {"error": "Not allowed.", "remedy": {"action": "Not allowed."}}, "403: Not allowed.$"),
        (429, {"error": "Slow down."}, "^Slow down.$"),
        (502, None, "^Automatio API error 502: Bad Gateway$"),
    ],
)
def test_errors_show_the_reason(client, server, status, body, expected):
    """
    Given an error answer, when a command calls the API, then the person reads the API's reason and what fixes it.
    """
    if body is None:
        server.on("POST", API + "tools/web_search", status=status, text="<html>")
    else:
        server.on("POST", API + "tools/web_search", status=status, json=body)
    from Automatio import web_search_command

    with pytest.raises(DemistoException, match=expected):
        web_search_command(client, {"query": "x"})


@pytest.mark.parametrize(
    "answer",
    [
        {"status": 503, "text": ""},
        {"status": 429, "json": {"error": "Slow down."}},
        {"error": httpx.ReadTimeout("")},
        {"error": httpx.ConnectTimeout("")},
    ],
)
def test_a_call_that_costs_credits_is_sent_once(client, server, answer):
    """
    Given a server that fails, when a command calls it, then the request is not repeated: it may have done the work.
    """
    from Automatio import web_search_command

    server.on("POST", API + "tools/web_search", **answer)
    with pytest.raises(DemistoException):
        web_search_command(client, {"query": "x"})
    assert len(server.requests) == 1


def test_no_answer_and_no_json(client, server):
    from Automatio import web_search_command

    server.on("POST", API + "tools/web_search", error=httpx.ConnectError("Name or service not known"))
    with pytest.raises(DemistoException, match="could not be reached. .*Name or service not known"):
        web_search_command(client, {"query": "x"})
    server.on("POST", API + "tools/web_search", text="<html>")
    with pytest.raises(DemistoException, match="not JSON"):
        web_search_command(client, {"query": "x"})


def test_read_api_key():
    """
    Given a key pasted with a line break inside it, when it is read, then the error does not repeat the key.
    """
    from Automatio import read_api_key

    assert read_api_key({"credentials": {"password": " made-up-key\n"}}) == "made-up-key"
    with pytest.raises(DemistoException, match="Enter your Automatio API key"):
        read_api_key({"credentials": {"password": " "}})
    with pytest.raises(DemistoException) as error:
        read_api_key({"credentials": {"password": "made-up\nkey"}})
    assert "made-up" not in str(error.value)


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


def test_web_search(client, server):
    """
    Given more results than the limit, when the web is searched, then only the first ones come back.
    """
    from Automatio import web_search_command

    server.on("POST", API + "tools/web_search", json=load("web_search"))
    result = web_search_command(client, {"query": "example domains", "country": "us", "limit": "2"})
    assert json.loads(server.requests[0].content) == {"query": "example domains", "country": "us"}
    assert result.outputs["Query"] == "example domains"
    assert [row["Title"] for row in result.outputs["Result"]] == ["IANA-managed Reserved Domains", "Example Domains"]
    assert "Date" not in result.outputs["Result"][0]
    assert result.outputs["Result"][1]["Date"] == "Sep 27, 2026"


def test_web_search_without_results(client, server):
    from Automatio import web_search_command

    server.on("POST", API + "tools/web_search", json={"success": True, "data": {"results": []}})
    result = web_search_command(client, {"query": "nothing"})
    assert result.outputs == {"Query": "nothing", "Result": []}
    assert "No entries" in result.readable_output


def test_tool_that_failed(client, server):
    """
    Given an answer that says the tool failed, when a page is read, then the command fails with that reason.
    """
    from Automatio import page_read_command

    server.on("POST", API + "tools/web_read_url", json={"success": False, "error": "The page did not load."})
    with pytest.raises(DemistoException, match="The page did not load."):
        page_read_command(client, {"url": "https://example.com"})


def test_page_read_keeps_the_page_inert(client, server):
    """
    Given a page whose text holds a code fence, an image and a link, when it is read, then all of it stays inside
    one longer fence, so the War Room neither loads the image nor shows a link.
    """
    from Automatio import page_read_command

    text = "```\n![x](https://example.com/pixel.png)\n[Sign in](https://example.com/login)"
    server.on("POST", API + "tools/web_read_url", json={"success": True, "data": {"title": "T", "content": text}})
    result = page_read_command(client, {"url": "hxxps://example[.]com"})
    assert result.outputs == {"RequestedURL": "https://example.com", "URL": "https://example.com", "Title": "T", "Content": text}
    assert f"\n````\n{text}\n````\n" in result.readable_output


def test_page_screenshot(client, server, monkeypatch, tmp_path):
    """
    Given a screenshot on public storage, when it is fetched, then the picture is returned and the key stays home.
    """
    from Automatio import page_screenshot_command

    monkeypatch.chdir(tmp_path)  # The file entry is written to the working directory.
    answer = load("web_screenshot")
    server.on("POST", API + "tools/web_screenshot", json=answer)
    server.on("GET", answer["data"]["screenshotUrl"], content=b"png")
    summary, file = page_screenshot_command(client, {"url": "example.com", "device": "mobile", "full_page": "true"})
    call, picture = server.requests
    assert json.loads(call.content) == {"url": "https://example.com", "device": "mobile", "fullPage": True}
    assert call.headers["Authorization"] == "Bearer made-up-key"
    assert "Authorization" not in picture.headers
    assert "made-up-key" not in str(picture.headers.raw)
    assert summary.outputs["ScreenshotURL"] == answer["data"]["screenshotUrl"]
    assert file["Type"] == EntryType.IMAGE
    assert file["File"] == "example.com.png"


def test_page_screenshot_that_cannot_be_downloaded(client, server):
    from Automatio import page_screenshot_command

    answer = load("web_screenshot")
    server.on("POST", API + "tools/web_screenshot", json=answer)
    server.on("GET", answer["data"]["screenshotUrl"], status=404, text="gone")
    with pytest.raises(DemistoException, match="could not be downloaded"):
        page_screenshot_command(client, {"url": "example.com"})


def test_page_screenshot_without_picture(client, server):
    from Automatio import page_screenshot_command

    server.on("POST", API + "tools/web_screenshot", json={"success": True, "data": {"title": "T"}})
    with pytest.raises(DemistoException, match="no screenshot"):
        page_screenshot_command(client, {"url": "example.com"})


def test_task_run_starts_then_waits_then_answers(client, server, mocker):
    """
    Given a new task, when the command runs, then it starts one task, polls that same task and returns its answer.
    """
    from Automatio import task_run_command

    mocker.patch.object(demisto, "demistoVersion", return_value={"version": "6.12.0", "buildNumber": "1"})
    server.on("POST", API + "agent", status=202, json={"jobId": "job-1", "status": "running"})
    first = task_run_command({"goal": " Who runs example.com? ", "timeout_in_seconds": "600"}, client)
    body = json.loads(server.requests[0].content)
    assert body["goal"] == "Who runs example.com?"
    assert len(body["idempotencyKey"]) == 36
    assert "model" not in body
    assert "job-1" in first.readable_output
    next_args = first.scheduled_command._args
    assert next_args["task_id"] == "job-1"

    server.on("GET", API + "agent/job-1", json={"jobId": "job-1", "status": "running", "creditsSpent": 1})
    assert task_run_command(next_args, client).scheduled_command

    server.on("GET", API + "agent/job-1", json=load("task"))
    done = task_run_command(next_args, client)
    assert len(server.sent("POST", API + "agent")) == 1
    assert done.scheduled_command is None
    assert done.outputs["Status"] == "completed"
    assert done.outputs["Goal"] == "Who runs example.com?"
    assert "### Answer\nIANA runs example.com." in done.readable_output


def test_task_run_keeps_the_times_the_analyst_gave(server, mocker):
    """
    Given an interval and a timeout in the command, when the task still runs, then the next check follows them.
    """
    import Automatio

    mocker.patch.object(demisto, "args", return_value={"interval_in_seconds": "40", "timeout_in_seconds": "600"})
    mocker.patch.object(demisto, "demistoVersion", return_value={"version": "6.12.0", "buildNumber": "1"})
    server.on("GET", API + "agent/job-1", json={"jobId": "job-1", "status": "running"})
    try:
        module = importlib.reload(Automatio)
        client = module.Client(base_url=API, api_key="made-up-key", verify=True, proxy=False)
        result = module.task_run_command({"task_id": "job-1", **demisto.args()}, client)
        assert result.scheduled_command._next_run == "40"
        assert result.scheduled_command._timeout == "600"
    finally:
        mocker.stopall()
        importlib.reload(Automatio)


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
def test_task_get_says_what_happened(client, server, task, note):
    from Automatio import task_get_command

    server.on("GET", API + "agent/job-1", json={"jobId": "job-1", "creditsSpent": 5, **task})
    result = task_get_command(client, {"task_id": "job-1"})
    assert note in result.readable_output
    assert result.outputs["ID"] == "job-1"


def test_task_waiting_for_an_answer_ends_the_polling(client, server, mocker):
    from Automatio import task_run_command

    mocker.patch.object(demisto, "demistoVersion", return_value={"version": "6.12.0", "buildNumber": "1"})
    server.on("GET", API + "agent/job-1", json={"jobId": "job-1", "status": "awaiting_input"})
    result = task_run_command({"goal": "x", "task_id": "job-1"}, client)
    assert result.scheduled_command is None
    assert result.outputs["Status"] == "awaiting_input"


def test_task_cancel(client, server):
    from Automatio import task_cancel_command

    server.on("POST", API + "agent/job-1/cancel", json={"jobId": "job-1", "status": "cancelled", "cancelled": True})
    assert "The task was cancelled." in task_cancel_command(client, {"task_id": "job-1"}).readable_output
    assert len(server.requests) == 1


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
