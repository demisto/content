import re
import traceback
import uuid
from typing import Any
from urllib.parse import urlparse

import demistomock as demisto  # noqa: F401
import httpx
from CommonServerPython import *  # noqa: F401
from ContentClientApiModule import *  # noqa: F401,F403

USER_AGENT = "automatio-xsoar/1.0.0"
DEFAULT_URL = "https://automatio.ai"
# A screenshot is captured on Automatio's servers and may take over a minute on a slow page.
TOOL_TIMEOUT = 190
ENDED_STATUSES = ("completed", "failed", "cancelled")
# Why a completed task ended before the agent was done. The answer is then only a part of the work.
STOPPED_EARLY = {
    "credit_limit": "The task reached its credit limit, so the answer may be incomplete.",
    "account_credits": "The account ran out of credits, so the answer may be incomplete.",
    "step_limit": "The task reached its step limit, so the answer may be incomplete.",
    "access_ended": "The API key lost its access during the task, so the answer may be incomplete.",
    "answer_cut_off": "The answer was cut off because it was too long.",
}
RESULT_WITHHELD = "Automatio kept the answer back because the task used the account owner's Google data. Read it in Automatio."


class Client(ContentClient):
    """Calls the Automatio API with the key in a header."""

    def __init__(self, base_url: str, api_key: str, verify: bool, proxy: bool):
        headers = {"Authorization": f"Bearer {api_key}", "User-Agent": USER_AGENT, "Accept": "application/json"}
        super().__init__(
            base_url=base_url,
            verify=verify,
            proxy=proxy,
            headers=headers,
            # One attempt only: a repeated POST would do the same work again and charge the account for it again.
            retry_policy=RetryPolicy(max_attempts=1),  # type: ignore[call-arg]
            client_name="Automatio",
            is_multithreaded=False,
            reuse_client=False,
        )
        self._use_proxy = proxy

    def request(self, method: str, path: str, body: dict[str, Any] | None = None, timeout: int = 60) -> dict[str, Any]:
        try:
            data = self._http_request(method, url_suffix=path, json_data=body, timeout=timeout)
        except (ContentClientError, httpx.HTTPError) as error:
            raise api_error(error) from error
        except ValueError as error:
            raise DemistoException("The Automatio API returned a response that is not JSON.") from error
        if not isinstance(data, dict):
            raise DemistoException("The Automatio API returned a response that is not a JSON object.")
        return data

    def tool(self, name: str, body: dict[str, Any]) -> dict[str, Any]:
        answer = self.request("POST", f"tools/{name}", body, timeout=TOOL_TIMEOUT)
        data = answer.get("data")
        if answer.get("success") is not True or not isinstance(data, dict):
            raise DemistoException(f"Automatio could not finish the request: {error_text(answer) or 'no reason was given'}")
        return data

    def picture(self, url: str) -> bytes:
        """Fetches a screenshot from its public storage address.

        It uses a client of its own, because every request of this one carries the API key, whatever its address.
        """
        storage = ContentClient(
            base_url=url,
            verify=self._verify,
            proxy=self._use_proxy,
            headers={"User-Agent": USER_AGENT},
            retry_policy=RetryPolicy(max_attempts=3),  # type: ignore[call-arg]
            client_name="Automatio screenshot",
            is_multithreaded=False,
            reuse_client=False,
        )
        try:
            return storage._http_request("GET", full_url=url, resp_type="content", timeout=60)
        except (ContentClientError, httpx.HTTPError) as error:
            raise DemistoException(f"Automatio took the screenshot, but it could not be downloaded: {error}") from error


def error_text(body: Any) -> str:
    """The API's own reason and, where it names one, what fixes it."""
    if not isinstance(body, dict):
        return ""
    error = body.get("error")
    if isinstance(error, dict):
        error = error.get("message")
    remedy = body.get("remedy")
    action = remedy.get("action") if isinstance(remedy, dict) else None
    return " ".join(dict.fromkeys(str(part) for part in (error, action) if part))


def api_error(error: Exception) -> DemistoException:
    """Turns an error of the HTTP client into the API's own reason."""
    response = getattr(error, "response", None)
    if response is None:
        return DemistoException(f"Automatio did not answer in time or could not be reached. {error}".rstrip(": "))
    try:
        message = error_text(response.json())
    except ValueError:
        message = ""
    if response.status_code == 401:
        return DemistoException("Automatio rejected the API key. Check the key in the instance settings.")
    if response.status_code == 429:
        return DemistoException(message or "Automatio received too many requests. Try again in a minute.")
    return DemistoException(f"Automatio API error {response.status_code}: {message or response.reason_phrase}")


def read_api_key(params: dict[str, Any]) -> str:
    api_key = ((params.get("credentials") or {}).get("password") or "").strip()
    if not api_key:
        raise DemistoException("Enter your Automatio API key in the instance settings.")
    # The HTTP library quotes a header it cannot send, and with it the key, in its error.
    if not re.fullmatch(r"[!-~]+", api_key):
        raise DemistoException("The API key contains a space, a line break or another character that no key has. Paste it again.")
    return api_key


def web_url(value: Any) -> str:
    """Accepts a defanged address (hxxp, [.]) too, because that is how a suspicious one usually arrives."""
    url = str(value or "").strip()
    url = re.sub(r"^hxxp", "http", url, flags=re.IGNORECASE)
    url = re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", url, flags=re.IGNORECASE).replace("[:]", ":").replace("[://]", "://")
    parsed = urlparse(url if "://" in url else f"https://{url}")
    if parsed.scheme not in ("http", "https") or not parsed.hostname or "." not in parsed.hostname:
        raise ValueError(f"{value or 'An empty value'} is not a web address, such as https://example.com.")
    return parsed.geturl()


def test_module(client: Client) -> str:
    # Reads the key's own record. It costs no credits.
    client.request("GET", "me")
    return "ok"


def web_search_command(client: Client, args: dict[str, Any]) -> CommandResults:
    query = str(args.get("query") or "").strip()
    if not query:
        raise ValueError("Enter a search query.")
    limit = arg_to_number(args.get("limit"), arg_name="limit") or 10
    body = {"query": query, "country": args.get("country"), "language": args.get("language")}
    data = client.tool("web_search", assign_params(**body))
    rows = [
        {
            "Title": row.get("title"),
            "URL": row.get("url"),
            "Description": row.get("description"),
            "Date": row.get("date"),
        }
        for row in (data.get("results") or [])[:limit]
        if isinstance(row, dict)
    ]
    outputs = {"Query": query, "Result": [remove_empty_elements(row) for row in rows]}
    return CommandResults(
        outputs_prefix="Automatio.Search",
        outputs_key_field="Query",
        outputs=outputs,
        raw_response=data,
        readable_output=tableToMarkdown(
            f"Automatio web search: {query}", rows, headers=["Title", "URL", "Description", "Date"], removeNull=True
        ),
    )


def page_read_command(client: Client, args: dict[str, Any]) -> CommandResults:
    url = web_url(args.get("url"))
    data = client.tool("web_read_url", {"url": url})
    content = data.get("content") or ""
    outputs = {"RequestedURL": url, "URL": data.get("url") or url, "Title": data.get("title"), "Content": content}
    title = f"Automatio read {outputs['URL']}"
    # The text comes from a page nobody vetted, so it is shown as a code block: its links and images stay inert.
    longest = max((len(run) for run in re.findall(r"`+", content)), default=0)
    fence = "`" * max(3, longest + 1)
    return CommandResults(
        outputs_prefix="Automatio.Page",
        outputs_key_field="RequestedURL",
        outputs=remove_empty_elements(outputs),
        raw_response=data,
        readable_output=(
            tableToMarkdown(title, {"Title": outputs["Title"], "URL": outputs["URL"]}, removeNull=True)
            + f"\n{fence}\n{content or 'The page has no text.'}\n{fence}\n"
        ),
    )


def page_screenshot_command(client: Client, args: dict[str, Any]) -> list[Any]:
    url = web_url(args.get("url"))
    full_page = argToBoolean(args.get("full_page", False))
    data = client.tool("web_screenshot", {"url": url, "device": args.get("device") or "desktop", "fullPage": full_page})
    image_url = data.get("screenshotUrl")
    if not image_url:
        raise DemistoException("Automatio returned no screenshot for this page.")
    image = client.picture(image_url)
    outputs = {
        "RequestedURL": url,
        "URL": data.get("url") or url,
        "Title": data.get("title"),
        "ScreenshotURL": image_url,
        "ExpiresAt": data.get("expiresAt"),
    }
    hostname = re.sub(r"[^a-zA-Z0-9.-]", "_", urlparse(url).hostname or "page")
    summary = CommandResults(
        outputs_prefix="Automatio.Screenshot",
        outputs_key_field="RequestedURL",
        outputs=remove_empty_elements(outputs),
        raw_response=data,
        readable_output=tableToMarkdown(
            f"Automatio screenshot of {url}",
            outputs,
            headers=["URL", "Title", "ExpiresAt"],
            headerTransform=pascalToSpace,
            removeNull=True,
        ),
    )
    return [summary, fileResult(f"{hostname}.png", image, file_type=EntryType.IMAGE)]


def task_result(task: dict[str, Any], goal: str | None = None) -> CommandResults:
    """What the war room and the context get for a task, whatever its state."""
    status = task.get("status")
    notes = []
    if status == "completed" and task.get("stoppedEarly"):
        notes.append(STOPPED_EARLY.get(task["stoppedEarly"], "The task ended early, so the answer may be incomplete."))
    if task.get("resultWithheld"):
        notes.append(RESULT_WITHHELD)
    if status == "awaiting_input":
        notes.append("The agent asks a question or needs an approval. Open the task in Automatio to answer it.")
    if status == "running":
        notes.append("The task is still running. Read it later with automatio-task-get.")
    if status in ("failed", "cancelled"):
        notes.append("The task was cancelled." if status == "cancelled" else "The task failed.")
    outputs = {
        "ID": task.get("jobId"),
        "Status": status,
        "Goal": goal,
        "Result": task.get("result"),
        "StoppedEarly": task.get("stoppedEarly"),
        "CreditsSpent": task.get("creditsSpent"),
        "Model": task.get("model"),
    }
    readable = tableToMarkdown(
        "Automatio task",
        outputs,
        headers=["ID", "Status", "Goal", "CreditsSpent"],
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    if notes:
        readable += "\n" + "\n".join(notes) + "\n"
    if task.get("result"):
        readable += f"\n### Answer\n{task['result']}\n"
    return CommandResults(
        outputs_prefix="Automatio.Task",
        outputs_key_field="ID",
        outputs=remove_empty_elements(outputs),
        raw_response=task,
        readable_output=readable,
    )


# The decorator takes both times only here. A value that is read inside the function does not reach the schedule.
@polling_function(
    name="automatio-task-run",
    interval=arg_to_number(demisto.args().get("interval_in_seconds")) or 15,
    timeout=arg_to_number(demisto.args().get("timeout_in_seconds")) or 1800,
    requires_polling_arg=False,
)
def task_run_command(args: dict[str, Any], client: Client) -> PollResult:
    goal = str(args.get("goal") or "").strip()
    task_id = args.get("task_id")
    if not task_id:
        if not goal:
            raise ValueError("Enter what the agent should do.")
        body = assign_params(
            goal=goal,
            idempotencyKey=str(uuid.uuid4()),
            conversationId=args.get("conversation_id"),
            model=args.get("model"),
        )
        task = client.request("POST", "agent", body)
        task_id = task.get("jobId")
        if not task_id:
            raise DemistoException("Automatio returned no task id.")
        started = True
    else:
        task = client.request("GET", f"agent/{task_id}")
        started = False
    # A question ends the wait too: nobody can answer it here, and the task would stand still until the timeout.
    wait = task.get("status") not in (*ENDED_STATUSES, "awaiting_input")
    return PollResult(
        response=task_result(task, goal),
        continue_to_poll=wait,
        args_for_next_run={**args, "task_id": task_id, "goal": goal, "hide_polling_output": True},
        partial_result=CommandResults(
            readable_output=f"Automatio started task {task_id}. The answer appears here when it is done."
        )
        if started
        else None,
    )


def task_get_command(client: Client, args: dict[str, Any]) -> CommandResults:
    return task_result(client.request("GET", f"agent/{task_id_argument(args)}"))


def task_cancel_command(client: Client, args: dict[str, Any]) -> CommandResults:
    task_id = task_id_argument(args)
    return task_result(client.request("POST", f"agent/{task_id}/cancel", timeout=TOOL_TIMEOUT))


def task_id_argument(args: dict[str, Any]) -> str:
    task_id = str(args.get("task_id") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]+", task_id):
        raise ValueError("Enter the id of a task, as automatio-task-run returned it.")
    return task_id


def main() -> None:  # pragma: no cover
    params = demisto.params()
    command = demisto.command()
    args = demisto.args()
    demisto.debug(f"Command being called is {command}")
    try:
        client = Client(
            base_url=(params.get("url") or DEFAULT_URL).rstrip("/") + "/api/v1/",
            api_key=read_api_key(params),
            verify=not argToBoolean(params.get("insecure", False)),
            proxy=argToBoolean(params.get("proxy", False)),
        )
        if command == "test-module":
            return_results(test_module(client))
        elif command == "automatio-web-search":
            return_results(web_search_command(client, args))
        elif command == "automatio-page-read":
            return_results(page_read_command(client, args))
        elif command == "automatio-page-screenshot":
            return_results(page_screenshot_command(client, args))
        elif command == "automatio-task-run":
            return_results(task_run_command(args, client))
        elif command == "automatio-task-get":
            return_results(task_get_command(client, args))
        elif command == "automatio-task-cancel":
            return_results(task_cancel_command(client, args))
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as e:
        demisto.debug(traceback.format_exc())
        return_error(f"Failed to run {command}: {e}", error=e)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
