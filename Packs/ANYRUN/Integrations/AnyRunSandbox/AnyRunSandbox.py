import asyncio
import json
import re
from collections.abc import AsyncIterator
from contextlib import aclosing, closing, suppress
from datetime import UTC, datetime, timedelta
from html import escape
from time import time as current_time

import aiohttp
from anyrun import RunTimeException
from anyrun.connectors import SandboxConnector
from anyrun.connectors.sandbox.base_connector import BaseSandboxConnector
from anyrun.connectors.sandbox.operation_systems import (
    AndroidConnector,
    LinuxConnector,
    WindowsConnector,
)

import demistomock as demisto
from CommonServerPython import *

VERSION = "PA-XSOAR:2.6.0"

SCORE_TO_VERDICT = {0: "Unknown", 1: "Suspicious", 2: "Malicious"}
XDR_REPUTATION = {0: "UNKNOWN", 1: "SUSPICIOUS", 2: "BAD"}
XDR_ALLOWED_IOC_REPUTATIONS = (1, 2)  # Only Suspicious and Malicious IOCs are pushed to Cortex XDR
XDR_SEVERITY = {0: "INFO", 1: "MEDIUM", 2: "HIGH"}

SCORE_BY_REPUTATION = {
    0: Common.DBotScore.NONE,
    1: Common.DBotScore.SUSPICIOUS,
    2: Common.DBotScore.BAD,
}

ANYRUN_TO_SOAR_INDICATOR = {
    "ip": "IP",
    "url": "URL",
    "domain": "Domain",
    "md5": "File MD5",
    "sha1": "File SHA-1",
    "sha256": "File SHA-256",
}

ANYRUN_TO_XDR_INDICATOR = {
    "ip": "IP",
    "url": "URL",
    "domain": "DOMAIN_NAME",
    "md5": "HASH",
    "sha1": "HASH",
    "sha256": "HASH",
}

XDR_INDICATOR_CLASS = {
    "IP": "IP",
    "URL": "URL",
    "DOMAIN_NAME": "Domain",
    "HASH": "Malware",
}

DEFAULT_ROOT_URL = "any.run"
IOC_EXPIRATION_DAYS = 30
VERDICT_MONITOR_ATTEMPTS = 3
MONITOR_RECONNECT_DELAY_SECONDS = 3
WAIT_COMMAND = "anyrun-wait-for-analysis"
POLL_INTERVAL = 10
STATUS_TIMEOUT = 10
SHORT_FOLLOWUP_WINDOW = 1
REPORT_RESERVE = 2
WAIT_TIMEOUT = 24 * 60 * 60
MAX_READ_FAILURES = 5

DETONATION_PREFIXES = {
    ("file", WindowsConnector): "ANYRUN_DetonateFileWindows",
    ("file", LinuxConnector): "ANYRUN_DetonateFileLinux",
    ("file", AndroidConnector): "ANYRUN_DetonateFileAndroid",
    ("url", WindowsConnector): "ANYRUN_DetonateUrlWindows",
    ("url", LinuxConnector): "ANYRUN_DetonateUrlLinux",
    ("url", AndroidConnector): "ANYRUN_DetonateUrlAndroid",
}


def get_teamspace_parameters(params: dict) -> dict[str, str]:
    """Return instance scope only when Teamspace is enabled."""
    if params.get("enable_teamspace") != "Enabled":
        return {}
    return {name: value for name in ("team_id", "customer_id") if (value := (params.get(name) or "").strip())}


def get_analysis_arguments(params: dict, args: dict) -> dict:
    """Prepare optional tags and resolve Teamspace case selection for a new analysis."""
    analysis_args = args.copy()
    tags = argToList(analysis_args.pop("user_tags", None), transform=lambda tag: str(tag).strip())
    user_tags = ",".join(tag for tag in tags if tag)
    if user_tags:
        analysis_args["user_tags"] = user_tags

    case_id = analysis_args.pop("case_id", None)
    create_case = analysis_args.pop("create_case", False)
    for name in ("team_id", "customer_id", "new_case", "view_as_no_case"):
        analysis_args.pop(name, None)
    if params.get("enable_teamspace") != "Enabled":
        return analysis_args

    case_id = (case_id or "").strip()
    if case_id:
        analysis_args["case_id"] = case_id
    elif argToBoolean(create_case or False):
        analysis_args["new_case"] = True
    else:
        analysis_args["view_as_no_case"] = True
    return analysis_args


def test_module(params: dict) -> str:  # pragma: no cover
    """Performs ANY.RUN API call to verify integration is operational"""
    try:
        with BaseSandboxConnector(
            get_authentication(params),
            trust_env=argToBoolean(params.get("proxy", False)),
            root_url=params.get("root_url") or DEFAULT_ROOT_URL,
            **get_teamspace_parameters(params),
        ) as connector:
            connector.check_authorization()
            return "ok"
    except RunTimeException as exception:
        return str(exception)


def get_authentication(params: dict) -> str:
    """
    Builds API verification data using demisto params

    :param params: Demisto params
    :return: API-KEY verification string
    """
    return f"API-KEY {params.get('credentials', {}).get('password')}"


def get_file_content(args: dict) -> dict:  # pragma: no cover
    entry_id = args.pop("file")
    file_obj = demisto.getFilePath(entry_id)

    filepath = file_obj["path"]
    with open(filepath, "rb") as file:
        args["file_content"] = file.read()

    args["filename"] = file_obj["name"]
    return args


def is_completed(event: dict) -> bool:
    """Only a final event with a finished task can supply a verdict."""
    return event.get("completed") is True and (event.get("task") or {}).get("status") == 100


def needs_report(task: dict) -> bool:
    """A manual stop or expired runtime can leave the monitor without its final event."""
    return bool((task.get("actions") or {}).get("manualclosed") or task.get("status") == 100 or task.get("remaining") == 0)


def status_is_decisive(event: dict, identifier: str, simplify: bool) -> bool:
    """Stop reading on resolution, a terminal event or an unexpected task."""
    if simplify:
        return bool(event.get("task_uuid")) or event.get("status") in ("FAILED", "CANCELED")
    task = event.get("task") or {}
    return bool(
        event.get("error")
        or is_completed(event)
        or task.get("status") == -1
        or task.get("uuid") not in (None, identifier)
        or re.search("cancel|unknown", event.get("message") or "", re.I)
    )


async def latest_status(events: AsyncIterator[dict], identifier: str, simplify: bool, deadline: float) -> dict:
    """A reopened stream can replay an earlier state before delivering the latest one."""
    event: dict = await anext(events, {})
    if status_is_decisive(event, identifier, simplify):
        return event
    # Allow a replayed running event to catch up. Leave time for report confirmation and cleanup.
    if simplify or needs_report(event.get("task") or {}):
        deadline = min(deadline, asyncio.get_running_loop().time() + SHORT_FOLLOWUP_WINDOW)
    with suppress(TimeoutError):
        async with asyncio.timeout_at(deadline):
            async for update in events:
                event = update
                if status_is_decisive(event, identifier, simplify):
                    break
    return event


async def confirm_manual_stop(connector: BaseSandboxConnector, identifier: str, event: dict) -> dict:
    """A close request alone is insufficient. Require a finished report for this exact task."""
    task = event.get("task") or {}
    if event.get("error") or task.get("uuid") != identifier or task.get("status") == -1:
        return event
    if is_completed(event):
        return event
    if not needs_report(task):
        return event
    report = await connector.get_analysis_report_async(identifier, report_format="json")
    data = report.get("data", {}) if isinstance(report, dict) else {}
    analysis = data.get("analysis") or {}
    if data.get("status") != "done" or analysis.get("uuid") != identifier:
        return event
    verdict = demisto.get(analysis, "scores.verdict.threatLevelText")
    return {"completed": True, "task": {"uuid": identifier, "status": 100, "scores": {"verdict": {"text": verdict}}}}


async def read_status(params: dict, identifier: str, simplify: bool) -> dict:
    """Bound the entire status check, including any report confirmation."""
    deadline = asyncio.get_running_loop().time() + STATUS_TIMEOUT
    async with (
        asyncio.timeout_at(deadline),
        SandboxConnector.windows(
            get_authentication(params),
            integration=VERSION,
            trust_env=argToBoolean(params.get("proxy", False)),
            verify_ssl=not argToBoolean(params.get("insecure", False)),
            root_url=params.get("root_url") or DEFAULT_ROOT_URL,
            **get_teamspace_parameters(params),
        ) as connector,
    ):
        async with aclosing(connector.get_task_status_async(identifier, simplify=simplify)) as events:
            event = await latest_status(events, identifier, simplify, deadline - REPORT_RESERVE)
        return event if simplify else await confirm_manual_stop(connector, identifier, event)


def monitor_status(params: dict, identifier: str, *, resolve: bool = False) -> dict:
    """An empty result means a transient read failure, never successful completion."""
    try:
        event = asyncio.run(read_status(params, identifier, simplify=resolve))
    except RunTimeException as exc:
        if exc.status_code and int(exc.status_code) not in (408, 429) and int(exc.status_code) < 500:
            raise RunTimeException(f"ANY.RUN monitor {identifier}: {exc.description}", exc.status_code) from exc
        demisto.debug(f"Transient ANY.RUN monitor error for {identifier}: {exc}")
        return {}
    except (TimeoutError, aiohttp.ClientError, OSError, json.JSONDecodeError) as exc:
        demisto.debug(f"ANY.RUN monitor read failed for {identifier}: {exc}")
        return {}

    # Use the SDK's queue classification until we know the real UUID. Only raw events
    # expose the separate completion flag needed to rule out provisional verdicts.
    if resolve:
        status = event.get("status")
        if status in ("FAILED", "CANCELED"):
            raise RunTimeException(f"ANY.RUN submission {identifier}: {event.get('info') or status}")
        return event if status == "QUEUED" or event.get("task_uuid") else {}

    task = event.get("task") or {}
    message = event.get("message") or ""
    if event.get("error") or task.get("status") == -1 or (not task and re.search("cancel|unknown", message, re.I)):
        raise RunTimeException(f"ANY.RUN analysis {identifier} failed: {message or 'Task failed.'}")
    return event if task.get("uuid") and isinstance(task.get("status"), int) else {}


def analysis_url(params: dict, task_uuid: str) -> str:
    return f"https://app.{params.get('root_url') or DEFAULT_ROOT_URL}/tasks/{task_uuid}"


def started_result(params: dict, task_uuid: str, prefix: str, deadline: int | None = None) -> CommandResults:
    """Publish a real analysis link and the task UUID at the existing detonation path."""
    url = analysis_url(params, task_uuid)
    task = {"TaskID": task_uuid, "Status": "Started", "SandboxURL": url}
    if deadline is not None:
        task["WaitDeadline"] = str(deadline)
    return CommandResults(
        readable_output=f"[Open interactive analysis]({url})\n\n**Analysis ID** `{task_uuid}`",
        raw_response=task,
        outputs={
            "ANYRUN(true)": {"SandboxURL": f"Link to the interactive analysis: {url}"},
            f"{prefix}(true)": task,
        },
        ignore_auto_extract=True,
    )


def submission_result(params: dict, submission_id: str, prefix: str) -> CommandResults:
    """The SDK returns the same string type for queue IDs and task IDs. Ask the monitor once."""
    event = monitor_status(params, submission_id, resolve=True)
    if task_uuid := event.get("task_uuid"):
        return started_result(params, task_uuid, prefix, int(current_time()) + WAIT_TIMEOUT)

    output = {"SubmissionID": submission_id, "Status": "Pending"}
    notice = f"ANY.RUN submission accepted. Waiting for status. Submission ID: `{submission_id}`"
    if event.get("status") == "QUEUED":
        output.update(Status="Queued", QueueID=submission_id)
        notice = f"ANY.RUN analysis queued. It will start when a slot opens. Queue ID: `{submission_id}`"
    return CommandResults(
        readable_output=notice,
        raw_response=output,
        outputs={f"{prefix}(true)": output},
        ignore_auto_extract=True,
    )


def wait_notice(params: dict, args: dict) -> CommandResults:
    """Show a link with the real task ID on the first poll only."""
    if "failures" in args:
        return CommandResults()
    if task_uuid := args.get("task_uuid"):
        url = analysis_url(params, task_uuid)
        return CommandResults(
            readable_output=(
                f"Waiting for ANY.RUN analysis to complete.\n\n**Analysis ID** `{task_uuid}` — [Open interactive analysis]({url})"
            ),
            raw_response={"TaskID": task_uuid, "SandboxURL": url},
            ignore_auto_extract=True,
        )
    return CommandResults(readable_output=f"Waiting for ANY.RUN analysis to start. Queue ID: `{args['queue_id']}`")


def schedule_check(
    params: dict, args: dict, deadline: int, failures: int, result: CommandResults | None = None
) -> CommandResults:
    """Only schedule a monitor read. Never copy the detonation arguments into a poll."""
    identifier_key = "task_uuid" if args.get("task_uuid") else "queue_id"
    next_args = {identifier_key: args[identifier_key], "deadline": str(deadline), "failures": str(failures)}
    if args.get("detonation"):
        next_args["detonation"] = args["detonation"]
    if argToBoolean(args.get("until_started") or False):
        next_args["until_started"] = "true"
    interval = POLL_INTERVAL
    if failures:
        interval = min(60, POLL_INTERVAL * 2 ** (failures - 1))
    if result is None:
        result = wait_notice(params, args)
    result.scheduled_command = ScheduledCommand(
        command=WAIT_COMMAND, args=next_args, next_run_in_seconds=interval, timeout_in_seconds=WAIT_TIMEOUT
    )
    return result


def wait_for_analysis(params: dict, args: dict) -> None:
    """Resolve a queue ID once, then poll the real task until its completion event."""
    if bool(args.get("task_uuid")) == bool(args.get("queue_id")):
        return_error("Provide exactly one ANY.RUN queue_id or task_uuid.")
        return
    identifier = args.get("task_uuid") or args["queue_id"]
    if not isinstance(identifier, str) or not identifier.strip() or "," in identifier:
        return_error("Provide a single ANY.RUN identifier.")
        return
    prefix = args.get("detonation") or "ANYRUN.AnalysisWait"
    if prefix != "ANYRUN.AnalysisWait" and prefix not in DETONATION_PREFIXES.values():
        return_error("Invalid ANY.RUN detonation output path.")
        return
    deadline = int(args.get("deadline") or int(current_time()) + WAIT_TIMEOUT)
    if current_time() >= deadline:
        return_error(f"ANY.RUN wait timed out for {identifier}. Resume monitoring with {WAIT_COMMAND}.")
        return
    event = monitor_status(params, identifier, resolve=bool(args.get("queue_id")))
    if not event:
        failures = int(args.get("failures") or 0) + 1
        if failures >= MAX_READ_FAILURES:
            return_error(f"Could not read ANY.RUN status for {identifier} after {failures} attempts. Resume with {WAIT_COMMAND}.")
            return
        return_results(schedule_check(params, args, deadline, failures))
        return
    return_task_status(params, args, prefix, event, deadline)


def return_task_status(params: dict, args: dict, prefix: str, event: dict, deadline: int) -> None:
    """Pin the first real UUID and show the interactive link once."""
    if args.get("queue_id"):
        if task_uuid := event.get("task_uuid"):
            result = started_result(params, task_uuid, prefix, deadline)
            if argToBoolean(args.get("until_started") or False):
                # End the queue step with a normal, visible result before the separate task wait.
                return_results(result)
            else:
                return_results(schedule_check(params, {**args, "task_uuid": task_uuid}, deadline, 0, result))
        else:
            return_results(schedule_check(params, args, deadline, 0))
        return

    task = event["task"]
    task_uuid = task["uuid"]
    if args["task_uuid"] != task_uuid:
        return_error(f"ANY.RUN monitor returned task {task_uuid} instead of {args['task_uuid']}.")
        return
    if not is_completed(event):
        return_results(schedule_check(params, args, deadline, 0))
        return
    verdict = final_verdict(task, task_uuid)
    if not verdict:
        return
    url = analysis_url(params, task_uuid)
    output = {
        "TaskID": task_uuid,
        "Status": "Completed",
        "SandboxURL": url,
        "Completion": json.dumps({"TaskID": task_uuid, "Verdict": verdict}),
    }
    return_results(
        CommandResults(
            readable_output=f"[Open completed analysis]({url}) — **Analysis ID** `{task_uuid}`",
            outputs={f"{prefix}(true)": output},
            ignore_auto_extract=True,
        )
    )


def start_analyse(
    params: dict,
    args: dict,
    analysis_type: str,
    connector: WindowsConnector | LinuxConnector | AndroidConnector,
) -> None:  # pragma: no cover
    """
    Submit an analysis and publish its link and task ID as soon as the task starts.

    :param params: Demisto params
    :param args: Demisto args
    :param analysis_type: ANY.RUN Sandbox submission type
    :param connector: ANY.RUN connector instance
    """
    prefix = DETONATION_PREFIXES.get((analysis_type, type(connector)))
    if not prefix:
        return_error("Unsupported ANY.RUN analysis type or connector.")
        return

    args = get_analysis_arguments(params, args)
    args["queue_parallel"] = argToBoolean(args.pop("queue_enable", False) or False)
    if analysis_type == "file":
        args = get_file_content(args)
        submission_id = connector.run_file_analysis(**args)
    else:
        submission_id = connector.run_url_analysis(**args)

    if not submission_id:
        return_error("ANY.RUN returned no submission ID.")
        return
    if args["queue_parallel"]:
        return_results(submission_result(params, submission_id, prefix))
    else:
        return_results(started_result(params, submission_id, prefix))


def detonate_entity_windows(params: dict, args: dict, analysis_type: str) -> None:  # pragma: no cover
    with SandboxConnector.windows(
        get_authentication(params),
        integration=VERSION,
        enable_requests=True,
        trust_env=argToBoolean(params.get("proxy", False)),
        verify_ssl=not argToBoolean(params.get("insecure", False)),
        root_url=params.get("root_url") or DEFAULT_ROOT_URL,
        **get_teamspace_parameters(params),
    ) as connector:
        start_analyse(params, args, analysis_type, connector)


def detonate_entity_linux(params: dict, args: dict, analysis_type: str) -> None:  # pragma: no cover
    with SandboxConnector.linux(
        get_authentication(params),
        integration=VERSION,
        enable_requests=True,
        trust_env=argToBoolean(params.get("proxy", False)),
        verify_ssl=not argToBoolean(params.get("insecure", False)),
        root_url=params.get("root_url") or DEFAULT_ROOT_URL,
        **get_teamspace_parameters(params),
    ) as connector:
        start_analyse(params, args, analysis_type, connector)


def detonate_entity_android(params: dict, args: dict, analysis_type: str) -> None:  # pragma: no cover
    with SandboxConnector.android(
        get_authentication(params),
        integration=VERSION,
        enable_requests=True,
        trust_env=argToBoolean(params.get("proxy", False)),
        verify_ssl=not argToBoolean(params.get("insecure", False)),
        root_url=params.get("root_url") or DEFAULT_ROOT_URL,
        **get_teamspace_parameters(params),
    ) as connector:
        start_analyse(params, args, analysis_type, connector)


def detonate_file_windows(params: dict, args: dict) -> None:  # pragma: no cover
    detonate_entity_windows(params, args, "file")


def detonate_url_windows(params: dict, args: dict) -> None:  # pragma: no cover
    detonate_entity_windows(params, args, "url")


def detonate_file_linux(params: dict, args: dict) -> None:  # pragma: no cover
    detonate_entity_linux(params, args, "file")


def detonate_url_linux(params: dict, args: dict) -> None:  # pragma: no cover
    detonate_entity_linux(params, args, "url")


def detonate_file_android(params: dict, args: dict) -> None:  # pragma: no cover
    detonate_entity_android(params, args, "file")


def detonate_url_android(params: dict, args: dict) -> None:  # pragma: no cover
    detonate_entity_android(params, args, "url")


def delete_task(params: dict, args: dict) -> None:  # pragma: no cover
    task_uuid = args.get("task_uuid")

    with SandboxConnector.windows(
        get_authentication(params),
        integration=VERSION,
        trust_env=argToBoolean(params.get("proxy", False)),
        verify_ssl=not params.get("insecure"),
        root_url=params.get("root_url") or DEFAULT_ROOT_URL,
        **get_teamspace_parameters(params),
    ) as connector:
        connector.delete_task(task_uuid)

    return_results(f"Task {task_uuid} successfully deleted")


def download_analysis_sample(params: dict, args: dict, download_type: str) -> None:  # pragma: no cover
    task_uuid = args.get("task_uuid")

    with SandboxConnector.windows(
        get_authentication(params),
        integration=VERSION,
        trust_env=argToBoolean(params.get("proxy", False)),
        verify_ssl=not params.get("insecure"),
        root_url=params.get("root_url") or DEFAULT_ROOT_URL,
        **get_teamspace_parameters(params),
    ) as connector:
        if download_type == "pcap":
            return_results(fileResult(f"{task_uuid}_traffic_dump.pcap", connector.download_pcap(task_uuid)))
        else:
            return_results(fileResult(f"{task_uuid}_sample.zip", connector.download_file_sample(task_uuid)))


@retry(times=VERDICT_MONITOR_ATTEMPTS, delay=MONITOR_RECONNECT_DELAY_SECONDS, exceptions=EOFError)
def get_final_verdict(connector: BaseSandboxConnector, task_uuid: str) -> str | None:
    """Read the verdict from the requested task's completion event, reconnecting only on premature EOF."""
    with closing(connector.get_task_status(task_uuid, simplify=False)) as statuses:
        for event in statuses:
            task = event.get("task") or {}
            message = event.get("message") or ""
            if event.get("error") or task.get("status") == -1:
                return_error(f"ANY.RUN analysis {task_uuid} failed. {message}".strip())
                return None
            if not task and ("cancel" in message.lower() or "unknown" in message.lower()):
                return_error(f"ANY.RUN analysis {task_uuid}: {message}")
                return None

            # Running tasks can already have a provisional verdict.
            if not is_completed(event):
                continue
            return final_verdict(task, task_uuid)
    raise EOFError(f"ANY.RUN monitor ended before analysis {task_uuid} completed.")


def final_verdict(task: dict, task_uuid: str) -> str | None:
    return validate_verdict(task_uuid, task.get("uuid"), demisto.get(task, "scores.verdict.text"))


def validate_verdict(task_uuid: str, returned_uuid: object, verdict: object) -> str | None:
    if returned_uuid != task_uuid:
        return_error(f"ANY.RUN returned task {returned_uuid} instead of {task_uuid}.")
        return None
    if not isinstance(verdict, str) or not verdict.strip():
        return_error(f"ANY.RUN completed task {task_uuid} without a final verdict.")
        return None
    return verdict.strip()


def completed_verdict(params: dict, task_uuid: str, completion: str | dict | None) -> str | None:
    """Reuse the wait result, including its task ID. Older playbooks supply only completed_only."""
    if completion is None:
        event = monitor_status(params, task_uuid)
        if not is_completed(event):
            return_error(f"ANY.RUN could not confirm completion of task {task_uuid}.")
            return None
        return final_verdict(event["task"], task_uuid)

    if isinstance(completion, str):
        with suppress(json.JSONDecodeError):
            completion = json.loads(completion)
    if not isinstance(completion, dict):
        return_error("Invalid ANY.RUN completion result.")
        return None
    return validate_verdict(task_uuid, completion.get("TaskID"), completion.get("Verdict"))


def get_analysis_verdict(params: dict, args: dict) -> None:
    task_ids = argToList(args["task_uuid"])
    if len(task_ids) != 1 or not isinstance(task_ids[0], str) or not task_ids[0]:
        return_error("Provide exactly one ANY.RUN analysis task UUID.")
        return
    task_uuid = task_ids[0]

    if argToBoolean(args.get("completed_only") or False):
        verdict = completed_verdict(params, task_uuid, args.get("completion"))
    else:
        with SandboxConnector.windows(
            get_authentication(params),
            integration=VERSION,
            enable_requests=True,
            trust_env=argToBoolean(params.get("proxy", False)),
            verify_ssl=not argToBoolean(params.get("insecure", False)),
            root_url=params.get("root_url") or DEFAULT_ROOT_URL,
            **get_teamspace_parameters(params),
        ) as connector:
            try:
                verdict = get_final_verdict(connector, task_uuid)
            except EOFError as error:
                return_error(str(error))
                return

    if verdict:
        return_results(
            CommandResults(
                outputs_prefix="ANYRUN.SandboxAnalysisReportVerdict",
                outputs=verdict,
                replace_existing=True,
                ignore_auto_extract=True,
            )
        )


def get_user_limits(params: dict) -> None:  # pragma: no cover
    with SandboxConnector.windows(
        get_authentication(params),
        integration=VERSION,
        trust_env=argToBoolean(params.get("proxy", False)),
        verify_ssl=not params.get("insecure"),
        root_url=params.get("root_url") or DEFAULT_ROOT_URL,
        **get_teamspace_parameters(params),
    ) as connector:
        user_limits = connector.get_user_limits()

    return_results(
        CommandResults(
            outputs_prefix="ANYRUN.SandboxLimits",
            outputs=user_limits,
            ignore_auto_extract=True,
        )
    )


def get_analysis_history(params: dict, args: dict) -> None:  # pragma: no cover
    with SandboxConnector.windows(
        get_authentication(params),
        integration=VERSION,
        trust_env=argToBoolean(params.get("proxy", False)),
        verify_ssl=not params.get("insecure"),
        root_url=params.get("root_url") or DEFAULT_ROOT_URL,
        **get_teamspace_parameters(params),
    ) as connector:
        analysis_history = connector.get_analysis_history(**args)

    return_results(
        CommandResults(
            outputs_prefix="ANYRUN.SandboxHistory",
            outputs=analysis_history,
            ignore_auto_extract=True,
        )
    )


def create_indicators(
    report: list, task_uuid: str, root_url: str, create_xdr_iocs: bool = False
) -> tuple[list[dict], str, str]:  # pragma: no cover
    """
    Excludes IOCs from the analysis report. Sends them to Threat Intel

    :param report: Analysis report
    :param task_uuid: ANY.RUN task UUID
    :param create_xdr_iocs: Whether to also build XDR IOC objects (needed by the XDR playbooks only).
        Unknown reputation IOCs are never included.
    :return XDR IOCDetails, readable output, comma-separated IOC values
    """
    output: list[dict[str, str]] = []
    indicators: list[dict] = []
    ioc_details: list[dict] = []
    ioc_values: list[str] = []

    expiration_date = int((datetime.now(UTC) + timedelta(days=IOC_EXPIRATION_DAYS)).timestamp() * 1000)

    for indicator in report:
        reputation = indicator.get("reputation")
        indicator_value = indicator.get("ioc")
        anyrun_indicator_type = indicator.get("type")
        xsoar_indicator_type = ANYRUN_TO_SOAR_INDICATOR.get(anyrun_indicator_type)
        verdict = SCORE_TO_VERDICT.get(reputation)
        score = SCORE_BY_REPUTATION.get(reputation)

        xdr_indicator_type = ANYRUN_TO_XDR_INDICATOR.get(anyrun_indicator_type, "")
        xdr_severity = XDR_SEVERITY.get(reputation, "HIGH")
        xdr_reputation = XDR_REPUTATION.get(reputation, "UNKNOWN")
        _xdr_indicator_class = XDR_INDICATOR_CLASS.get(xdr_indicator_type)

        if reputation is None or not indicator_value or not xsoar_indicator_type or score is None or verdict is None:
            continue

        indicators.append(
            {
                "type": xsoar_indicator_type,
                "value": indicator_value,
                "score": score,
                "fields": {
                    "vendor": "ANY.RUN",
                    "service": "ANY.RUN Cloud Sandbox",
                    "description": f"https://app.{root_url}/tasks/{task_uuid}",
                },
            }
        )

        output.append(
            {
                "type": xsoar_indicator_type,
                "value": indicator_value,
                "verdict": verdict,
            }
        )

        ioc_values.append(indicator_value)

        if (
            not create_xdr_iocs
            or not xdr_indicator_type
            or not _xdr_indicator_class
            or reputation not in XDR_ALLOWED_IOC_REPUTATIONS
        ):
            continue

        ioc_object = {
            "indicator": indicator_value,
            "type": xdr_indicator_type,
            "severity": xdr_severity,
            "expiration_date": expiration_date,
            "comment": f"ANY.RUN Cloud Sandbox | https://app.{root_url}/tasks/{task_uuid}",
            "reputation": xdr_reputation,
            "reliability": "A",
            "class": _xdr_indicator_class,
            "vendors": [
                {
                    "vendor_name": "ANY.RUN",
                    "reputation": xdr_reputation,
                    "reliability": "A",
                }
            ],
        }

        ioc_details.append(
            {
                "ioc_object": json.dumps(ioc_object),
            }
        )

    if indicators:
        demisto.createIndicators(indicators)

    readable_output = tableToMarkdown(
        "Indicators from ANY.RUN Cloud Sandbox",
        output,
        headers=["type", "value", "verdict"],
        headerTransform=string_to_table_header,
    )

    ioc_values = ",".join(ioc_values)

    return ioc_details, readable_output, ioc_values


def ai_summary_result(report: object, task_uuid: str) -> CommandResults:
    """Show the executive summary and prefer execution flow over attack chain."""
    summary = report.get("aiSummary") if isinstance(report, dict) else None
    outputs = {"TaskID": task_uuid}
    readable = []
    for title in ("Executive summary", "Execution flow", "Attack chain"):
        value = summary.get(title) if isinstance(summary, dict) else None
        if not isinstance(value, str) or not value.strip():
            continue

        outputs[title.title().replace(" ", "")] = value

        text = re.sub(r"(?<=[.!?]) +(?=\d+\.\s)", "\n", value.strip())

        readable.append(f"### {title}\n\n{stringEscapeMD(escape(text, quote=False))}")
        if title == "Execution flow":
            break

    return CommandResults(
        readable_output="\n\n".join(readable) or f"No AI summary available for analysis {task_uuid}.",
        outputs_prefix="ANYRUN.AISummary",
        outputs=outputs,
        raw_response=report,
        replace_existing=True,
        ignore_auto_extract=True,
    )


def get_analysis_report(params: dict, args: dict) -> None:
    task_uuid = args.get("task_uuid", "")
    report_format = args.get("report_format", "summary")
    root_url = params.get("root_url") or DEFAULT_ROOT_URL
    create_xdr_iocs = argToBoolean(args.get("create_xdr_iocs", False))

    with SandboxConnector.windows(
        get_authentication(params),
        integration=VERSION,
        trust_env=argToBoolean(params.get("proxy", False)),
        verify_ssl=not params.get("insecure"),
        root_url=root_url,
        **get_teamspace_parameters(params),
    ) as connector:
        if report_format == "summary":
            report_format = "json"

        report = connector.get_analysis_report(task_uuid, report_format=report_format)

        if report_format == "ai":
            return_results(ai_summary_result(report, task_uuid))
        elif report_format in ("html", "tier1-html"):
            if not isinstance(report, (str, bytes)) or not report.strip():
                return_error(f"ANY.RUN returned no {report_format} report for task {task_uuid}.")
                return
            prefix = "anyrun_tier1_report" if report_format == "tier1-html" else "anyrun_report"
            return_results(fileResult(f"{prefix}_{task_uuid}.html", report))
        elif report_format == "json":
            return_results(fileResult(f"anyrun_report_{task_uuid}.json", json.dumps(report)))
        elif report_format == "ioc":
            ioc_details, readable_output, ioc_values = create_indicators(report or [], task_uuid, root_url, create_xdr_iocs)

            if not ioc_values:
                return_results(
                    CommandResults(
                        readable_output="No IOCs found",
                        outputs_prefix="ANYRUN",
                        ignore_auto_extract=True,
                    )
                )
                return

            return_results(
                CommandResults(
                    readable_output=ioc_values,
                    outputs_prefix="ANYRUN.IOCs",
                    outputs=ioc_values,
                    ignore_auto_extract=True,
                )
            )

            if create_xdr_iocs:
                return_results(
                    CommandResults(
                        readable_output=readable_output,
                        outputs_prefix="ANYRUN",
                        outputs={
                            "IOCDetails": ioc_details,
                        },
                        ignore_auto_extract=True,
                    )
                )


def main():  # pragma: no cover
    """Main Execution block"""
    params = demisto.params()
    args = demisto.args()

    if params.get("proxy"):
        handle_proxy()

    try:
        if demisto.command() == "anyrun-delete-task":
            delete_task(params, args)
        elif demisto.command() == "anyrun-download-analysis-pcap":
            download_analysis_sample(params, args, "pcap")
        elif demisto.command() == "anyrun-download-analysis-sample":
            download_analysis_sample(params, args, "file")
        elif demisto.command() == WAIT_COMMAND:
            wait_for_analysis(params, args)
        elif demisto.command() == "anyrun-get-analysis-verdict":
            get_analysis_verdict(params, args)
        elif demisto.command() == "anyrun-get-user-limits":
            get_user_limits(params)
        elif demisto.command() == "anyrun-get-analysis-history":
            get_analysis_history(params, args)
        elif demisto.command() == "anyrun-detonate-file-windows":
            detonate_file_windows(params, args)
        elif demisto.command() == "anyrun-detonate-url-windows":
            detonate_url_windows(params, args)
        elif demisto.command() == "anyrun-detonate-file-linux":
            detonate_file_linux(params, args)
        elif demisto.command() == "anyrun-detonate-url-linux":
            detonate_url_linux(params, args)
        elif demisto.command() == "anyrun-detonate-file-android":
            detonate_file_android(params, args)
        elif demisto.command() == "anyrun-detonate-url-android":
            args.pop("obj_ext_browser", None)
            detonate_url_android(params, args)
        elif demisto.command() == "anyrun-get-analysis-report":
            get_analysis_report(params, args)
        elif demisto.command() == "test-module":
            result = test_module(params)
            return_results(result)
        else:
            raise NotImplementedError(f"Command {demisto.command()} is not implemented")
    except RunTimeException as exception:
        return_error(exception.description, error=str(exception.json))
    except Exception as e:
        return_error(
            f"Failed to execute {demisto.command()} command.\nError:\n{str(e)}",
            error=traceback.format_exc(),
        )


if __name__ in ["__main__", "builtin", "builtins"]:
    main()
