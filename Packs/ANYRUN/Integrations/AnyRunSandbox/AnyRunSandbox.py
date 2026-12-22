import json
import re
from contextlib import closing
from datetime import UTC, datetime, timedelta
from html import escape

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


def build_context_path(analysis_type: str, connector: WindowsConnector | LinuxConnector | AndroidConnector) -> str | None:
    if analysis_type == "file":
        if isinstance(connector, WindowsConnector):
            return "ANYRUN_DetonateFileWindows.TaskID"
        elif isinstance(connector, LinuxConnector):
            return "ANYRUN_DetonateFileLinux.TaskID"
        elif isinstance(connector, AndroidConnector):
            return "ANYRUN_DetonateFileAndroid.TaskID"
        return None
    elif analysis_type == "url":
        if isinstance(connector, WindowsConnector):
            return "ANYRUN_DetonateUrlWindows.TaskID"
        elif isinstance(connector, LinuxConnector):
            return "ANYRUN_DetonateUrlLinux.TaskID"
        elif isinstance(connector, AndroidConnector):
            return "ANYRUN_DetonateUrlAndroid.TaskID"
        return None
    return None


def wait_for_task_uuid(connector: BaseSandboxConnector, submission_id: str) -> str | None:
    """Resolve a possible queue ID to the interactive analysis UUID."""
    with closing(connector.get_task_status(submission_id)) as statuses:
        for status in statuses:
            if status["status"] in ("FAILED", "CANCELED"):
                return_error(status.get("info") or f"Analysis {status['status'].lower()}.")
                return None
            if task_uuid := status.get("task_uuid"):
                demisto.debug(f"ANY.RUN submission {submission_id} resolved to task {task_uuid}.")
                return task_uuid
    return_error("Status stream ended without a task UUID.")
    return None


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
    task_path = build_context_path(analysis_type, connector)
    if not task_path:
        return_error("Unsupported ANY.RUN analysis type or connector.")
        return

    args = get_analysis_arguments(params, args)
    args["queue_parallel"] = True
    if analysis_type == "file":
        args = get_file_content(args)
        submission_id = connector.run_file_analysis(**args)
    else:
        submission_id = connector.run_url_analysis(**args)

    if not submission_id:
        return_error("ANY.RUN returned no submission ID.")
        return
    task_uuid = wait_for_task_uuid(connector, submission_id) if args["queue_parallel"] else submission_id
    if not task_uuid:
        return

    root_url = params.get("root_url") or DEFAULT_ROOT_URL
    url = f"https://app.{root_url}/tasks/{task_uuid}"
    task_prefix, task_key = task_path.rsplit(".", 1)

    return_results(
        CommandResults(
            readable_output=f"[Open interactive analysis]({url})\n\n**Task ID** `{task_uuid}`",
            raw_response={"SandboxURL": url, "TaskID": task_uuid},
            # Use the same (true) update syntax as replace_existing for both context paths.
            outputs={
                "ANYRUN(true)": {"SandboxURL": f"Link to the interactive analysis: {url}"},
                f"{task_prefix}(true)": {task_key: task_uuid},
            },
            ignore_auto_extract=True,
        )
    )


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
            if event.get("completed") is not True or task.get("status") != 100:
                continue
            if task.get("uuid") != task_uuid:
                return_error(f"ANY.RUN monitor returned task {task.get('uuid')} instead of {task_uuid}.")
                return None
            verdict = demisto.get(task, "scores.verdict.text")
            if not isinstance(verdict, str) or not verdict.strip():
                return_error(f"ANY.RUN completed task {task_uuid} without a final verdict.")
                return None
            return verdict.strip()
    raise EOFError(f"ANY.RUN monitor ended before analysis {task_uuid} completed.")


def get_analysis_verdict(params: dict, args: dict) -> None:
    task_ids = argToList(args["task_uuid"])
    if len(task_ids) != 1 or not isinstance(task_ids[0], str) or not task_ids[0]:
        return_error("Provide exactly one ANY.RUN analysis task UUID.")
        return
    task_uuid = task_ids[0]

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
        readable_output="\n\n".join(readable) or f"No AI summary available for task {task_uuid}.",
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
