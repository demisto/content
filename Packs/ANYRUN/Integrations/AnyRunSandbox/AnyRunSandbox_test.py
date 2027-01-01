import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

from email import policy
from email.parser import BytesParser

import pytest
from anyrun import RunTimeException
from anyrun.connectors.sandbox.operation_systems import WindowsConnector

import AnyRunSandbox as sandbox
from AnyRunSandbox import get_authentication


def test_get_authentication_add_a_valid_prefix():
    params = {"credentials": {"password": "asdAD13SADm1"}}
    assert get_authentication(params) == "API-KEY asdAD13SADm1"


def test_numeric_teamspace_ids_are_strings() -> None:
    params = {"enable_teamspace": "Enabled", "team_id": 123, "customer_id": 456}
    assert sandbox.get_teamspace_parameters(params) == {"team_id": "123", "customer_id": "456"}


@pytest.mark.parametrize("enabled", ["Disabled", None, "", "Enabled", False, "false"])
def test_teamspace_scope_is_gated(enabled: bool | str | None) -> None:
    params = {"enable_teamspace": enabled, "team_id": " team ", "customer_id": " customer "}
    expected = {"team_id": "team", "customer_id": "customer"} if enabled == "Enabled" else {}
    assert sandbox.get_teamspace_parameters(params) == expected


@pytest.mark.parametrize("ids", [{}, {"team_id": "", "customer_id": " \t"}, {"team_id": None}])
def test_empty_teamspace_ids_use_server_defaults(ids: dict) -> None:
    assert sandbox.get_teamspace_parameters({"enable_teamspace": "Enabled", **ids}) == {}


@pytest.mark.parametrize("enabled", ["Disabled", None, "", False, "false"])
def test_disabled_teamspace_does_not_validate_supplied_values(enabled: bool | str | None) -> None:
    params = {"enable_teamspace": enabled, "team_id": 123, "customer_id": False}
    args = {
        "obj_url": "https://example.com",
        "case_id": 123,
        "create_case": "invalid",
        "team_id": "team",
        "customer_id": "customer",
        "new_case": True,
        "view_as_no_case": True,
    }
    assert sandbox.get_teamspace_parameters(params) == {}
    assert sandbox.get_analysis_arguments(params, args) == {"obj_url": "https://example.com"}
    assert args["case_id"] == 123  # The caller's arguments are not changed.


SUBMISSION_OPTIONS = [
    pytest.param({}, {"user_tags": " SOC, triage-1, "}, {"user_tags": "SOC,triage-1"}, id="tags-without-teamspace"),
    pytest.param(
        {"enable_teamspace": "Disabled"},
        {"user_tags": ["SOC", " triage-1 "]},
        {"user_tags": "SOC,triage-1"},
        id="tags-from-list",
    ),
    pytest.param(
        {"enable_teamspace": "Enabled"},
        {"case_id": "case", "user_tags": "phishing"},
        {"caseId": "case", "user_tags": "phishing"},
        id="tags-with-case",
    ),
    pytest.param({}, {"user_tags": " , "}, {}, id="blank-tags"),
    pytest.param({}, {}, {}, id="legacy-defaults"),
    pytest.param({"enable_teamspace": "Disabled"}, {"case_id": "case", "create_case": True}, {}, id="disabled"),
    pytest.param({"enable_teamspace": "Disabled"}, {"case_id": "", "create_case": True}, {}, id="disabled-create-case"),
    pytest.param(
        {"enable_teamspace": "Disabled"}, {"case_id": " \t", "create_case": "true"}, {}, id="disabled-create-case-string"
    ),
    pytest.param({"enable_teamspace": "Disabled"}, {"case_id": 123, "create_case": "invalid"}, {}, id="disabled-invalid-values"),
    pytest.param({"enable_teamspace": "false"}, {"case_id": "case", "create_case": "true"}, {}, id="disabled-string"),
    pytest.param({"enable_teamspace": "Enabled"}, {"case_id": 123, "create_case": True}, {"caseId": "123"}, id="numeric-id"),
    pytest.param({"enable_teamspace": "Enabled"}, {"case_id": "case", "create_case": True}, {"caseId": "case"}, id="id-wins"),
    pytest.param(
        {"enable_teamspace": "Enabled"}, {"case_id": " case ", "create_case": "false"}, {"caseId": "case"}, id="existing"
    ),
    pytest.param(
        {"enable_teamspace": "Enabled"},
        {"case_id": "case", "create_case": "invalid"},
        {"caseId": "case"},
        id="ignore-unused-flag",
    ),
    pytest.param({"enable_teamspace": "Enabled"}, {"case_id": "", "create_case": True}, {"newCase": True}, id="new"),
    pytest.param({"enable_teamspace": "Enabled"}, {"case_id": " \t", "create_case": "true"}, {"newCase": True}, id="blank-id"),
    pytest.param({"enable_teamspace": "Enabled"}, {}, {"viewAsNoCase": True}, id="no-case-default"),
    pytest.param(
        {"enable_teamspace": "Enabled"}, {"case_id": "", "create_case": "false"}, {"viewAsNoCase": True}, id="no-case-string"
    ),
    pytest.param({"enable_teamspace": "Enabled"}, {"create_case": False}, {"viewAsNoCase": True}, id="no-case-bool"),
    pytest.param({"enable_teamspace": "Enabled"}, {"create_case": ""}, {"viewAsNoCase": True}, id="empty-playbook-input"),
]


def request_fields(request: Any) -> dict:
    """Read JSON and multipart requests at the HTTP boundary."""
    if request.headers["Content-Type"].startswith("application/json"):
        return request.json()
    header = f"Content-Type: {request.headers['Content-Type']}\r\n\r\n".encode()
    message = BytesParser(policy=policy.default).parsebytes(header + request.body)
    return {
        part.get_param("name", header="Content-Disposition"): part.get_payload(decode=True).decode()
        for part in message.iter_parts()
    }


@pytest.mark.parametrize("os_name", ["windows", "linux", "android"])
@pytest.mark.parametrize("analysis_type", ["file", "url"])
@pytest.mark.parametrize("settings,submission_args,expected", SUBMISSION_OPTIONS)
def test_detonation_sends_selected_tags_and_teamspace_fields(
    mocker: Any,
    requests_mock: Any,
    os_name: str,
    analysis_type: str,
    settings: dict,
    submission_args: dict,
    expected: dict,
) -> None:
    params = {"credentials": {"password": "test-key"}, "team_id": "team", "customer_id": "customer", **settings}
    mocker.patch.object(sandbox, "return_results")
    mocker.patch.object(
        sandbox, "get_file_content", side_effect=lambda args: {**args, "file_content": b"sample", "filename": "sample.txt"}
    )
    requests_mock.post("https://api.any.run/v1/analysis", json={"data": {"taskid": "task-id"}})
    args = {**submission_args, **({"obj_url": "https://example.com"} if analysis_type == "url" else {})}
    original_args = args.copy()

    getattr(sandbox, f"detonate_{analysis_type}_{os_name}")(params, args)

    fields = request_fields(requests_mock.last_request)
    expected_fields = dict(expected)
    if settings.get("enable_teamspace") == "Enabled":
        expected_fields.update(teamId="team", customerId="customer")
    if analysis_type == "file":
        expected_fields = {
            key: str(value).lower() if isinstance(value, bool) else value for key, value in expected_fields.items()
        }
    submission_fields = {"user_tags", "teamId", "customerId", "caseId", "newCase", "viewAsNoCase"}
    assert {key: fields[key] for key in fields.keys() & submission_fields} == expected_fields
    assert not {"create_case", "queue_enable", "queue_parallel"}.intersection(fields)
    assert requests_mock.call_count == 1
    assert args == original_args


QUEUED = {"status": "QUEUED", "task_uuid": None}
STARTED = {"status": "RUNNING", "task_uuid": "real"}
RUNNING = {"task": {"uuid": "real", "status": 50, "scores": {"verdict": {"text": "No threats detected"}}}}
DONE = {"completed": True, "task": {"uuid": "real", "status": 100, "scores": {"verdict": {"text": "Malicious activity"}}}}


@pytest.mark.parametrize("os_name", ["windows", "linux", "android"])
@pytest.mark.parametrize("analysis_type", ["file", "url"])
@pytest.mark.parametrize("event,status", [(QUEUED, "Queued"), (STARTED, "Started"), ({}, "Pending")])
def test_submit_once(mocker: Any, requests_mock: Any, os_name: str, analysis_type: str, event: dict, status: str) -> None:
    mocker.patch.object(
        sandbox, "get_file_content", side_effect=lambda args: {**args, "file_content": b"sample", "filename": "a.txt"}
    )
    monitor = mocker.patch.object(sandbox, "read_status", return_value=event)
    results = mocker.patch.object(sandbox, "return_results")
    requests_mock.post("https://api.any.run/v1/analysis", status_code=202, json={"data": {"queueTaskId": "submission"}})
    args = {"queue_enable": "true", **({"obj_url": "https://example.test"} if analysis_type == "url" else {})}
    getattr(sandbox, f"detonate_{analysis_type}_{os_name}")({}, args)
    assert requests_mock.call_count == 1
    assert request_fields(requests_mock.last_request)["queue_parallel"] == ("true" if analysis_type == "file" else True)
    monitor.assert_awaited_once_with({}, "submission", simplify=True)
    results.assert_called_once()
    entry = results.call_args.args[0].to_context()
    output = entry["EntryContext"][f"ANYRUN_Detonate{analysis_type.title()}{os_name.title()}(true)"]
    assert output["Status"] == status
    if status == "Started":
        assert output["TaskID"] == "real"
        assert "**Analysis ID** `real`" in entry["HumanReadable"]
        assert "QueueID" not in output
        assert "https://app.any.run/tasks/real" in entry["HumanReadable"]
        assert output["SandboxURL"] == "https://app.any.run/tasks/real"
    else:
        assert output["SubmissionID"] == "submission"
        assert "TaskID" not in output
        assert ("QueueID" in output) == (status == "Queued")
        assert "submission" in entry["HumanReadable"]
        assert "/tasks/" not in entry["HumanReadable"]


@pytest.mark.parametrize(
    "options,expected_fields",
    [
        pytest.param({}, {}, id="default"),
        pytest.param({"queue_enable": "false"}, {}, id="disabled"),
        pytest.param({"queue_enable": True}, {"queue_parallel": True}, id="enabled"),
    ],
)
def test_capacity_error_does_not_retry_or_poll(mocker: Any, requests_mock: Any, options: dict, expected_fields: dict) -> None:
    monitor = mocker.patch.object(sandbox, "read_status")
    requests_mock.post("https://api.any.run/v1/analysis", status_code=429, json={"message": "No available slot"})

    with pytest.raises(RunTimeException, match="No available slot"):
        sandbox.detonate_url_windows({}, {"obj_url": "https://example.test", **options})

    assert requests_mock.call_count == 1
    fields = requests_mock.last_request.json()
    assert {key: fields[key] for key in ("queue_enable", "queue_parallel") if key in fields} == expected_fields
    monitor.assert_not_called()


def test_invalid_analysis_type_is_rejected(mocker: Any) -> None:
    with pytest.raises(sandbox.DemistoException, match="Unsupported ANY.RUN analysis type"):
        sandbox.start_analyse({}, {}, "unsupported", mocker.Mock(spec=WindowsConnector))


def test_missing_task_uuid_returns_command_error(mocker: Any) -> None:
    mocker.patch.object(sandbox.demisto, "command", return_value="anyrun-get-analysis-verdict")
    mocker.patch.object(sandbox.demisto, "params", return_value={})
    mocker.patch.object(sandbox.demisto, "args", return_value={})
    error = mocker.patch.object(sandbox, "return_error")
    factory = mocker.patch.object(sandbox.SandboxConnector, "windows")

    sandbox.main()

    error.assert_called_once_with("Provide exactly one ANY.RUN analysis task UUID.")
    factory.assert_not_called()


@pytest.mark.parametrize("event", [{"error": True}, {"task": {"status": -1}}, {"message": "Canceled"}])
def test_terminal_verdict_errors_do_not_retry(mocker: Any, event: dict) -> None:
    connector = mocker.Mock()
    connector.get_task_status.return_value = (item for item in [event])
    with pytest.raises(sandbox.DemistoException, match="ANY.RUN analysis real"):
        sandbox.get_final_verdict(connector, "real")
    connector.get_task_status.assert_called_once_with("real", simplify=False)


def test_long_queue_and_analysis(mocker: Any) -> None:
    """Simulate six minutes queued and eleven minutes running with a fresh call per tick."""
    clock = mocker.patch.object(sandbox, "current_time", return_value=1000)
    monitor = mocker.patch.object(sandbox, "read_status", side_effect=[QUEUED] * 36 + [STARTED] + [RUNNING] * 65 + [DONE])
    results = mocker.patch.object(sandbox, "return_results")
    args = {"queue_id": "submission", "detonation": "ANYRUN_DetonateUrlWindows", "file": "never-forward", "obj_url": "private"}
    links = 0
    for index in range(103):
        sandbox.wait_for_analysis({}, args)
        result = results.call_args.args[0].to_context()
        links += "Open interactive analysis" in (result["HumanReadable"] or "")
        if index == 102:
            assert "PollingCommand" not in result
            completion = result["EntryContext"]["ANYRUN_DetonateUrlWindows(true)"]["Completion"]
            assert json.loads(completion) == {"TaskID": "real", "Verdict": "Malicious activity"}
            assert result["EntryContext"]["ANYRUN_DetonateUrlWindows(true)"] == {
                "Completion": completion,
                "TaskID": "real",
                "Status": "Completed",
                "SandboxURL": "https://app.any.run/tasks/real",
            }
            break
        assert result["PollingCommand"] == "anyrun-wait-for-analysis"
        assert result["Timeout"] == "86400"
        assert int(result["NextRun"]) == 10
        args = result["PollingArgs"]
        key = "queue_id" if index < 36 else "task_uuid"
        assert set(args) == {key, "deadline", "detonation", "failures"}
        assert args[key] == ("submission" if index < 36 else "real")
        assert args["deadline"] == "87400"
        if index not in (0, 36):
            assert not result["HumanReadable"]
        clock.return_value += int(result["NextRun"])
    assert links == 1
    assert clock.return_value == 2020
    assert [call.args[1] for call in monitor.await_args_list] == ["submission"] * 37 + ["real"] * 66
    sandbox.get_analysis_verdict({}, {"task_uuid": "real", "completed_only": "true", "completion": completion})
    assert results.call_args.args[0].outputs == "Malicious activity"
    assert monitor.await_count == 103


@pytest.mark.parametrize("event", [QUEUED, {}, {"status": "UNKNOWN"}])
def test_wait_retries_reads_only(mocker: Any, event: dict) -> None:
    mocker.patch.object(
        sandbox, "read_status", side_effect=[TimeoutError(), event, {"status": "COMPLETED", "task_uuid": "real"}, DONE]
    )
    results = mocker.patch.object(sandbox, "return_results")
    args = {"queue_id": "submission"}
    for _ in range(2):
        sandbox.wait_for_analysis({}, args)
        args = results.call_args.args[0].to_context()["PollingArgs"]
        assert args["queue_id"] == "submission"
    sandbox.wait_for_analysis({}, args)
    resolved = results.call_args.args[0].to_context()["PollingArgs"]
    assert resolved["task_uuid"] == "real"
    assert "queue_id" not in resolved
    sandbox.wait_for_analysis({}, resolved)
    entry = results.call_args.args[0].to_context()
    assert entry["EntryContext"]["ANYRUN.AnalysisWait(true)"]["TaskID"] == "real"
    assert "PollingCommand" not in entry


@pytest.mark.parametrize("event", [{"status": "CANCELED"}, {"status": "FAILED", "info": "Pre-launch error"}])
def test_terminal_monitor_error(mocker: Any, event: dict) -> None:
    mocker.patch.object(sandbox, "read_status", return_value=event)
    with pytest.raises(RunTimeException, match="submission"):
        sandbox.wait_for_analysis({}, {"queue_id": "submission"})


@pytest.mark.parametrize(
    "args",
    [
        {},
        {"task_uuid": "a,b"},
        {"queue_id": "a", "task_uuid": "b"},
        {"queue_id": "a", "deadline": "1"},
        {"task_uuid": "wrong"},
        {"queue_id": "a", "detonation": "untrusted"},
    ],
)
def test_invalid_wait_stops(mocker: Any, args: dict) -> None:
    mocker.patch.object(sandbox, "read_status", return_value=DONE)
    result = mocker.patch.object(sandbox, "return_results")
    with pytest.raises(sandbox.DemistoException, match="ANY.RUN"):
        sandbox.wait_for_analysis({}, args)
    result.assert_not_called()


@pytest.mark.parametrize(
    "event",
    [
        RUNNING,
        {},
        {**DONE, "completed": False},
        {**RUNNING, "completed": True},
        {"completed": True, "task": {"status": 100, "uuid": "real"}},
        {"completed": True, "task": {**DONE["task"], "uuid": "wrong"}},
    ],
)
def test_verdict_requires_valid_completion(mocker: Any, event: dict) -> None:
    mocker.patch.object(sandbox, "read_status", return_value=event)
    results = mocker.patch.object(sandbox, "return_results")
    with pytest.raises(sandbox.DemistoException, match="ANY.RUN"):
        sandbox.get_analysis_verdict({}, {"task_uuid": "real", "completed_only": True})
    results.assert_not_called()


@pytest.mark.parametrize(
    "completion",
    [
        "invalid",
        "[]",
        {"TaskID": "other", "Verdict": "Malicious activity"},
        {"TaskID": "real", "Verdict": " "},
        {"TaskID": "real"},
    ],
)
def test_invalid_completion_is_rejected_without_reading_again(mocker: Any, completion: str | dict) -> None:
    monitor = mocker.patch.object(sandbox, "monitor_status")
    results = mocker.patch.object(sandbox, "return_results")
    with pytest.raises(sandbox.DemistoException, match="ANY.RUN"):
        sandbox.get_analysis_verdict({}, {"task_uuid": "real", "completed_only": True, "completion": completion})
    monitor.assert_not_called()
    results.assert_not_called()


def test_completed_only_without_handoff_reads_once(mocker: Any) -> None:
    monitor = mocker.patch.object(sandbox, "read_status", return_value=DONE)
    results = mocker.patch.object(sandbox, "return_results")
    sandbox.get_analysis_verdict({}, {"task_uuid": "real", "completed_only": True})
    monitor.assert_awaited_once_with({}, "real", simplify=False)
    assert results.call_args.args[0].outputs == "Malicious activity"


def test_wait_rejects_missing_final_verdict(mocker: Any) -> None:
    mocker.patch.object(sandbox, "read_status", return_value={"completed": True, "task": {"uuid": "real", "status": 100}})
    results = mocker.patch.object(sandbox, "return_results")
    with pytest.raises(sandbox.DemistoException, match="without a final verdict"):
        sandbox.wait_for_analysis({}, {"task_uuid": "real"})
    results.assert_not_called()


def test_running_replay_allows_delayed_completion(mocker: Any) -> None:
    factory = mocker.patch.object(sandbox.SandboxConnector, "windows")

    async def stream() -> AsyncIterator[dict]:
        yield RUNNING
        await asyncio.sleep(1.1)
        yield DONE

    client = factory.return_value.__aenter__.return_value
    client.get_task_status_async = mocker.Mock(return_value=stream())
    assert sandbox.monitor_status({}, "real") == DONE
    client.get_analysis_report_async.assert_not_called()


@pytest.mark.parametrize("silent", [False, True])
def test_read_status_closes_stream_and_session(mocker: Any, silent: bool) -> None:
    factory = mocker.patch.object(sandbox.SandboxConnector, "windows")
    closed = mocker.Mock()
    mocker.patch.object(sandbox, "STATUS_TIMEOUT", 0.05)
    mocker.patch.object(sandbox, "SHORT_FOLLOWUP_WINDOW", 0.01)
    mocker.patch.object(sandbox, "REPORT_RESERVE", 0.01)

    async def stream() -> AsyncIterator[dict]:
        try:
            if silent:
                await asyncio.sleep(10)
            yield QUEUED
            await asyncio.sleep(10)
        finally:
            closed()

    factory.return_value.__aenter__.return_value.get_task_status_async = mocker.Mock(return_value=stream())
    params = {"enable_teamspace": "Enabled", "team_id": "team", "customer_id": "customer", "root_url": "example.test"}
    assert sandbox.monitor_status(params, "id", resolve=True) == ({} if silent else QUEUED)
    closed.assert_called_once()
    factory.return_value.__aexit__.assert_awaited_once()
    assert factory.call_args.kwargs["team_id"] == "team"
    assert factory.call_args.kwargs["root_url"] == "example.test"


@pytest.mark.parametrize("first_status", [RUNNING, {}])
def test_wait_for_started_task_links_once(mocker: Any, first_status: dict) -> None:
    mocker.patch.object(sandbox, "read_status", side_effect=[first_status, RUNNING])
    results = mocker.patch.object(sandbox, "return_results")
    sandbox.wait_for_analysis({}, {"task_uuid": "real"})
    first = results.call_args.args[0].to_context()
    assert "**Analysis ID** `real`" in first["HumanReadable"]
    assert "[Open interactive analysis](https://app.any.run/tasks/real)" in first["HumanReadable"]
    assert "SandboxURL" not in first["PollingArgs"]

    sandbox.wait_for_analysis({}, first["PollingArgs"])
    assert not results.call_args.args[0].to_context()["HumanReadable"]


def test_queue_step_returns_visible_link_before_wait_for_completion(mocker: Any) -> None:
    params = {"root_url": "sandbox.test"}
    prefix = "ANYRUN_DetonateUrlWindows"
    args = {"queue_id": "queued", "detonation": prefix, "until_started": "true"}
    monitor = mocker.patch.object(sandbox, "read_status", side_effect=[QUEUED, STARTED, RUNNING, DONE])
    results = mocker.patch.object(sandbox, "return_results")
    sandbox.wait_for_analysis(params, args)
    poll = results.call_args.args[0].to_context()
    assert poll["NextRun"] == "10"
    assert poll["PollingArgs"]["until_started"] == "true"
    assert "https://" not in poll["HumanReadable"]

    sandbox.wait_for_analysis(params, poll["PollingArgs"])
    entry = results.call_args.args[0].to_context()
    assert "PollingCommand" not in entry
    url = "https://app.sandbox.test/tasks/real"
    assert f"[Open interactive analysis]({url})" in entry["HumanReadable"]
    output = entry["EntryContext"][f"{prefix}(true)"]
    assert output["SandboxURL"] == url
    assert output["TaskID"] == "real"
    assert "**Analysis ID** `real`" in entry["HumanReadable"]
    assert output["WaitDeadline"] == poll["PollingArgs"]["deadline"]

    sandbox.wait_for_analysis(params, {"task_uuid": output["TaskID"], "detonation": prefix, "deadline": output["WaitDeadline"]})
    waiting = results.call_args.args[0].to_context()
    assert f"[Open interactive analysis]({url})" in waiting["HumanReadable"]
    assert "**Analysis ID** `real`" in waiting["HumanReadable"]
    assert waiting["Contents"] == {"TaskID": "real", "SandboxURL": url}
    followup = waiting["PollingArgs"]
    assert followup["deadline"] == output["WaitDeadline"]
    assert "queue_id" not in followup
    sandbox.wait_for_analysis(params, followup)
    final = results.call_args.args[0].to_context()
    assert "PollingCommand" not in final
    assert url in final["HumanReadable"]
    assert "**Analysis ID** `real`" in final["HumanReadable"]
    assert [call.args[1] for call in monitor.await_args_list] == ["queued", "queued", "real", "real"]


@pytest.mark.parametrize("resolve,events", [(True, [QUEUED, STARTED]), (False, [RUNNING, DONE])])
def test_replayed_status_before_latest_event(mocker: Any, resolve: bool, events: list[dict]) -> None:
    factory = mocker.patch.object(sandbox.SandboxConnector, "windows")

    async def updates() -> AsyncIterator[dict]:
        for event in events:
            yield event
        pytest.fail("Did not stop at the decisive event")

    client = factory.return_value.__aenter__.return_value
    client.get_task_status_async = mocker.Mock(return_value=updates())
    assert sandbox.monitor_status({}, "real", resolve=resolve) == events[-1]
    client.get_analysis_report_async.assert_not_called()


@pytest.mark.parametrize("status,uuid,completed", [("done", "real", True), ("running", "real", False), ("done", "other", False)])
def test_manual_stop_requires_matching_final_report(mocker: Any, status: str, uuid: str, completed: bool) -> None:
    factory = mocker.patch.object(sandbox.SandboxConnector, "windows")
    client = factory.return_value.__aenter__.return_value
    results = mocker.patch.object(sandbox, "return_results")

    async def updates() -> AsyncIterator[dict]:
        yield {"completed": False, "task": {**RUNNING["task"], "actions": {"manualclosed": True}}}

    client.get_task_status_async = mocker.Mock(side_effect=lambda *args, **kwargs: updates())
    analysis = {"uuid": uuid, "scores": {"verdict": {"threatLevelText": "Malicious activity"}}}
    client.get_analysis_report_async.return_value = {"data": {"status": status, "analysis": analysis}}
    sandbox.wait_for_analysis({}, {"task_uuid": "real"})
    client.get_analysis_report_async.assert_awaited_once_with("real", report_format="json")
    entry = results.call_args.args[0].to_context()
    assert ("PollingCommand" not in entry) == completed
    if completed:
        completion = entry["EntryContext"]["ANYRUN.AnalysisWait(true)"]["Completion"]
        sandbox.get_analysis_verdict({}, {"task_uuid": "real", "completed_only": True, "completion": completion})
        assert results.call_args.args[0].outputs == "Malicious activity"
        client.get_task_status_async.assert_called_once()
        client.get_analysis_report_async.assert_awaited_once()


def test_interleaved_waits_keep_distinct_ids(mocker: Any) -> None:
    mocker.patch.object(
        sandbox,
        "read_status",
        side_effect=[
            QUEUED,
            QUEUED,
            {"status": "RUNNING", "task_uuid": "second"},
            STARTED,
            DONE,
            {**DONE, "task": {**DONE["task"], "uuid": "second"}},
        ],
    )
    results = mocker.patch.object(sandbox, "return_results")
    states = [{"queue_id": "queue-a"}, {"queue_id": "queue-b"}]
    for index in (0, 1, 1, 0, 0, 1):
        sandbox.wait_for_analysis({}, states[index])
        entry = results.call_args.args[0].to_context()
        if "PollingArgs" in entry:
            states[index] = entry["PollingArgs"]
        else:
            assert entry["EntryContext"]["ANYRUN.AnalysisWait(true)"]["TaskID"] == ("real", "second")[index]


def test_repeated_timeout_and_unknown_id_stop(mocker: Any) -> None:
    mocker.patch.object(sandbox, "read_status", side_effect=[TimeoutError(), RunTimeException("Canceled", 404)])
    results = mocker.patch.object(sandbox, "return_results")
    with pytest.raises(sandbox.DemistoException, match="submission"):
        sandbox.wait_for_analysis({}, {"queue_id": "submission", "failures": "4"})
    with pytest.raises(RunTimeException, match="Canceled"):
        sandbox.wait_for_analysis({}, {"queue_id": "submission"})
    results.assert_not_called()


@pytest.mark.parametrize("enabled", ["Enabled", "Disabled"])
@pytest.mark.parametrize(
    "operation",
    [
        "test_module",
        "delete_task",
        "download_analysis_sample",
        "get_analysis_verdict",
        "get_user_limits",
        "get_analysis_history",
        "get_analysis_report",
    ],
)
def test_followup_operations_use_instance_scope(mocker: Any, enabled: str, operation: str) -> None:
    factory = (
        mocker.patch.object(sandbox, "BaseSandboxConnector")
        if operation == "test_module"
        else mocker.patch.object(sandbox.SandboxConnector, "windows")
    )
    connector = factory.return_value.__enter__.return_value
    task = {"status": 100, "uuid": "task", "scores": {"verdict": {"text": "Suspicious activity"}}}
    connector.get_task_status.return_value = (event for event in [{"completed": True, "task": task}])
    connector.get_analysis_report.return_value = {}
    connector.download_file_sample.return_value = b"sample"
    mocker.patch.object(sandbox, "return_results")
    mocker.patch.object(sandbox, "fileResult")
    params = {"enable_teamspace": enabled, "team_id": "team", "customer_id": "customer"}
    if operation in ("test_module", "get_user_limits"):
        getattr(sandbox, operation)(params)
    elif operation == "download_analysis_sample":
        sandbox.download_analysis_sample(params, {"task_uuid": "task"}, "sample")
    else:
        getattr(sandbox, operation)(params, {"task_uuid": "task", "report_format": "json"})
    expected = {"team_id": "team", "customer_id": "customer"} if enabled == "Enabled" else {}
    assert {key: value for key, value in factory.call_args.kwargs.items() if key in ("team_id", "customer_id")} == expected
    assert not {"case_id", "new_case", "view_as_no_case"}.intersection(factory.call_args.kwargs)


def test_submission_error_does_not_retry_outside_case(requests_mock: Any) -> None:
    requests_mock.post("https://api.any.run/v1/analysis", status_code=403, json={"message": "Case access denied"})
    with pytest.raises(RunTimeException):
        sandbox.detonate_url_windows(
            {"enable_teamspace": "Enabled"}, {"obj_url": "https://example.com", "case_id": "case", "create_case": True}
        )
    assert requests_mock.call_count == 1
    assert requests_mock.last_request.json()["caseId"] == "case"


@pytest.fixture
def report_requests(mocker: Any, requests_mock: Any) -> Any:
    """Exercise the SDK's report endpoints with the requests transport."""
    mocker.patch.object(
        sandbox.SandboxConnector,
        "windows",
        side_effect=lambda *args, **kwargs: WindowsConnector(*args, enable_requests=True, **kwargs),
    )
    return requests_mock


@pytest.mark.parametrize(
    "title,output_key",
    [("Execution flow", "ExecutionFlow"), ("Attack chain", "AttackChain")],
)
def test_ai_report(mocker: Any, report_requests: Any, title: str, output_key: str) -> None:
    steps = "1. Opened version 1.2.3. 2. Connected to 192.0.2.1.\n3. Finished."
    summary = {"Executive summary": "Activity detected.", title: steps}
    report_requests.get("https://api.any.run/report/task/ai", json={"aiSummary": summary})
    results = mocker.patch.object(sandbox, "return_results")

    sandbox.get_analysis_report({}, {"task_uuid": "task", "report_format": "ai"})

    results.assert_called_once()
    result = results.call_args.args[0]
    assert result.readable_output == (
        f"### Executive summary\n\nActivity detected.\n\n### {title}\n\n"
        "1. Opened version 1.2.3.\n2. Connected to 192.0.2.1.\n3. Finished."
    )
    assert result.outputs_prefix == "ANYRUN.AISummary"
    assert result.outputs == {"TaskID": "task", "ExecutiveSummary": "Activity detected.", output_key: steps}
    assert result.ignore_auto_extract
    assert result.replace_existing


@pytest.mark.parametrize("report", [None, {}, {"aiSummary": None}, {"aiSummary": {"Executive summary": " ", "Attack chain": []}}])
def test_unavailable_ai_summary(report: Any) -> None:
    result = sandbox.ai_summary_result(report, "task")
    assert result.readable_output == "No AI summary available for analysis task."
    assert result.outputs == {"TaskID": "task"}


def test_ai_summary_prefers_execution_flow() -> None:
    summary = {"Execution flow": "Opened file.", "Attack chain": "Visited site."}
    result = sandbox.ai_summary_result({"aiSummary": summary}, "task")
    assert result.readable_output == "### Execution flow\n\nOpened file."
    assert result.outputs == {"TaskID": "task", "ExecutionFlow": "Opened file."}


@pytest.mark.parametrize("flow", [None, "", "  ", []])
def test_ai_summary_falls_back_to_attack_chain(flow: Any) -> None:
    summary = {"Execution flow": flow, "Attack chain": "Visited <site>."}
    result = sandbox.ai_summary_result({"aiSummary": summary}, "task")
    assert result.readable_output == "### Attack chain\n\nVisited &lt;site&gt;."
    assert result.outputs["AttackChain"] == "Visited <site>."


@pytest.mark.parametrize(
    "report_format,filename", [("tier1-html", "anyrun_tier1_report_task.html"), ("html", "anyrun_report_task.html")]
)
def test_html_report(mocker: Any, report_requests: Any, report_format: str, filename: str) -> None:
    report_requests.get(
        f"https://api.any.run/report/task/summary/{report_format}",
        headers={"Content-Type": "application/octet-stream"},
        text="<html>Report</html>",
    )
    file_result = mocker.patch.object(sandbox, "fileResult")
    results = mocker.patch.object(sandbox, "return_results")

    sandbox.get_analysis_report({}, {"task_uuid": "task", "report_format": report_format})

    file_result.assert_called_once_with(filename, "<html>Report</html>")
    results.assert_called_once_with(file_result.return_value)


@pytest.mark.parametrize("report_format", ["tier1-html", "html"])
@pytest.mark.parametrize("report", [None, "  ", {}])
def test_empty_html_report_returns_command_error(mocker: Any, report_format: str, report: Any) -> None:
    factory = mocker.patch.object(sandbox.SandboxConnector, "windows")
    factory.return_value.__enter__.return_value.get_analysis_report.return_value = report
    results = mocker.patch.object(sandbox, "return_results")

    with pytest.raises(sandbox.DemistoException, match="returned no"):
        sandbox.get_analysis_report({}, {"task_uuid": "task", "report_format": report_format})
    results.assert_not_called()


@pytest.mark.parametrize("report_format", ["ai", "tier1-html", "html"])
def test_report_timeout_returns_command_error(mocker: Any, report_format: str) -> None:
    mocker.patch.object(sandbox.demisto, "command", return_value="anyrun-get-analysis-report")
    mocker.patch.object(sandbox.demisto, "params", return_value={})
    mocker.patch.object(sandbox.demisto, "args", return_value={"task_uuid": "task", "report_format": report_format})
    factory = mocker.patch.object(sandbox.SandboxConnector, "windows")
    factory.return_value.__enter__.return_value.get_analysis_report.side_effect = TimeoutError("Report timed out")
    error = mocker.patch.object(sandbox, "return_error")

    sandbox.main()

    error.assert_called_once()
    assert "Report timed out" in error.call_args.args[0]
