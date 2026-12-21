from typing import Any

from email import policy
from email.parser import BytesParser

import pytest
from anyrun import RunTimeException
from anyrun.connectors.sandbox.operation_systems import WindowsConnector, LinuxConnector, AndroidConnector

import AnyRunSandbox as sandbox
from AnyRunSandbox import get_authentication, build_context_path


def test_get_authentication_add_a_valid_prefix():
    params = {"credentials": {"password": "asdAD13SADm1"}}
    assert get_authentication(params) == "API-KEY asdAD13SADm1"


def test_build_context_path_returns_a_valid_path_according_to_the_connector_instance():
    assert build_context_path("file", WindowsConnector(api_key="test")) == "ANYRUN_DetonateFileWindows.TaskID"
    assert build_context_path("file", LinuxConnector(api_key="test")) == "ANYRUN_DetonateFileLinux.TaskID"
    assert build_context_path("file", AndroidConnector(api_key="test")) == "ANYRUN_DetonateFileAndroid.TaskID"

    assert build_context_path("url", WindowsConnector(api_key="test")) == "ANYRUN_DetonateUrlWindows.TaskID"
    assert build_context_path("url", LinuxConnector(api_key="test")) == "ANYRUN_DetonateUrlLinux.TaskID"
    assert build_context_path("url", AndroidConnector(api_key="test")) == "ANYRUN_DetonateUrlAndroid.TaskID"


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
    pytest.param(
        {"enable_teamspace": "Disabled"}, {"case_id": "", "create_case": True}, {}, id="disabled-create-case"
    ),
    pytest.param(
        {"enable_teamspace": "Disabled"}, {"case_id": " \t", "create_case": "true"}, {}, id="disabled-create-case-string"
    ),
    pytest.param(
        {"enable_teamspace": "Disabled"}, {"case_id": 123, "create_case": "invalid"}, {}, id="disabled-invalid-values"
    ),
    pytest.param({"enable_teamspace": "false"}, {"case_id": "case", "create_case": "true"}, {}, id="disabled-string"),
    pytest.param({"enable_teamspace": "Enabled"}, {"case_id": "case", "create_case": True}, {"caseId": "case"}, id="id-wins"),
    pytest.param({"enable_teamspace": "Enabled"}, {"case_id": " case ",
                 "create_case": "false"}, {"caseId": "case"}, id="existing"),
    pytest.param(
        {"enable_teamspace": "Enabled"}, {"case_id": "case", "create_case": "invalid"}, {"caseId": "case"}, id="ignore-unused-flag"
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


@pytest.mark.parametrize(
    "os_name,connector_type", [("windows", WindowsConnector), ("linux", LinuxConnector), ("android", AndroidConnector)]
)
@pytest.mark.parametrize("analysis_type", ["file", "url"])
@pytest.mark.parametrize("settings,submission_args,expected", SUBMISSION_OPTIONS)
def test_detonation_sends_selected_tags_and_teamspace_fields(
    mocker: Any,
    requests_mock: Any,
    os_name: str,
    connector_type: type,
    analysis_type: str,
    settings: dict,
    submission_args: dict,
    expected: dict,
) -> None:
    params = {"credentials": {"password": "test-key"}, "team_id": "team", "customer_id": "customer", **settings}
    mocker.patch.object(
        sandbox.SandboxConnector,
        os_name,
        side_effect=lambda *args, **kwargs: connector_type(*args, enable_requests=True, **kwargs),
    )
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
    assert "create_case" not in fields
    assert requests_mock.call_count == 1
    assert args == original_args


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
    connector.get_task_status.return_value = []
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


def test_submission_error_does_not_retry_outside_case(mocker: Any, requests_mock: Any) -> None:
    mocker.patch.object(
        sandbox.SandboxConnector,
        "windows",
        side_effect=lambda *args, **kwargs: WindowsConnector(*args, enable_requests=True, **kwargs),
    )
    requests_mock.post("https://api.any.run/v1/analysis", status_code=403, json={"message": "Case access denied"})
    with pytest.raises(RunTimeException):
        sandbox.detonate_url_windows(
            {"enable_teamspace": "Enabled"}, {"obj_url": "https://example.com", "case_id": "case", "create_case": True}
        )
    assert requests_mock.call_count == 1
    assert requests_mock.last_request.json()["caseId"] == "case"
