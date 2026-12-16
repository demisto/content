from CommonServerPython import *
import pytest
from CarbonBlackProtect import main
import demistomock as demisto


@pytest.mark.parametrize(
    "params, expected_result",
    [
        ({"url": "https://ec2.us.compute-1.amazonaws.com"}, "API Token must be provided."),
    ],
)
def test_params(mocker, params, expected_result):
    """
    Given:
      - Configuration parameters
    When:
      - One of the required parameters are missed.
    Then:
      - Ensure the exception message as expected.
    """
    mocker.patch.object(demisto, "params", return_value=params)

    with pytest.raises(Exception) as e:
        main()

    assert expected_result in str(e.value)


def test_remove_prefix():
    from CarbonBlackProtect import remove_prefix

    prefix = "test_prefix"

    str_with_prefix = f"{prefix}a"
    expected_response = "a"
    assert remove_prefix(prefix, str_with_prefix) == expected_response

    str_without_prefix = f"b{prefix}"
    expected_response = str_without_prefix
    assert remove_prefix(prefix, str_without_prefix) == expected_response

    str_with_two_prefixes = f"{prefix}{prefix}c"
    expected_response = f"{prefix}c"
    assert remove_prefix(prefix, str_with_two_prefixes) == expected_response


def test_event_severity_to_dbot_score():
    malicious_scores = (2,)
    warning_scores = (4, 5)
    unknown_scores = (3, "6", 7)

    assert_score(malicious_scores, 3)
    assert_score(warning_scores, 2)
    assert_score(unknown_scores, 0)


def test_cbp_date_to_timestamp():
    from CarbonBlackProtect import cbp_date_to_timestamp

    cbp_time_with_milis = "2019-04-19T15:20:42.000000Z"
    expected_ts = date_to_timestamp(cbp_time_with_milis, date_format="%Y-%m-%dT%H:%M:%S.%fZ")
    assert cbp_date_to_timestamp(cbp_time_with_milis) == expected_ts

    cbp_time_without_milis = "2019-04-19T15:20:42Z"
    expected_ts = date_to_timestamp(cbp_time_without_milis, date_format="%Y-%m-%dT%H:%M:%SZ")
    assert cbp_date_to_timestamp(cbp_time_without_milis) == expected_ts

    try:
        non_cbp_time = "20-04-2019T15:20:42"
        cbp_date_to_timestamp(non_cbp_time)
        raise AssertionError("cbp_date_to_timestamp should fail when passing non-cbp format dates")
    except ValueError:
        # if got here, then the right error was passed, so no further checks are required
        pass


def test_remove_keys_with_empty_value():
    from CarbonBlackProtect import remove_keys_with_empty_value

    base_dict = {"first": 1, "second": 2}
    assert remove_keys_with_empty_value(base_dict) == base_dict

    dict_with_empty_value = dict(base_dict)
    dict_with_empty_value["third"] = None
    dict_with_empty_value["fourth"] = ""
    assert remove_keys_with_empty_value(dict_with_empty_value) == base_dict


def assert_score(severity_tuple, expected_output):
    from CarbonBlackProtect import event_severity_to_dbot_score

    for severity in severity_tuple:
        assert event_severity_to_dbot_score(severity) == expected_output


@pytest.mark.parametrize(
    "args, expected_value",
    [
        ({"reputationApprovalsEnabled": "true"}, "true"),
        ({"reputationApprovalsEnabled ": "false"}, "false"),
        ({}, None),
    ],
)
def test_update_file_rule_command_reputation_approvals_enabled(mocker, args: dict, expected_value: str | None):
    """
    Given:
      - The reputationApprovalsEnabled argument, the deprecated 'reputationApprovalsEnabled ' argument
        (with a trailing space), or neither.
    When:
      - Running the cbp-fileRule-update command.
    Then:
      - Ensure the value is passed to the API request in both cases.
    """
    import CarbonBlackProtect

    mocker.patch.object(demisto, "args", return_value={"hash": "abc", "fileState": "1", **args})
    update_file_rule = mocker.patch.object(CarbonBlackProtect, "update_file_rule", return_value={})
    mocker.patch.object(demisto, "results")

    CarbonBlackProtect.update_file_rule_command()

    reputation_approvals_enabled = update_file_rule.call_args[0][7]
    assert reputation_approvals_enabled == expected_value


def test_approve_file_locally_calls_catalog_api(mocker):
    """A local approval targets only the supplied file and computer."""
    import CarbonBlackProtect

    request = mocker.patch.object(CarbonBlackProtect, "http_request")

    CarbonBlackProtect.approve_file_locally(7, 42)
    request.assert_called_once_with(
        "PUT",
        "/fileCatalog/42",
        params={"changeLocalStateForComputerId": 7, "newApprovalState": 2},
        parse_json=False,
    )


def test_http_request_accepts_empty_success_response(mocker):
    """An accepted 204 response must not turn a successful action into an error."""
    import CarbonBlackProtect

    response = mocker.Mock(status_code=204)
    request = mocker.patch.object(CarbonBlackProtect.requests, "request", return_value=response)

    assert CarbonBlackProtect.http_request("PUT", "/fileCatalog/42") == {}
    request.assert_called_once()


def test_approve_file_locally_command_reports_submitted_request(mocker):
    """The command reports submission without claiming the agent changed state."""
    import CarbonBlackProtect

    mocker.patch.object(demisto, "args", return_value={"computerId": "7", "fileCatalogId": "42"})
    approve = mocker.patch.object(CarbonBlackProtect, "approve_file_locally")
    return_results_mock = mocker.patch.object(CarbonBlackProtect, "return_results")

    CarbonBlackProtect.approve_file_locally_command()

    approve.assert_called_once_with(7, 42)
    result = return_results_mock.call_args.args[0]
    assert result.outputs_prefix == "CBP.LocalApproval"
    assert result.outputs == {"ComputerID": 7, "FileCatalogID": 42, "Status": "Submitted"}


@pytest.mark.parametrize("computer_id,file_catalog_id", [("abc", "42"), ("7", "0"), ("", "42")])
@pytest.mark.parametrize("computer_id,file_catalog_id", [("abc", "42"), ("7", "0"), ("", "42")])
def test_approve_file_locally_rejects_invalid_ids(mocker, computer_id, file_catalog_id):

def test_approve_file_locally_rejects_invalid_ids(mocker, computer_id, file_catalog_id):
    """Invalid IDs never reach the approval API."""
    import CarbonBlackProtect

    mocker.patch.object(demisto, "args", return_value={"computerId": computer_id, "fileCatalogId": file_catalog_id})
    approve = mocker.patch.object(CarbonBlackProtect, "approve_file_locally")
    mocker.patch.object(CarbonBlackProtect, "return_error", side_effect=ValueError("invalid IDs"))

    with pytest.raises(ValueError, match="invalid IDs"):
        CarbonBlackProtect.approve_file_locally_command()

    approve.assert_not_called()