import pytest
import requests

import demistomock as demisto
from GenericAPICall import Client, api_call_command

BASE_URL = "https://example.com"


def make_response(content: bytes = b"file content") -> requests.Response:
    res = requests.Response()
    res.status_code = 200
    res.reason = "OK"
    res.url = f"{BASE_URL}/report"
    res._content = content
    return res


@pytest.mark.parametrize(
    "file_args, expected_name",
    [
        ({"file_name": "report.pdf"}, "report.pdf"),
        ({}, "http-file"),
        ({"filename": "undeclared.pdf"}, "http-file"),
    ],
)
def test_api_call_command_save_as_file_name(mocker, file_args, expected_name):
    """
    Given:
        - The generic-api-call command with save_as_file=true and a custom file_name,
          no file name, or the undeclared filename argument.
    When:
        - Running api_call_command.
    Then:
        - The response is saved under the file_name value, or "http-file" otherwise.
    """
    mocker.patch.object(demisto, "params", return_value={"is_auth": False})
    mocker.patch.object(
        demisto,
        "args",
        return_value={
            "method": "GET",
            "urlpath": "/report",
            "parse_response_as": "raw_response",
            "save_as_file": "true",
            **file_args,
        },
    )
    client = Client(BASE_URL, auth=None, verify=False, proxy=False)
    mocker.patch.object(client, "http_request", return_value=make_response())
    file_result = mocker.patch("GenericAPICall.fileResult", return_value={})

    api_call_command(client)

    file_result.assert_called_once_with(expected_name, b"file content")
