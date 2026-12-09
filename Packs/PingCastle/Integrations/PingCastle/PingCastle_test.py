"""
PingCastle Integration for Cortex XSOAR - Unit Tests file
This file contains the Pytest Tests for the PingCastle Integration

This file tests the get_report command and the report listener request handlers. The listener loop itself is not
tested because that would require mocking the socket.
"""

import io
import json
import shutil
import ssl
import subprocess
from email.message import Message

import CommonServerPython
import demistomock as demisto
import pytest


def test_get_report_no_report_available():
    from PingCastle import get_report_command

    demisto.setIntegrationContext({})
    result = get_report_command({"delete_report": "No"})
    assert result == "No report available"


def test_get_report_delete():
    report = "<example>report</example>"
    from PingCastle import get_report_command

    demisto.setIntegrationContext({"report": report})
    result: CommonServerPython.CommandResults = get_report_command({"delete_report": "Yes"})
    assert result.raw_response == report
    assert result.outputs == {"report": report}
    assert demisto.getIntegrationContext().get("report") is None


def test_get_report_no_delete():
    report = "<example>report</example>"
    from PingCastle import get_report_command

    demisto.setIntegrationContext({"report": report})
    result: CommonServerPython.CommandResults = get_report_command({"delete_report": "No"})
    assert result.raw_response == report
    assert result.outputs == {"report": report}
    assert demisto.getIntegrationContext().get("report") is not None


VALID_API_KEY = "valid-api-key"
requires_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI is not available")


def build_handler(path: str, body: dict, headers: dict | None = None):
    """
    Build a PingCastleHTTPServer request handler without a real socket.
    Returns the handler and a list collecting the response status codes it sent.
    """
    from PingCastle import PingCastleHTTPServer

    raw_body = json.dumps(body).encode("utf-8")
    message = Message()
    message["Content-Length"] = str(len(raw_body))
    for header_name, header_value in (headers or {}).items():
        message[header_name] = header_value

    handler = PingCastleHTTPServer.__new__(PingCastleHTTPServer)
    handler.path = path
    handler.headers = message
    handler.rfile = io.BytesIO(raw_body)
    handler.wfile = io.BytesIO()
    status_codes: list[int] = []
    handler._set_response = lambda code, content_type: status_codes.append(code)  # type: ignore[method-assign]
    return handler, status_codes


@pytest.fixture(autouse=True)
def reset_token(mocker):
    from PingCastle import PingCastleHTTPServer

    PingCastleHTTPServer.token = ""
    mocker.patch.object(demisto, "params", return_value={"apikey": VALID_API_KEY})
    yield
    PingCastleHTTPServer.token = ""


REPORT_BODY = {"xmlReport": "<HealthcheckData></HealthcheckData>", "domain": "example.com"}


@pytest.mark.parametrize(
    "headers, expected_code",
    [
        ({}, 400),
        ({"Authorization": ""}, 400),
        ({"Authorization": "some-token"}, 401),
    ],
)
def test_send_report_rejected_before_login(mocker, headers, expected_code):
    """
    Given: No PingCastle login has happened yet, so no token was issued.
    When: A report is sent with a missing, empty, or arbitrary Authorization header.
    Then: The request is rejected and no incident is created (CRTX-288227).
    """
    create_incidents = mocker.patch.object(demisto, "createIncidents")
    handler, status_codes = build_handler("/api/Agent/SendReport", REPORT_BODY, headers)

    handler.do_POST()

    assert status_codes == [expected_code]
    create_incidents.assert_not_called()


def login(api_key: str) -> tuple[list[int], bytes]:
    handler, status_codes = build_handler("/api/Agent/Login", {"apikey": api_key})
    handler.do_POST()
    return status_codes, handler.wfile.getvalue()


def test_login_issues_strong_token():
    """
    Given: The configured API key.
    When: PingCastle logs in.
    Then: A 200 response carries a 64 character hex token that is stored on the server.
    """
    from PingCastle import PingCastleHTTPServer

    status_codes, response_body = login(VALID_API_KEY)

    assert status_codes == [200]
    assert response_body.decode() == PingCastleHTTPServer.token
    assert len(PingCastleHTTPServer.token) == 64
    int(PingCastleHTTPServer.token, 16)


@pytest.mark.parametrize("api_key, expected_code", [("wrong-key", 401), ("", 400)])
def test_login_rejects_bad_api_key(api_key, expected_code):
    """
    Given: A wrong or empty API key.
    When: A login request is sent.
    Then: It is rejected and no token is issued.
    """
    from PingCastle import PingCastleHTTPServer

    status_codes, _ = login(api_key)

    assert status_codes == [expected_code]
    assert PingCastleHTTPServer.token == ""


def test_login_rejected_when_api_key_not_configured(mocker):
    """
    Given: No API key is configured on the instance.
    When: A login request is sent with any API key.
    Then: It is rejected and no token is issued.
    """
    from PingCastle import PingCastleHTTPServer

    mocker.patch.object(demisto, "params", return_value={})

    status_codes, _ = login("anything")

    assert status_codes == [401]
    assert PingCastleHTTPServer.token == ""


@pytest.mark.parametrize("authorization", ["", "wrong-token"])
def test_send_report_rejected_with_bad_token_after_login(mocker, authorization):
    """
    Given: PingCastle has logged in and a token was issued.
    When: A report is sent with an empty or wrong Authorization header.
    Then: The request is rejected and no incident is created.
    """
    create_incidents = mocker.patch.object(demisto, "createIncidents")
    login(VALID_API_KEY)
    handler, status_codes = build_handler("/api/Agent/SendReport", REPORT_BODY, {"Authorization": authorization})

    handler.do_POST()

    assert status_codes[0] in (400, 401)
    create_incidents.assert_not_called()


def test_send_report_accepted_with_issued_token(mocker):
    """
    Given: PingCastle has logged in and a token was issued.
    When: A report is sent with that token.
    Then: An incident is created and the report is stored in the integration context.
    """
    from PingCastle import PingCastleHTTPServer

    create_incidents = mocker.patch.object(demisto, "createIncidents")
    demisto.setIntegrationContext({})
    login(VALID_API_KEY)
    handler, status_codes = build_handler("/api/Agent/SendReport", REPORT_BODY, {"Authorization": PingCastleHTTPServer.token})

    handler.do_POST()

    assert status_codes == [200]
    create_incidents.assert_called_once()
    assert demisto.getIntegrationContext()["report"] == REPORT_BODY["xmlReport"]


@pytest.mark.parametrize(
    "provided, expected, result",
    [("abc", "abc", True), ("abc", "abd", False), ("", "", False), (None, "", False), ("abc", None, False)],
)
def test_secure_equals(provided, expected, result):
    from PingCastle import secure_equals

    assert secure_equals(provided, expected) is result


def generate_self_signed_pair(tmp_path) -> tuple[str, str]:
    key_path, cert_path = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
        ],
        check=True,
        capture_output=True,
    )
    return cert_path.read_text(), key_path.read_text()


def test_test_module_without_tls():
    """
    Given: No certificate or private key are configured.
    When: test-module runs.
    Then: It returns ok (the listener serves plain HTTP).
    """
    from PingCastle import test_module

    assert test_module({}) == "ok"


def test_test_module_with_only_certificate():
    from PingCastle import test_module

    assert test_module({"certificate": "cert"}) != "ok"


@requires_openssl
def test_build_ssl_context_valid_pair(tmp_path):
    """
    Given: A matching certificate and private key.
    When: Building the TLS context and running test-module.
    Then: A TLS 1.2+ server context is built and test-module returns ok.
    """
    from PingCastle import build_ssl_context, test_module

    certificate, private_key = generate_self_signed_pair(tmp_path)

    context = build_ssl_context(certificate, private_key)

    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert test_module({"certificate": certificate, "private_key": private_key}) == "ok"


@requires_openssl
def test_test_module_mismatched_pair(tmp_path):
    """
    Given: A certificate and a private key that do not belong together.
    When: test-module runs.
    Then: It reports the mismatch.
    """
    from PingCastle import test_module

    first_dir, second_dir = tmp_path / "first", tmp_path / "second"
    first_dir.mkdir()
    second_dir.mkdir()
    certificate, _ = generate_self_signed_pair(first_dir)
    _, other_key = generate_self_signed_pair(second_dir)

    assert test_module({"certificate": certificate, "private_key": other_key}) == "Private and Public keys do not match"
