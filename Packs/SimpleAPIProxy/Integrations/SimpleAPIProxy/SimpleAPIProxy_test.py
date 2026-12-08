import json

import pytest

import demistomock as demisto

API_PATH = "https://upstream.example.com"
PARAMS = {
    "api_path": API_PATH,
    "api_credential_type": "Bearer Token",
    "api_credentials": {"identifier": "", "password": "UPSTREAM-SECRET"},
    "api_permissions": json.dumps({"Permissions": [{"target": "/api/v1/status", "allowed_methods": ["GET"]}]}),
    "longRunningPort": "8000",
    "allow_unauthenticated": True,
}


@pytest.fixture
def client(mocker):
    mocker.patch.object(demisto, "params", return_value=PARAMS)
    import importlib

    import SimpleAPIProxy
    from fastapi.testclient import TestClient

    importlib.reload(SimpleAPIProxy)
    return TestClient(SimpleAPIProxy.app)


@pytest.mark.parametrize(
    "target, expected",
    [
        ("/api/v1/status", True),
        ("/api/v1/status/123", True),
        ("/api/v1/status?x=1&y=2", True),
        ("/api/v1/status/..data", True),
        ("/api/v1/status/../../../admin/users", False),
        ("/api/v1/status/./../admin", False),
        ("/api/v1/status/%2e%2e/%2e%2e/admin", False),
        ("/api/v1/status/%2E%2E/admin", False),
        ("/api/v1/status/%252e%252e/admin", False),
        ("/api/v1/status/..", False),
        ("/api/v1/status\\..\\admin", False),
        ("/api/v1/status/%5c..%5cadmin", False),
        ("/api/v1/status/\n", False),
        ("//evil.com/api/v1/status", False),
        ("@evil.com/api/v1/status", False),
        ("api/v1/status", False),
        ("", False),
        (None, False),
        (123, False),
    ],
)
def test_is_safe_target(mocker, target, expected):
    """
    Given: A client-supplied target path.
    When: Validating the target before matching it against the allowlist.
    Then: Targets containing (encoded) dot-segments, backslashes, control chars or not being clean absolute paths are rejected.
    """
    mocker.patch.object(demisto, "params", return_value=PARAMS)
    import SimpleAPIProxy

    assert SimpleAPIProxy.is_safe_target(target) is expected


@pytest.mark.parametrize(
    "url, api_path, expected",
    [
        ("https://upstream.example.com/api/v1/status", "https://upstream.example.com", True),
        ("https://upstream.example.com/base/api", "https://upstream.example.com/base", True),
        ("https://upstream.example.com.evil.com/api", "https://upstream.example.com", False),
        ("https://upstream.example.com@evil.com/api", "https://upstream.example.com", False),
        ("https://other.example.com/base/api", "https://upstream.example.com/base", False),
        ("http://upstream.example.com/api", "https://upstream.example.com", False),
    ],
)
def test_is_url_within_api_path(mocker, url, api_path, expected):
    """
    Given: A final URL and the configured Target API Base Path.
    When: Verifying the URL before forwarding the request.
    Then: Only URLs on the same scheme, host and base path are allowed.
    """
    mocker.patch.object(demisto, "params", return_value=PARAMS)
    import SimpleAPIProxy

    assert SimpleAPIProxy.is_url_within_api_path(url, api_path) is expected


def test_handle_post_allowed_target(client, requests_mock):
    """
    Given: An allowlisted target and method.
    When: Posting a proxy request.
    Then: The request is forwarded to the upstream API with the stored credential.
    """
    upstream = requests_mock.get(f"{API_PATH}/api/v1/status/1", json={"status": "ok"})

    response = client.post("/", json={"target": "/api/v1/status/1", "method": "GET"})

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert upstream.last_request.headers["Authorization"] == "Bearer UPSTREAM-SECRET"


@pytest.mark.parametrize(
    "target",
    [
        "/api/v1/status/../../../admin/users",
        "/api/v1/status/%2e%2e/%2e%2e/admin/users",
        "/api/v1/status/%252e%252e/admin/users",
    ],
)
def test_handle_post_path_traversal_blocked(client, requests_mock, target):
    """
    Given: A target that starts with an allowlisted prefix but contains path traversal segments.
    When: Posting a proxy request.
    Then: The request is rejected and never forwarded to the upstream API.
    """
    restricted = requests_mock.get(f"{API_PATH}/admin/users", json={"RESTRICTED": True})

    response = client.post("/", json={"target": target, "method": "GET"})

    assert response.status_code == 400
    assert response.text == "Invalid target."
    assert not restricted.called
    assert not requests_mock.called


@pytest.mark.parametrize("body", [None, [], ["/api/v1/status"], "/api/v1/status", 1])
def test_handle_post_non_dict_body(client, requests_mock, body):
    """
    Given: A valid JSON request body that is not a JSON object.
    When: Posting a proxy request.
    Then: The request is rejected with HTTP 400 and never forwarded to the upstream API.
    """
    response = client.post("/", content=json.dumps(body), headers={"Content-Type": "application/json"})

    assert response.status_code == 400
    assert response.text == "Invalid request body."
    assert not requests_mock.called


def test_handle_post_target_not_allowlisted(client, requests_mock):
    """
    Given: A target that is not in the allowlist.
    When: Posting a proxy request.
    Then: The request is rejected with "Target not found.".
    """
    response = client.post("/", json={"target": "/admin/users", "method": "GET"})

    assert response.status_code == 400
    assert response.text == "Target not found."
    assert not requests_mock.called


def test_handle_post_method_not_allowed(client, requests_mock):
    """
    Given: An allowlisted target with a method that is not allowed.
    When: Posting a proxy request.
    Then: The request is rejected with "Method not allowed.".
    """
    response = client.post("/", json={"target": "/api/v1/status", "method": "DELETE"})

    assert response.status_code == 400
    assert response.text == "Method not allowed."
    assert not requests_mock.called


@pytest.mark.parametrize(
    "allowed_target, target, expected",
    [
        ("/api/status", "/api/status", True),
        ("/api/status", "/api/status/123", True),
        ("/api/status", "/api/status?x=1", True),
        ("/api/status", "/api/status#top", True),
        ("/api/status", "/api/status-admin", False),
        ("/api/status", "/api/statusX/secret", False),
        ("/api/status", "/api", False),
        ("/api/status/", "/api/status/123", True),
        ("/api/status/", "/api/status", False),
        ("/api/(status|health)", "/api/health/1", True),
        ("/api/(status|health)", "/api/healthz", False),
    ],
)
def test_is_target_allowed(mocker, allowed_target, target, expected):
    """
    Given: An allowlist entry and a client-supplied target.
    When: Matching the target against the entry.
    Then: The target is allowed only when the entry matches up to a path segment boundary.
    """
    mocker.patch.object(demisto, "params", return_value=PARAMS)
    import SimpleAPIProxy

    assert SimpleAPIProxy.is_target_allowed(allowed_target, target) is expected


@pytest.mark.parametrize("target", ["/api/v1/status-admin", "/api/v1/statusX/secret"])
def test_handle_post_segment_boundary_blocked(client, requests_mock, target):
    """
    Given: A target that starts with an allowlisted entry but continues the last path segment.
    When: Posting a proxy request.
    Then: The request is rejected with "Target not found." and never forwarded to the upstream API.
    """
    response = client.post("/", json={"target": target, "method": "GET"})

    assert response.status_code == 400
    assert response.text == "Target not found."
    assert not requests_mock.called


@pytest.mark.parametrize("credentials", [None, {}, {"identifier": "", "password": ""}])
def test_handle_post_unauthenticated_rejected_by_default(mocker, requests_mock, credentials):
    """
    Given: An instance without credentials that did not enable "Allow unauthenticated access".
    When: Posting a proxy request without authentication.
    Then: The request is rejected with HTTP 401 and never forwarded to the upstream API.
    """
    import importlib

    import SimpleAPIProxy
    from fastapi.testclient import TestClient

    params = {**PARAMS, "credentials": credentials, "allow_unauthenticated": False}
    mocker.patch.object(demisto, "params", return_value=params)
    importlib.reload(SimpleAPIProxy)

    response = TestClient(SimpleAPIProxy.app).post("/", json={"target": "/api/v1/status", "method": "GET"})

    assert response.status_code == 401
    assert response.text == "Authorization failed."
    assert not requests_mock.called


def test_handle_post_unauthenticated_allowed_with_opt_in(client, requests_mock):
    """
    Given: An instance without credentials that explicitly enabled "Allow unauthenticated access".
    When: Posting a proxy request without authentication.
    Then: The request is forwarded to the upstream API.
    """
    requests_mock.get(f"{API_PATH}/api/v1/status", json={"status": "ok"})

    response = client.post("/", json={"target": "/api/v1/status", "method": "GET"})

    assert response.status_code == 200


@pytest.mark.parametrize(
    "credentials, allow_unauthenticated, expected_is_error, expected_message_part",
    [
        (None, False, True, "all requests are rejected"),
        ({"identifier": "", "password": ""}, False, True, "all requests are rejected"),
        (None, True, False, "Allow unauthenticated access"),
    ],
)
def test_report_authentication_status_without_credentials(
    mocker, credentials, allow_unauthenticated, expected_is_error, expected_message_part
):
    """
    Given: An instance without listener credentials, with or without "Allow unauthenticated access".
    When: Reporting the authentication status on startup.
    Then: The instance health shows an error when requests are rejected, and a warning when access is unauthenticated.
    """
    params = {**PARAMS, "credentials": credentials, "allow_unauthenticated": allow_unauthenticated}
    mocker.patch.object(demisto, "params", return_value=params)
    health = mocker.patch.object(demisto, "updateModuleHealth")
    import SimpleAPIProxy

    SimpleAPIProxy.report_authentication_status()

    health.assert_called_once()
    assert expected_message_part in health.call_args.args[0]
    assert health.call_args.kwargs.get("is_error", False) is expected_is_error


def test_report_authentication_status_with_credentials(mocker):
    """
    Given: An instance with listener credentials.
    When: Reporting the authentication status on startup.
    Then: Nothing is reported.
    """
    params = {**PARAMS, "credentials": {"identifier": "user", "password": "pass"}}
    mocker.patch.object(demisto, "params", return_value=params)
    health = mocker.patch.object(demisto, "updateModuleHealth")
    import SimpleAPIProxy

    SimpleAPIProxy.report_authentication_status()

    health.assert_not_called()


def test_test_module_fails_without_authentication_configured(mocker):
    """
    Given: An instance without listener credentials that did not enable "Allow unauthenticated access".
    When: Running test-module.
    Then: The test fails with a message explaining how to configure authentication.
    """
    params = {**PARAMS, "credentials": None, "allow_unauthenticated": False}
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(demisto, "error")
    import SimpleAPIProxy

    return_error = mocker.patch.object(SimpleAPIProxy, "return_error")
    run = mocker.patch.object(SimpleAPIProxy, "run_log_running")

    SimpleAPIProxy.main()

    run.assert_not_called()
    assert "Allow unauthenticated access" in return_error.call_args.args[0]
