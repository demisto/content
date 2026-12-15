import asyncio
from types import SimpleNamespace

import pytest

import demistomock as demisto
import KOATMCP as KOAT
from MCPApiModule import AuthMethods


def make_client():
    return KOAT.KoatClient(
        base_url="https://example.invalid/mcp",
        auth_type=AuthMethods.NO_AUTHORIZATION,
        command_prefix="koat",
        custom_headers={"X-Api-Key": "test-api-key"},
    )


class FakeMCPClient:
    """Stands in for the SDK client: records how it was built and exposes server_info."""

    built: dict = {}

    def __init__(self, transport, mode="auto"):
        FakeMCPClient.built = {"transport": transport, "mode": mode}
        self.server_info = SimpleNamespace(name="FakeKOAT")
        self.protocol_version = "2026-07-28"

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakeHttp:
    built: dict = {}

    def __init__(self, **kw):
        FakeHttp.built = kw

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def test_session_sends_api_key_header_and_long_timeout(monkeypatch):
    monkeypatch.setattr(KOAT, "streamable_http_client", lambda url, http_client: ("transport", url))
    monkeypatch.setattr(KOAT, "MCPClient", FakeMCPClient)
    monkeypatch.setattr(KOAT.httpx2, "AsyncClient", FakeHttp)

    async def run():
        async with make_client()._get_session() as (session, name):
            return session, name

    session, name = asyncio.run(run())
    assert name == "FakeKOAT"
    assert isinstance(session, FakeMCPClient)
    assert FakeMCPClient.built == {"transport": ("transport", "https://example.invalid/mcp"), "mode": "auto"}
    assert FakeHttp.built["headers"] == {"X-Api-Key": "test-api-key"}
    assert FakeHttp.built["timeout"] is KOAT.HTTP_TIMEOUT
    assert KOAT.HTTP_TIMEOUT.read == 240.0


def test_session_name_is_empty_without_server_info(monkeypatch):
    class NoInfo(FakeMCPClient):
        def __init__(self, transport, mode="auto"):
            self.server_info = None
            self.protocol_version = "2025-06-18"

    monkeypatch.setattr(KOAT, "streamable_http_client", lambda url, http_client: None)
    monkeypatch.setattr(KOAT, "MCPClient", NoInfo)
    monkeypatch.setattr(KOAT.httpx2, "AsyncClient", FakeHttp)

    async def run():
        async with make_client()._get_session() as (_, name):
            return name

    assert asyncio.run(run()) == ""


def test_validate_required_params():
    KOAT.validate_required_params("k")
    with pytest.raises(ValueError):
        KOAT.validate_required_params("")


class FakeClient:
    """Stands in for KoatClient in main(): records how it was built and what was called."""

    last = None

    def __init__(self, **kw):
        FakeClient.last = self
        self.kw, self.calls, self.closed = kw, [], False

    async def test_connection(self, auth_test=False):
        self.calls.append(("test_connection", auth_test))
        return "ok"

    async def list_tools(self, server_name):
        self.calls.append(("list_tools", server_name))
        return "tools"

    async def call_tool(self, name, arguments):
        self.calls.append(("call_tool", name, arguments))
        return "called"

    async def close(self):
        self.closed = True


def run_main(monkeypatch, command, args=None, params=None):
    params = {"token": {"password": "secret-key"}} if params is None else params
    results, errors = [], []
    monkeypatch.setattr(demisto, "params", lambda: params)
    monkeypatch.setattr(demisto, "args", lambda: args or {})
    monkeypatch.setattr(demisto, "command", lambda: command)
    monkeypatch.setattr(KOAT, "KoatClient", FakeClient)
    monkeypatch.setattr(KOAT, "return_results", results.append)
    monkeypatch.setattr(KOAT, "return_error", errors.append)
    FakeClient.last = None
    asyncio.run(KOAT.main())
    return results, errors, FakeClient.last


def test_main_builds_the_client_with_the_api_key_header_and_preset_url(monkeypatch):
    _, errors, client = run_main(monkeypatch, "test-module")
    assert not errors
    assert client.kw["base_url"] == "https://mcp.koat.ai/mcp"
    assert client.kw["custom_headers"] == {"X-Api-Key": "secret-key"}
    assert client.kw["auth_type"] == KOAT.AuthMethods.NO_AUTHORIZATION
    assert client.kw["verify"] is True
    assert client.closed


def test_main_routes_commands(monkeypatch):
    results, _, client = run_main(monkeypatch, "test-module")
    assert (results, client.calls) == (["ok"], [("test_connection", False)])
    assert run_main(monkeypatch, "list-tools")[2].calls == [("list_tools", "koat")]
    assert run_main(monkeypatch, "call-tool", {"name": "doc_count", "arguments": "{}"})[2].calls == [
        ("call_tool", "doc_count", "{}")
    ]


def test_main_requires_an_api_key(monkeypatch):
    _, errors, client = run_main(monkeypatch, "test-module", params={"token": {}})
    assert "API Key is required" in errors[0]
    assert client is None


def test_main_rejects_an_unknown_command(monkeypatch):
    _, errors, _ = run_main(monkeypatch, "koat-nope")
    assert "not implemented" in errors[0]


def test_error_message_explains_a_rejected_key():
    assert "Check that the API key is correct" in KOAT.error_message("mcp.shared.exceptions.MCPError: Not Found")
    assert KOAT.error_message("KOAT tool error: boom") == "KOAT tool error: boom"
