import asyncio
import json
from contextlib import asynccontextmanager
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

    monkeypatch.setattr(KOAT, "streamable_http_client", lambda url, http_client: None)
    monkeypatch.setattr(KOAT, "MCPClient", NoInfo)
    monkeypatch.setattr(KOAT.httpx2, "AsyncClient", FakeHttp)

    async def run():
        async with make_client()._get_session() as (_, name):
            return name

    assert asyncio.run(run()) == ""


def test_validate_required_params():
    KOAT.validate_required_params("https://x", "k")
    with pytest.raises(ValueError):
        KOAT.validate_required_params("", "k")
    with pytest.raises(ValueError):
        KOAT.validate_required_params("https://x", "")


# --- helper commands: spike check and context summary -------------------------


@pytest.mark.parametrize(
    "text,expected",
    [("Document count: 759", 759), ('{"output": "Document count: 1,234"}', 1234), ("document count:0", 0)],
)
def test_parse_doc_count(text, expected):
    assert KOAT.parse_doc_count(text) == expected


def test_parse_doc_count_rejects_unexpected_text():
    with pytest.raises(Exception):
        KOAT.parse_doc_count("no number here")


@pytest.mark.parametrize(
    "recent,baseline,expected_level,expected_ratio",
    [
        (0, 500, "None", None),  # nothing recent
        (70, 230, "Normal", 1.0),  # 10/day vs 10/day
        (105, 230, "Elevated", 1.5),  # exactly 1.5x
        (300, 230, "Spike", 4.29),  # 42.9/day vs 10/day
        (703, 208, "Spike", 11.1),  # the Citrix NetScaler shape: ~100/day vs ~9/day
        (5, 0, "Elevated", None),  # new topic, only a few posts
        (50, 0, "Spike", None),  # new topic, many posts
        (9, 1, "Elevated", None),  # huge ratio but under MIN_SPIKE_DOCS: never a spike
    ],
)
def test_classify_chatter(recent, baseline, expected_level, expected_ratio):
    out = KOAT.classify_chatter(recent, baseline, lookback_days=7, baseline_days=23)
    assert out["Level"] == expected_level
    if expected_ratio is not None:
        assert out["SpikeRatio"] == pytest.approx(expected_ratio, abs=0.05)
    else:
        assert out["SpikeRatio"] is None or expected_level == "Elevated"


def test_classify_chatter_respects_custom_threshold():
    assert KOAT.classify_chatter(210, 230, 7, 23, spike_threshold=2.0)["Level"] == "Spike"  # 30/day vs 10/day = 3x
    assert KOAT.classify_chatter(210, 230, 7, 23, spike_threshold=5.0)["Level"] == "Elevated"


class FakeToolSession:
    """Answers doc_count / media_summary like the KOAT server and records the calls."""

    def __init__(self, counts, summary="### Summary\n- point"):
        self.counts, self.summary, self.calls = list(counts), summary, []

    async def call_tool(self, name, arguments):
        self.calls.append((name, arguments))
        if name == "doc_count":
            text = json.dumps({"output": f"Document count: {self.counts.pop(0)}"})
        else:
            text = json.dumps({"output": self.summary, "metadata": {}})
        return SimpleNamespace(is_error=False, model_dump=lambda mode="json": {"content": [{"type": "text", "text": text}]})


def patch_session(monkeypatch, fake):
    @asynccontextmanager
    async def fake_get_session(self):
        yield fake, "FakeKOAT"

    monkeypatch.setattr(KOAT.KoatClient, "_get_session", fake_get_session)


def test_chatter_check_queries_recent_then_baseline_and_classifies(monkeypatch):
    fake = FakeToolSession([703, 208])
    patch_session(monkeypatch, fake)
    res = asyncio.run(make_client().chatter_check("Citrix AND NetScaler", 7, 23, 3.0))
    out = res.outputs
    assert out["Level"] == "Spike"
    assert out["RecentCount"] == 703
    assert out["BaselineCount"] == 208
    (n1, a1), (n2, a2) = fake.calls
    assert n1 == n2 == "doc_count"
    assert a1["boolean_query"] == "Citrix AND NetScaler"
    assert a1["from_date"] == "now-7d"
    assert a1["to_date"] == "now"
    assert a2["from_date"] < a2["to_date"]  # ISO timestamps, baseline window runs forward in time


def test_chatter_check_validates_windows():
    for kwargs in ({"lookback_days": 0}, {"lookback_days": 32}, {"baseline_days": 40}):
        with pytest.raises(Exception):
            asyncio.run(make_client().chatter_check("x", **kwargs))
    with pytest.raises(Exception):
        asyncio.run(make_client().chatter_check(""))


def test_context_summary_returns_markdown_and_context(monkeypatch):
    fake = FakeToolSession([], summary="### Exploitation\n- PoC released\n### References\n- https://example.test/a")
    patch_session(monkeypatch, fake)
    res = asyncio.run(make_client().context_summary('"CVE-2026-0001"', "", 14))
    assert "PoC released" in res.readable_output
    assert "https://example.test/a" in res.readable_output
    assert res.outputs["Query"] == '"CVE-2026-0001"'
    assert res.outputs["Text"] == res.readable_output
    name, args = fake.calls[0]
    assert name == "media_summary"
    assert args["from_date"] == "now-14d"
    assert args["boolean_query"] == '"CVE-2026-0001"'
    assert args["format"] == "markdown"
    assert "CVE-2026-0001" in args["question"]


@pytest.mark.parametrize(
    "recent,baseline,expected_text",
    [
        (0, 500, "no recent documents"),
        (300, 230, "4.3x baseline"),
        (50, 0, "new topic, no baseline"),
        (5, 0, "new topic, no baseline"),
    ],
)
def test_classify_chatter_ratio_text(recent, baseline, expected_text):
    out = KOAT.classify_chatter(recent, baseline, lookback_days=7, baseline_days=23)
    assert out["RatioText"] == expected_text


def test_chatter_check_rejects_a_threshold_that_makes_everything_a_spike():
    for threshold in (0, 1, -2):
        with pytest.raises(Exception, match="greater than 1"):
            asyncio.run(make_client().chatter_check("x", spike_threshold=threshold))


def test_context_summary_validates_inputs():
    with pytest.raises(Exception, match="query is required"):
        asyncio.run(make_client().context_summary(""))
    with pytest.raises(Exception, match="lookback_days"):
        asyncio.run(make_client().context_summary("x", lookback_days=0))


def test_context_summary_removes_images_from_untrusted_text(monkeypatch):
    summary = "Intro ![beacon](https://evil.test/p.gif?x=1) and <img src='https://evil.test/q.png'> done. [link](https://ok.test)"
    patch_session(monkeypatch, FakeToolSession([], summary=summary))
    text = asyncio.run(make_client().context_summary("x")).outputs["Text"]
    assert "evil.test" not in text
    assert "[image removed]" in text
    assert "[link](https://ok.test)" in text  # ordinary links stay: they are the citations


def test_number_arg():
    assert KOAT.number_arg({}, "lookback_days", 7) == 7
    assert KOAT.number_arg({"lookback_days": ""}, "lookback_days", 7) == 7
    assert KOAT.number_arg({"lookback_days": "0"}, "lookback_days", 7) == 0  # 0 is passed on and rejected, not turned into 7
    assert KOAT.number_arg({"spike_threshold": "2.5"}, "spike_threshold", 3.0, whole=False) == 2.5
    for bad in ("abc", "1.5"):
        with pytest.raises(Exception, match="lookback_days"):
            KOAT.number_arg({"lookback_days": bad}, "lookback_days", 7)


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

    async def chatter_check(self, *args):
        self.calls.append(("chatter_check", args))
        return "chatter"

    async def context_summary(self, *args):
        self.calls.append(("context_summary", args))
        return "summary"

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
    assert run_main(monkeypatch, "koat-auth-test")[2].calls == [("test_connection", True)]
    assert run_main(monkeypatch, "list-tools")[2].calls == [("list_tools", "koat")]
    assert run_main(monkeypatch, "call-tool", {"name": "doc_count", "arguments": "{}"})[2].calls == [
        ("call_tool", "doc_count", "{}")
    ]


def test_main_passes_chatter_check_arguments_and_defaults(monkeypatch):
    _, _, client = run_main(monkeypatch, "koat-chatter-check", {"query": "q"})
    assert client.calls == [("chatter_check", ("q", 7, 23, 3.0))]
    _, _, client = run_main(
        monkeypatch, "koat-chatter-check", {"query": "q", "lookback_days": "2", "baseline_days": "10", "spike_threshold": "2.5"}
    )
    assert client.calls == [("chatter_check", ("q", 2, 10, 2.5))]


def test_main_passes_context_summary_arguments(monkeypatch):
    _, _, client = run_main(monkeypatch, "koat-context-summary", {"query": "q", "question": "why", "lookback_days": "3"})
    assert client.calls == [("context_summary", ("q", "why", 3))]


def test_main_reports_a_bad_number_instead_of_crashing(monkeypatch):
    results, errors, client = run_main(monkeypatch, "koat-chatter-check", {"query": "q", "spike_threshold": "abc"})
    assert not results
    assert "spike_threshold must be a number" in errors[0]
    assert client.closed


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
