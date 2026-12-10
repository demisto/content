"""
SOCFWPackManager_test.py

Unit tests for the SOCFWPackManager integration.
Run:
    pytest Packs/SocFrameworkManager/Integrations/SOCFWPackManager/SOCFWPackManager_test.py -v
"""

import importlib
import json
import os
import shutil
import sys
import tempfile
import types
import zipfile

import pytest


MODULE_NAME = "SOCFWPackManager"


# ---------------------------------------------------------------------------
# CommonServerPython stub
# ---------------------------------------------------------------------------


def _make_common_server_python_stub(captured_results, captured_errors):
    """Build a minimal CommonServerPython module rich enough that the
    integration's ``from CommonServerPython import *`` resolves every name
    the integration references at import time.

    Attributes on this module are pulled into the integration namespace by
    the wildcard import — that's how ``BaseClient`` becomes available inside
    SOCFWPackManager.py during test load.
    """

    common = types.ModuleType("CommonServerPython")

    class _StubBaseClient:
        """Minimal BaseClient compatible with the integration's usage.

        Pack downloads bypass ``_http_request``; tests patch
        ``ContentClient._fetch_unauthenticated`` or ``DownloadClient._http_request`` instead.
        """

        def __init__(self, base_url, verify=True, proxy=False, headers=None, **kwargs):
            self._base_url = base_url
            self._verify = verify
            self._proxy = proxy
            self._headers = headers or {}

        def _http_request(self, method, url_suffix="", full_url=None, **kwargs):
            raise NotImplementedError("Test must replace _http_request on the client instance.")

    class _StubDemistoException(Exception):
        pass

    def _arg_to_boolean(value):
        if isinstance(value, bool):
            return value
        if value is None:
            return False
        if isinstance(value, str):
            return value.strip().lower() in ("true", "yes", "1", "y", "on")
        return bool(value)

    def _return_results(value):
        captured_results.append(value)

    def _return_error(message):
        captured_errors.append(message)
        raise RuntimeError(message)

    def _command_results(**kw):
        return kw

    common.BaseClient = _StubBaseClient
    common.DemistoException = _StubDemistoException
    common.argToBoolean = _arg_to_boolean
    common.return_results = _return_results
    common.return_error = _return_error
    common.CommandResults = _command_results

    return common


def load_integration(params=None, args=None):
    """(Re)load the integration module under a fresh stub harness."""
    dm = types.SimpleNamespace()
    dm._params = params or {}
    dm._args = args or {}
    dm._results = []
    dm._errors = []

    dm.params = lambda: dm._params
    dm.args = lambda: dm._args
    dm.command = lambda: dm._args.get("__command__", "socfw-install-pack")
    dm.debug = lambda x: None
    dm.error = lambda x: None

    sys.modules["demistomock"] = dm
    sys.modules["CommonServerPython"] = _make_common_server_python_stub(dm._results, dm._errors)

    if MODULE_NAME in sys.modules:
        del sys.modules[MODULE_NAME]

    module = importlib.import_module(MODULE_NAME)
    return module, dm


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _StreamingResponse:
    """Mock matching the ``iter_content``/``headers`` surface used by
    ``ContentClient.stream_download_zip``."""

    def __init__(self, content: bytes, status_code: int = 200, headers=None):
        self._content = content
        self.status_code = status_code
        self.headers = headers or {}
        self.ok = status_code < 400
        self.closed = False

    def close(self):
        self.closed = True

    def iter_content(self, chunk_size=1):
        idx = 0
        while idx < len(self._content):
            yield self._content[idx : idx + chunk_size]
            idx += chunk_size


def _make_client(mod, *, verify=True, proxy=False):
    """Build a ContentClient with neutral creds for tests."""
    return mod.ContentClient(
        base_url="https://tenant.xdr.us.paloaltonetworks.com",
        api_id="3",
        api_key="my-key",
        verify=verify,
        proxy=proxy,
    )


def _make_test_zip(tmp_dir, nested=True):
    zip_path = os.path.join(tmp_dir, "TestPack.zip")
    with zipfile.ZipFile(zip_path, "w") as zf:
        if nested:
            zf.writestr(
                "TestPack/pack_metadata.json",
                json.dumps({"name": "TestPack", "currentVersion": "1.0.0"}),
            )
            zf.writestr("TestPack/README.md", "# Test")
            zf.writestr("TestPack/CorrelationRules/rule.yml", "id: test-rule\n")
        else:
            zf.writestr(
                "pack_metadata.json",
                json.dumps({"name": "TestPack", "currentVersion": "1.0.0"}),
            )
    return zip_path


# ---------------------------------------------------------------------------
# ContentClient._set_sdk_env (covers the prior _set_sdk_env tests)
# ---------------------------------------------------------------------------


def test_set_sdk_env_uses_api_prefix():
    mod, _ = load_integration()
    client = mod.ContentClient(
        base_url="https://tenant.xdr.us.paloaltonetworks.com",
        api_id="3",
        api_key="my-key",
        verify=True,
        proxy=False,
    )
    client._set_sdk_env()
    assert os.environ["DEMISTO_BASE_URL"] == "https://api-tenant.xdr.us.paloaltonetworks.com"
    assert os.environ["DEMISTO_API_KEY"] == "my-key"
    assert os.environ["XSIAM_AUTH_ID"] == "3"


def test_set_sdk_env_preserves_existing_api_prefix():
    mod, _ = load_integration()
    client = mod.ContentClient(
        base_url="https://api-tenant.xdr.us.paloaltonetworks.com",
        api_id="5",
        api_key="k",
        verify=True,
        proxy=False,
    )
    client._set_sdk_env()
    assert os.environ["DEMISTO_BASE_URL"] == "https://api-tenant.xdr.us.paloaltonetworks.com"


# ---------------------------------------------------------------------------
# _prepare_pack_dir / _safe_extract_zip / _safe_flatten_one_level
# (covers the prior unzip_and_flatten tests)
# ---------------------------------------------------------------------------


def test_unzip_and_flatten_nested_zip():
    mod, _ = load_integration()
    tmp = tempfile.mkdtemp()
    orig = os.getcwd()
    try:
        os.chdir(tmp)
        pack_path = mod._prepare_pack_dir(_make_test_zip(tmp), "TestPack.zip")
        assert os.path.isdir(pack_path)
        assert os.path.exists(os.path.join(pack_path, "pack_metadata.json"))
        assert os.path.exists(os.path.join(pack_path, "CorrelationRules", "rule.yml"))
        assert not os.path.isdir(os.path.join(pack_path, "TestPack"))
    finally:
        os.chdir(orig)
        shutil.rmtree(tmp, ignore_errors=True)


def test_unzip_and_flatten_creates_landing_page_stub():
    mod, _ = load_integration()
    tmp = tempfile.mkdtemp()
    orig = os.getcwd()
    try:
        os.chdir(tmp)
        mod._prepare_pack_dir(_make_test_zip(tmp), "TestPack.zip")
        lp = os.path.join(tmp, "Tests", "Marketplace", "landingPage_sections.json")
        assert os.path.exists(lp)
        assert json.load(open(lp)) == {"sections": []}
    finally:
        os.chdir(orig)
        shutil.rmtree(tmp, ignore_errors=True)


def test_unzip_and_flatten_rejects_non_zip():
    mod, _ = load_integration()
    tmp = tempfile.mkdtemp()
    try:
        bad = os.path.join(tmp, "bad.zip")
        with open(bad, "w") as f:
            f.write("not a zip")
        with pytest.raises(Exception, match="not a valid zip"):
            mod._prepare_pack_dir(bad, "bad.zip")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_unzip_and_flatten_rejects_missing_pack_metadata():
    mod, _ = load_integration()
    tmp = tempfile.mkdtemp()
    orig = os.getcwd()
    try:
        os.chdir(tmp)
        zip_path = os.path.join(tmp, "bad.zip")
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("some_file.yml", "content")
        with pytest.raises(Exception, match="missing pack_metadata.json"):
            mod._prepare_pack_dir(zip_path, "bad.zip")
    finally:
        os.chdir(orig)
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# ContentClient.stream_download_zip (covers the prior _stream_download tests)
# ---------------------------------------------------------------------------


def test_stream_download_writes_full_payload(tmp_path):
    mod, _ = load_integration()
    payload = b"abc" * 100

    client = _make_client(mod)
    client._fetch_unauthenticated = lambda *a, **kw: _StreamingResponse(payload, headers={"Content-Length": str(len(payload))})

    dest = str(tmp_path / "out.zip")
    client.stream_download_zip("https://github.com/Palo-Cortex/secops-framework/releases/download/Pack-v1.0.0/pack.zip", dest)
    assert open(dest, "rb").read() == payload


def test_stream_download_rejects_oversized_content_length(tmp_path):
    mod, _ = load_integration()
    too_big = mod.MAX_DOWNLOAD_BYTES + 1

    client = _make_client(mod)
    client._fetch_unauthenticated = lambda *a, **kw: _StreamingResponse(b"x", headers={"Content-Length": str(too_big)})

    dest = str(tmp_path / "out.zip")
    with pytest.raises(Exception, match="exceeds size limit"):
        client.stream_download_zip("https://github.com/Palo-Cortex/secops-framework/releases/download/Pack-v1.0.0/pack.zip", dest)


def test_stream_download_rejects_oversized_streamed_body(tmp_path):
    """Server lies (or omits) Content-Length — guard during write must trip."""
    mod, _ = load_integration()
    mod.MAX_DOWNLOAD_BYTES = 1024
    mod.DOWNLOAD_CHUNK_BYTES = 256

    client = _make_client(mod)
    client._fetch_unauthenticated = lambda *a, **kw: _StreamingResponse(b"x" * 4096, headers={})

    dest = str(tmp_path / "out.zip")
    with pytest.raises(Exception, match="exceeds size limit during download"):
        client.stream_download_zip("https://github.com/Palo-Cortex/secops-framework/releases/download/Pack-v1.0.0/pack.zip", dest)
    assert not os.path.exists(dest)


def test_stream_download_propagates_http_error(tmp_path):
    """BaseClient surfaces non-OK HTTP. We simulate that by raising."""
    mod, _ = load_integration()

    client = _make_client(mod)

    def fake_http_request(*a, **kw):
        raise mod.DemistoException("Download failed HTTP 404")

    client._fetch_unauthenticated = fake_http_request

    dest = str(tmp_path / "out.zip")
    with pytest.raises(Exception, match="Download failed HTTP 404"):
        client.stream_download_zip(
            "https://github.com/Palo-Cortex/secops-framework/releases/download/Pack-v1.0.0/missing.zip", dest
        )


RELEASE_URL = "https://github.com/Palo-Cortex/secops-framework/releases/download/Pack-v1.0.0/Pack-v1.0.0.zip"
ASSET_URL = "https://release-assets.githubusercontent.com/github-production-release-asset/1/abc?sig=x"


def _capture_requests_get(monkeypatch, mod, responses):
    """Patch the download client's _http_request; return the list of recorded calls.

    Each call records the request kwargs plus the state of the client that sent
    it, so tests can assert that client holds no credentials.
    """
    calls = []
    queue = list(responses)

    def fake_http_request(self, **kwargs):
        calls.append(
            {
                "url": kwargs.get("full_url"),
                "verify": self._verify,
                "client_headers": dict(self._headers),
                "skip_ucp_auth": self._skip_ucp_auth,
                **kwargs,
            }
        )
        return queue.pop(0)

    monkeypatch.setattr(mod.DownloadClient, "_http_request", fake_http_request)
    return calls


def test_stream_download_threads_verify_flag(tmp_path, monkeypatch):
    """
    Given: Clients built with verify=False and verify=True.
    When: A pack ZIP is downloaded.
    Then: The request uses the instance verify flag, streams, and does not follow redirects on its own.
    """
    mod, _ = load_integration()
    for verify in (False, True):
        client = _make_client(mod, verify=verify)
        calls = _capture_requests_get(monkeypatch, mod, [_StreamingResponse(b"abc")])

        client.stream_download_zip(RELEASE_URL, str(tmp_path / "out.zip"))

        assert calls[0]["verify"] is verify
        assert calls[0]["stream"] is True
        assert calls[0]["allow_redirects"] is False


def test_stream_download_does_not_send_tenant_credentials(tmp_path, monkeypatch):
    """
    Given: A client configured with the tenant API key ID and key.
    When: A pack ZIP is downloaded through a GitHub redirect.
    Then: No request carries the API key, the key ID, or any auth object.
    """
    mod, _ = load_integration()
    client = _make_client(mod)
    calls = _capture_requests_get(
        monkeypatch,
        mod,
        [_StreamingResponse(b"", status_code=302, headers={"Location": ASSET_URL}), _StreamingResponse(b"zipdata")],
    )

    client.stream_download_zip(RELEASE_URL, str(tmp_path / "out.zip"))

    assert [c["url"] for c in calls] == [RELEASE_URL, ASSET_URL]
    for call in calls:
        sent = json.dumps(call.get("headers") or {}).lower()
        assert "my-key" not in sent
        assert "x-xdr-auth-id" not in sent
        assert "authorization" not in sent
        assert call.get("auth") is None
        assert call["client_headers"] == {}
        assert call["skip_ucp_auth"] is True
    downloaded_zip = (tmp_path / "out.zip").read_bytes()
    assert downloaded_zip == b"zipdata"


def test_stream_download_rejects_redirect_to_unlisted_host(tmp_path, monkeypatch):
    """
    Given: An allowed release URL that redirects to a host outside the allowlist.
    When: The pack ZIP is downloaded.
    Then: The redirect target is never requested and the download fails.
    """
    mod, _ = load_integration()
    client = _make_client(mod)
    calls = _capture_requests_get(
        monkeypatch, mod, [_StreamingResponse(b"", status_code=302, headers={"Location": "https://attacker.example/p.zip"})]
    )

    with pytest.raises(Exception, match="not allowed"):
        client.stream_download_zip(RELEASE_URL, str(tmp_path / "out.zip"))
    assert len(calls) == 1


def test_stream_download_resolves_relative_redirect(tmp_path, monkeypatch):
    """
    Given: An allowed release URL whose redirect Location is relative.
    When: The pack ZIP is downloaded.
    Then: The Location is resolved against the current URL per RFC 3986, not appended to it.
    """
    mod, _ = load_integration()
    client = _make_client(mod)
    calls = _capture_requests_get(
        monkeypatch,
        mod,
        [
            _StreamingResponse(
                b"", status_code=302, headers={"Location": "/Palo-Cortex/secops-framework/releases/download/b/b.zip"}
            ),
            _StreamingResponse(b"zip"),
        ],
    )

    client.stream_download_zip(RELEASE_URL, str(tmp_path / "out.zip"))

    assert calls[1]["url"] == "https://github.com/Palo-Cortex/secops-framework/releases/download/b/b.zip"


def test_stream_download_rejects_too_many_redirects(tmp_path, monkeypatch):
    """
    Given: A release URL that keeps redirecting to an allowed asset host.
    When: The pack ZIP is downloaded.
    Then: The download stops after MAX_DOWNLOAD_REDIRECTS hops.
    """
    mod, _ = load_integration()
    client = _make_client(mod)
    loop = [_StreamingResponse(b"", status_code=302, headers={"Location": ASSET_URL})] * (mod.MAX_DOWNLOAD_REDIRECTS + 1)
    _capture_requests_get(monkeypatch, mod, loop)

    with pytest.raises(Exception, match="exceeded"):
        client.stream_download_zip(RELEASE_URL, str(tmp_path / "out.zip"))


def test_stream_download_raises_on_http_error_status(tmp_path, monkeypatch):
    """
    Given: The release host answers 404.
    When: The pack ZIP is downloaded.
    Then: A clear error is raised and nothing is written.
    """
    mod, _ = load_integration()
    client = _make_client(mod)
    _capture_requests_get(monkeypatch, mod, [_StreamingResponse(b"nope", status_code=404)])

    with pytest.raises(Exception, match="HTTP 404"):
        client.stream_download_zip(RELEASE_URL, str(tmp_path / "out.zip"))
    assert not os.path.exists(tmp_path / "out.zip")


@pytest.mark.parametrize(
    "url",
    [
        "https://attacker.example/evil-pack.zip",
        "http://github.com/Palo-Cortex/secops-framework/releases/download/a/a.zip",
        "https://github.com/someone-else/secops-framework/releases/download/a/a.zip",
        "https://github.com/Palo-Cortex/secops-framework/releases/download/../../../evil/a.zip",
        "https://github.com/Palo-Cortex/secops-framework/releases/download/%2e%2e/%2e%2e/evil/a.zip",
        "https://github.com:8443/Palo-Cortex/secops-framework/releases/download/a/a.zip",
        "https://user:pw@github.com/Palo-Cortex/secops-framework/releases/download/a/a.zip",
        "https://github.com.attacker.example/Palo-Cortex/secops-framework/releases/download/a/a.zip",
        "https://github.com/Palo-Cortex/secops-framework/releases/downloadX/a.zip",
        "https://release-assets.githubusercontent.com/github-production-release-asset/1/abc",
        "https://169.254.169.254/latest/meta-data/",
        "",
    ],
)
def test_install_pack_rejects_disallowed_url_before_any_request(url, monkeypatch):
    """
    Given: A socfw-install-pack url outside the allowed download prefixes.
    When: The command runs.
    Then: It fails before any HTTP request is made and nothing is installed.
    """
    mod, _ = load_integration()
    client = _make_client(mod)
    calls = _capture_requests_get(monkeypatch, mod, [])
    client.upload_pack_as_system_content = lambda pp: pytest.fail("must not install")

    with pytest.raises(Exception, match="not allowed"):
        mod.install_pack_command(client, args={"url": url, "filename": "Pack-v1.0.0.zip"})
    assert calls == []


def test_install_pack_accepts_configured_extra_prefix(tmp_path, monkeypatch):
    """
    Given: An instance that allows an extra download prefix for a fork.
    When: socfw-install-pack is given a URL under that prefix.
    Then: The URL passes validation and the download is attempted.
    """
    mod, _ = load_integration()
    fork_url = "https://github.com/my-org/secops-framework/releases/download/Pack-v1.0.0/Pack-v1.0.0.zip"
    client = mod.ContentClient(
        base_url="https://tenant.xdr.us.paloaltonetworks.com",
        api_id="3",
        api_key="my-key",
        verify=True,
        proxy=False,
        allowed_download_prefixes=mod.parse_download_url_prefixes(
            "https://github.com/my-org/secops-framework/releases/download/"
        ),
    )
    calls = _capture_requests_get(monkeypatch, mod, [_StreamingResponse(b"x", status_code=404)])

    with pytest.raises(Exception, match="HTTP 404"):
        mod.install_pack_command(client, args={"url": fork_url})
    assert calls[0]["url"] == fork_url


def test_parse_download_url_prefixes_ignores_unsafe_values():
    """
    Given: A configured prefix list mixing valid and unsafe entries.
    When: The prefixes are parsed.
    Then: The default prefix is kept, valid https entries are added, and the rest are dropped.
    """
    mod, _ = load_integration()
    raw = "https://github.com/my-org/repo/releases/download/, http://insecure.example/x/\nftp://x/y , https://u:p@host/x/"

    prefixes = mod.parse_download_url_prefixes(raw)

    assert prefixes == [*mod.DEFAULT_DOWNLOAD_URL_PREFIXES, "https://github.com/my-org/repo/releases/download/"]
    assert mod.parse_download_url_prefixes(None) == list(mod.DEFAULT_DOWNLOAD_URL_PREFIXES)


# ---------------------------------------------------------------------------
# install_pack_command (covers the prior command_install_pack tests)
# ---------------------------------------------------------------------------


def test_command_install_pack_calls_download_and_sdk(tmp_path):
    mod, dm = load_integration()

    # Build a real valid zip
    zip_path = str(tmp_path / "Pack-v1.0.0.zip")
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(
            "Pack-v1.0.0/pack_metadata.json",
            json.dumps({"name": "Pack", "currentVersion": "1.0.0"}),
        )
    zip_bytes = open(zip_path, "rb").read()

    client = _make_client(mod, verify=True)
    client._fetch_unauthenticated = lambda *a, **kw: _StreamingResponse(
        zip_bytes, headers={"Content-Length": str(len(zip_bytes))}
    )

    sdk_calls = []

    def fake_upload(pack_path):
        sdk_calls.append({"pack_path": pack_path, "verify": client._verify})
        return {"success": True}

    client.upload_pack_as_system_content = fake_upload

    orig = os.getcwd()
    try:
        os.chdir(str(tmp_path))
        result = mod.install_pack_command(
            client,
            args={
                "url": "https://github.com/Palo-Cortex/secops-framework/releases/download/Pack-v1.0.0/Pack-v1.0.0.zip",
                "filename": "Pack-v1.0.0.zip",
                "use_sdk": "true",
            },
        )
    finally:
        os.chdir(orig)

    assert sdk_calls, "upload_pack_as_system_content should be called"
    # The pack directory name becomes the pack ID on the tenant, so the release
    # version must not survive into it.
    assert sdk_calls[0]["pack_path"].endswith(os.sep + "Pack")
    assert "Pack-v1.0.0" not in os.path.basename(sdk_calls[0]["pack_path"])
    assert sdk_calls[0]["verify"] is True
    # CommandResults stub returns kwargs; outputs include the filename.
    assert result.get("outputs", {}).get("filename") == "Pack-v1.0.0.zip"


def test_command_install_pack_threads_insecure_param(tmp_path):
    mod, _ = load_integration()

    zip_path = str(tmp_path / "Pack-v1.0.0.zip")
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(
            "Pack-v1.0.0/pack_metadata.json",
            json.dumps({"name": "Pack", "currentVersion": "1.0.0"}),
        )
    zip_bytes = open(zip_path, "rb").read()

    # Insecure instance — verify=False is what the integration's main()
    # would build from params={"insecure": True}.
    client = _make_client(mod, verify=False)
    client._fetch_unauthenticated = lambda *a, **kw: _StreamingResponse(
        zip_bytes, headers={"Content-Length": str(len(zip_bytes))}
    )

    sdk_calls = []

    def fake_upload(pack_path):
        sdk_calls.append({"verify": client._verify})
        return {"success": True}

    client.upload_pack_as_system_content = fake_upload

    orig = os.getcwd()
    try:
        os.chdir(str(tmp_path))
        mod.install_pack_command(
            client,
            args={
                "url": "https://github.com/Palo-Cortex/secops-framework/releases/download/Pack-v1.0.0/Pack-v1.0.0.zip",
                "use_sdk": "true",
            },
        )
    finally:
        os.chdir(orig)

    # verify=False propagates from ContentClient construction to the upload.
    assert client._verify is False
    assert sdk_calls[0]["verify"] is False


def test_command_install_pack_404_raises():
    mod, _ = load_integration()
    client = _make_client(mod)

    def fake_http_request(*a, **kw):
        raise mod.DemistoException("Download failed HTTP 404")

    client._fetch_unauthenticated = fake_http_request

    with pytest.raises(Exception, match="Download failed HTTP 404"):
        mod.install_pack_command(
            client,
            args={"url": "https://github.com/Palo-Cortex/secops-framework/releases/download/x/does-not-exist.zip"},
        )


def test_command_install_pack_derives_filename_from_url(monkeypatch):
    mod, _ = load_integration()
    client = _make_client(mod)
    client._fetch_unauthenticated = lambda *a, **kw: _StreamingResponse(b"fake")

    derived = []

    def capture(zip_path, filename):
        derived.append(filename)
        raise RuntimeError("stop_here")

    monkeypatch.setattr(mod, "_prepare_pack_dir", capture)

    with pytest.raises(RuntimeError, match="stop_here"):
        mod.install_pack_command(
            client,
            args={
                "url": "https://github.com/Palo-Cortex/secops-framework/releases/download/Pack-v2.0.0/Pack-v2.0.0.zip",
                "use_sdk": "true",
            },
        )

    assert derived == ["Pack-v2.0.0.zip"]


def test_command_install_pack_appends_zip_if_missing(monkeypatch):
    mod, _ = load_integration()
    client = _make_client(mod)
    client._fetch_unauthenticated = lambda *a, **kw: _StreamingResponse(b"fake")

    derived = []

    def capture(zip_path, filename):
        derived.append(filename)
        raise RuntimeError("stop")

    monkeypatch.setattr(mod, "_prepare_pack_dir", capture)

    with pytest.raises(RuntimeError, match="stop"):
        mod.install_pack_command(
            client,
            args={
                "url": "https://github.com/Palo-Cortex/secops-framework/releases/download/Pack-v1.0.0/Pack-v1.0.0",
                "filename": "Pack-v1.0.0",
                "use_sdk": "true",
            },
        )

    assert derived
    assert derived[0].endswith(".zip")


def test_pack_dir_name_strips_release_version():
    """Regression: the pack directory name becomes the pack ID on the tenant,
    so leaving the version on installed every release as a separate pack --
    soc-optimization-unified-v3.11.2 alongside soc-optimization-unified --
    rather than upgrading in place.
    """
    integration, _ = load_integration()
    cases = {
        "soc-optimization-unified.zip": "soc-optimization-unified",
        "soc-optimization-unified-v3.11.2.zip": "soc-optimization-unified",
        "soc-optimization-unified-v3.11.1-pr1008.zip": "soc-optimization-unified",
        "soc-optimization-unified-v3.11.2": "soc-optimization-unified",
        "SocFrameworkAbnormalSecurity-v1.0.4.zip": "SocFrameworkAbnormalSecurity",
        "soc-vendor-thing.zip": "soc-vendor-thing",
    }
    for given, expected in cases.items():
        assert integration.pack_dir_name(given) == expected, given


def test_prepare_pack_dir_uses_version_stripped_directory(tmp_path, monkeypatch):
    integration, _ = load_integration()
    monkeypatch.chdir(tmp_path)

    zip_path = tmp_path / "soc-optimization-unified-v3.11.2.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("soc-optimization-unified/pack_metadata.json", '{"name": "SOC Framework Unified"}')

    pack_path = integration._prepare_pack_dir(str(zip_path), "soc-optimization-unified-v3.11.2.zip")

    assert os.path.basename(pack_path) == "soc-optimization-unified"
    assert not os.path.exists(tmp_path / "Packs" / "soc-optimization-unified-v3.11.2")


def test_get_catalog_url_command_returns_configured_value():
    """A script cannot read another integration instance's parameters, so the
    configured catalog location is surfaced through this command instead.
    """
    integration, _ = load_integration()
    res = integration.get_catalog_url_command({"catalog_url": "https://fork.example/pack_catalog.json"})
    assert res["outputs"] == {"CatalogURL": "https://fork.example/pack_catalog.json"}
    assert res["raw_response"] == {"catalog_url": "https://fork.example/pack_catalog.json"}


def test_get_catalog_url_command_defaults_when_unset():
    integration, _ = load_integration()
    for params in ({}, {"catalog_url": ""}, {"catalog_url": "   "}, {"catalog_url": None}):
        res = integration.get_catalog_url_command(params)
        assert res["outputs"]["CatalogURL"] == integration.DEFAULT_CATALOG_URL, params


def test_pack_dir_name_keeps_version_like_strings_mid_filename():
    """Only a trailing version suffix is a version.

    A version-like component in the middle of the name is part of the pack ID
    and must survive, and a legitimate trailing word must not be mistaken for a
    pre-release tag -- "soc-v3-tools" previously reduced to "soc", which would
    install the pack under the wrong ID.
    """
    integration, _ = load_integration()
    cases = {
        # Version-like component mid-name, real version at the end.
        "soc-v2-endpoint-v1.0.0.zip": "soc-v2-endpoint",
        "my-v10-agent-v2.5.zip": "my-v10-agent",
        # Version-like component mid-name, no trailing version.
        "soc-v3-tools.zip": "soc-v3-tools",
        "soc-v2-endpoint.zip": "soc-v2-endpoint",
        # Recognized pre-release tags are still stripped with the version.
        "soc-pack-v1.2.3-pr1008.zip": "soc-pack",
        "soc-pack-v1.2.3-rc2.zip": "soc-pack",
        "soc-pack-v1.2.3-beta.zip": "soc-pack",
        # An unrecognized trailing word is not a pre-release tag.
        "soc-pack-v1.2.3-tools.zip": "soc-pack-v1.2.3-tools",
        # Case-insensitive on the version marker.
        "soc-pack-V1.2.3.zip": "soc-pack",
    }
    for given, expected in cases.items():
        assert integration.pack_dir_name(given) == expected, given


def test_get_catalog_url_command_rejects_a_relative_url():
    """A scheme-less value would resolve against the tenant host at fetch time
    and surface as a confusing 404, so it is reported and ignored here.
    """
    integration, _ = load_integration()
    for bad in (
        "raw.githubusercontent.com/org/repo/main/pack_catalog.json",
        "/Packs/pack_catalog.json",
        "ftp://example.com/pack_catalog.json",
        "not a url",
        "https:///pack_catalog.json",
    ):
        res = integration.get_catalog_url_command({"catalog_url": bad})
        assert res["outputs"]["CatalogURL"] == integration.DEFAULT_CATALOG_URL, bad
        assert "ignored" in res["readable_output"], bad


def test_get_catalog_url_command_accepts_a_valid_override():
    integration, _ = load_integration()
    for good in (
        "https://fork.example/pack_catalog.json",
        "http://internal.example:8080/catalog/pack_catalog.json",
    ):
        res = integration.get_catalog_url_command({"catalog_url": good})
        assert res["outputs"]["CatalogURL"] == good, good
        assert "ignored" not in res["readable_output"], good


def test_filename_version_and_pack_id_parsing():
    """The post-install check derives both values from the release filename."""
    mod, _ = load_integration()
    assert mod._version_from_filename("soc-crowdstrike-idp-v1.1.8.zip") == "1.1.8"
    assert mod._pack_id_from_filename("soc-crowdstrike-idp-v1.1.8.zip") == "soc-crowdstrike-idp"
    # Unparseable names degrade to the pre-check behaviour rather than raising.
    assert mod._version_from_filename("Pack.zip") == ""
    assert mod._pack_id_from_filename("Pack.zip") == ""


def _install_client(mod, tmp_path, installed_version):
    """Client whose download succeeds and whose tenant reports installed_version."""
    zip_path = str(tmp_path / "soc-pack-v2.0.0.zip")
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("soc-pack/pack_metadata.json", json.dumps({"name": "p", "currentVersion": "2.0.0"}))
    data = open(zip_path, "rb").read()

    client = _make_client(mod, verify=True)
    client._fetch_unauthenticated = lambda *a, **kw: _StreamingResponse(data, headers={"Content-Length": str(len(data))})
    # Both upload paths are stubbed: the SDK path is the default since 1.2.1,
    # and leaving it live reaches is_debug_mode(), which the harness does not
    # provide (it comes from CommonServerPython at runtime).
    client.upload_pack_zip_direct = lambda zp: {"success": True}
    client.upload_pack_as_system_content = lambda pp: {"success": True}
    client.installed_pack_versions = lambda: {"soc-pack": installed_version}
    return client


def test_install_pack_raises_when_version_did_not_change(tmp_path):
    """The defect this guards: upload returns cleanly, tenant keeps old content.

    Without the check the command reported success, so a pack that never
    upgraded looked identical to one that did.
    """
    mod, _ = load_integration()
    client = _install_client(mod, tmp_path, installed_version="1.0.0")

    orig = os.getcwd()
    try:
        os.chdir(str(tmp_path))
        with pytest.raises(Exception, match="did NOT take"):
            mod.install_pack_command(
                client,
                args={
                    "url": "https://github.com/Palo-Cortex/secops-framework/releases/download/soc-pack-v2.0.0/soc-pack-v2.0.0.zip",
                    "filename": "soc-pack-v2.0.0.zip",
                },
            )
    finally:
        os.chdir(orig)


def test_install_pack_reports_verified_when_version_matches(tmp_path):
    mod, _ = load_integration()
    client = _install_client(mod, tmp_path, installed_version="2.0.0")

    orig = os.getcwd()
    try:
        os.chdir(str(tmp_path))
        result = mod.install_pack_command(
            client,
            args={
                "url": "https://github.com/Palo-Cortex/secops-framework/releases/download/soc-pack-v2.0.0/soc-pack-v2.0.0.zip",
                "filename": "soc-pack-v2.0.0.zip",
            },
        )
    finally:
        os.chdir(orig)
    assert "verified" in result["readable_output"]


def test_install_pack_survives_unreadable_installed_versions(tmp_path):
    """A failing version lookup must not block an install that may have worked."""
    mod, _ = load_integration()
    client = _install_client(mod, tmp_path, installed_version="2.0.0")

    def boom():
        raise Exception("tenant unreachable")

    client.installed_pack_versions = boom

    orig = os.getcwd()
    try:
        os.chdir(str(tmp_path))
        result = mod.install_pack_command(
            client,
            args={
                "url": "https://github.com/Palo-Cortex/secops-framework/releases/download/soc-pack-v2.0.0/soc-pack-v2.0.0.zip",
                "filename": "soc-pack-v2.0.0.zip",
            },
        )
    finally:
        os.chdir(orig)
    assert "installed successfully" in result["readable_output"]
    assert "verified" not in result["readable_output"]


def test_install_pack_uses_sdk_path_by_default(tmp_path):
    """Default must be the SDK path: it is the one that installs content.

    The direct ZIP POST was briefly the default and reverted -- it registers
    the pack version and installs none of its content. Verified on a live
    tenant: soc-optimization-unified reported 3.20.3 with all 24 of its
    scripts and lists missing.
    """
    mod, _ = load_integration()
    client = _install_client(mod, tmp_path, installed_version="2.0.0")

    called = []
    client.upload_pack_zip_direct = lambda zp: (called.append("direct"), {"success": True})[1]
    client.upload_pack_as_system_content = lambda pp: (called.append("sdk"), {"success": True})[1]

    orig = os.getcwd()
    try:
        os.chdir(str(tmp_path))
        mod.install_pack_command(
            client,
            args={
                "url": "https://github.com/Palo-Cortex/secops-framework/releases/download/soc-pack-v2.0.0/soc-pack-v2.0.0.zip",
                "filename": "soc-pack-v2.0.0.zip",
            },
        )
    finally:
        os.chdir(orig)
    assert called == ["sdk"]
