"""SOC Framework Pack Manager integration.

Internal HTTP layer for the SOCFWPackManager script. Downloads a SOC Framework
content pack ZIP from a URL and uploads it to the tenant as system content.

End users do not call this integration directly. The SOCFWPackManager script
invokes ``socfw-install-pack`` on this integration.
"""

import os
import re
import shutil
import tempfile
import traceback
import zipfile
from pathlib import Path
from collections.abc import Iterable
import urllib.parse
from urllib.parse import unquote, urlparse
from typing import Any

import requests

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401,F403


INTEGRATION_NAME = "SOCFWPackManager"

# Location of the SOC Framework pack catalog. Set on the instance so a fork or
# branch can be used without editing the pack or passing an argument on every
# run; this value is the fallback when the instance leaves the field empty.
DEFAULT_CATALOG_URL = "https://raw.githubusercontent.com/Palo-Cortex/secops-framework/refs/heads/main/pack_catalog.json"

# Trailing release-version suffix on a release asset filename, e.g. "-v3.11.2"
# or "-v3.11.1-pr1008". The pre-release group is restricted to recognized tag
# forms on purpose: allowing any word there would strip a legitimate trailing
# component, turning "soc-v3-tools" into "soc".
PACK_VERSION_SUFFIX = re.compile(r"-v\d+(?:\.\d+)*(?:-(?:pr|rc|alpha|beta|dev)\d*)?$", re.IGNORECASE)


def pack_dir_name(filename: str) -> str:
    """Pack directory name for a release asset filename.

    The directory name becomes the pack ID on the tenant, so the version
    suffix has to be stripped. Keeping it installs every release as a separate
    pack -- soc-optimization-unified-v3.11.2 alongside soc-optimization-unified
    -- instead of upgrading the existing one in place.
    """
    name = filename[:-4] if filename.lower().endswith(".zip") else filename
    return PACK_VERSION_SUFFIX.sub("", name).strip()


# Hard cap on the size of a pack ZIP we will download or extract.
# SOC Framework packs are small (a few MB); 500 MB leaves plenty of headroom
# while bounding memory / disk usage for a wrong or malicious URL.
MAX_DOWNLOAD_BYTES = 500 * 1024 * 1024  # 500 MB
DOWNLOAD_CHUNK_BYTES = 1024 * 1024  # 1 MB streaming chunks
DEFAULT_DOWNLOAD_TIMEOUT = 300  # seconds
DEFAULT_TEST_TIMEOUT = 15  # seconds

# Where a pack ZIP may be downloaded from. The download installs the archive as
# system content, so the source is restricted to the SOC Framework releases;
# an instance can allow more prefixes (e.g. a fork) via a parameter.
DEFAULT_DOWNLOAD_URL_PREFIXES = ("https://github.com/Palo-Cortex/secops-framework/releases/download/",)
# GitHub serves release assets by redirecting to these hosts.
DOWNLOAD_REDIRECT_HOSTS = frozenset({"objects.githubusercontent.com", "release-assets.githubusercontent.com"})
MAX_DOWNLOAD_REDIRECTS = 5
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})


def _has_safe_https_authority(url: str) -> bool:
    """Whether ``url`` is https on the default port, with no userinfo or dot segments."""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.hostname or port not in (None, 443):
        return False
    if parsed.username or parsed.password or "\\" in url:
        return False
    segments = unquote(parsed.path).split("/")
    return not any(segment in (".", "..") for segment in segments)


def _matches_url_prefix(url: str, prefix: str) -> bool:
    """Whether ``url`` has the same host as ``prefix`` and a path under the prefix path."""
    parsed_url, parsed_prefix = urlparse(url), urlparse(prefix)
    prefix_path = parsed_prefix.path if parsed_prefix.path.endswith("/") else f"{parsed_prefix.path}/"
    return (parsed_url.hostname or "").lower() == (parsed_prefix.hostname or "").lower() and parsed_url.path.startswith(
        prefix_path
    )


def is_allowed_download_url(url: str, allowed_prefixes: Iterable[str], is_redirect: bool = False) -> bool:
    """Whether a pack ZIP may be fetched from ``url``.

    The requested URL must fall under one of ``allowed_prefixes``. A redirect
    target may also be one of GitHub's release asset hosts.
    """
    if not _has_safe_https_authority(url):
        return False
    if is_redirect and (urlparse(url).hostname or "").lower() in DOWNLOAD_REDIRECT_HOSTS:
        return True
    return any(_matches_url_prefix(url, prefix) for prefix in allowed_prefixes)


def parse_download_url_prefixes(raw_value: str | None) -> list[str]:
    """Default download prefixes plus any valid ones configured on the instance."""
    prefixes = list(DEFAULT_DOWNLOAD_URL_PREFIXES)
    for value in re.split(r"[\s,]+", raw_value or ""):
        if not value:
            continue
        if _has_safe_https_authority(value):
            prefixes.append(value)
        else:
            demisto.error(f"Ignoring allowed download URL prefix that is not a plain https URL: {value!r}")
    return prefixes


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class DownloadClient(BaseClient):
    """HTTP client for pack ZIP downloads from hosts other than the tenant.

    It is built without headers or auth, and UCP credential injection is
    disabled, so no request it sends can carry tenant credentials. It must not
    be given any.
    """

    _skip_ucp_auth = True

    def __init__(self, verify: bool, proxy: bool):
        super().__init__(base_url="", verify=verify, proxy=proxy)


class ContentClient(BaseClient):
    """HTTP client for SOC Framework pack downloads and tenant connectivity.

    All HTTP traffic for this integration flows through this class so that
    timeout, TLS verification, and proxy settings are configured in exactly
    one place. The ``insecure`` and ``proxy`` integration parameters are
    threaded into ``BaseClient`` here and used uniformly for every request.
    """

    def __init__(
        self,
        base_url: str,
        api_id: str,
        api_key: str,
        verify: bool,
        proxy: bool,
        allowed_download_prefixes: Iterable[str] = DEFAULT_DOWNLOAD_URL_PREFIXES,
    ):
        # public_api endpoints are served from api-<tenant>.xdr...
        api_base = (base_url or "").rstrip("/")
        if "://api-" not in api_base:
            api_base = api_base.replace("://", "://api-", 1)

        super().__init__(
            base_url=api_base,
            verify=verify,
            proxy=proxy,
            headers={
                "x-xdr-auth-id": str(api_id),
                "Authorization": api_key,
            },
        )
        self._verify = verify
        self._api_id = str(api_id)
        self._api_key = api_key
        self._raw_base_url = base_url.rstrip("/")
        self._api_base_url = api_base
        self._allowed_download_prefixes = list(allowed_download_prefixes)
        self._download_client = DownloadClient(verify=verify, proxy=proxy)

    # -- connectivity -------------------------------------------------------

    def test_connectivity(self) -> None:
        """Probe a low-cost public_api endpoint to confirm credentials work."""
        self._http_request(
            method="POST",
            url_suffix="/public_api/v1/xql/get_datasets",
            json_data={"request_data": {}},
            timeout=DEFAULT_TEST_TIMEOUT,
            ok_codes=(200, 207),
            resp_type="response",
        )

    # -- pack download / upload --------------------------------------------

    def stream_download_zip(self, url: str, dest_path: str) -> int:
        """Download a pack ZIP to ``dest_path`` with an enforced size cap.

        Reads ``Content-Length`` up front when present, then bounds the actual
        bytes written so a server that lies about (or omits) length cannot
        blow past the cap. Uses the instance TLS verify / proxy settings.

        Returns the number of bytes written.
        """
        resp = self._open_download(url)

        advertised = resp.headers.get("Content-Length")
        if advertised is not None:
            try:
                if int(advertised) > MAX_DOWNLOAD_BYTES:
                    raise DemistoException(f"Pack ZIP exceeds size limit " f"({int(advertised)} bytes > {MAX_DOWNLOAD_BYTES})")
            except ValueError:
                # Non-integer Content-Length — fall through to streaming guard.
                pass

        written = 0
        with open(dest_path, "wb") as fh:
            for chunk in resp.iter_content(chunk_size=DOWNLOAD_CHUNK_BYTES):
                if not chunk:
                    continue
                written += len(chunk)
                if written > MAX_DOWNLOAD_BYTES:
                    fh.close()
                    if os.path.exists(dest_path):
                        os.unlink(dest_path)
                    raise DemistoException(f"Pack ZIP exceeds size limit during download " f"(> {MAX_DOWNLOAD_BYTES} bytes)")
                fh.write(chunk)
        return written

    def upload_pack_zip_direct(self, zip_path: str) -> dict:
        """Install by POSTing the release ZIP as-is. NOT the default path.

        The alternative, upload_pack_as_system_content, unpacks the archive and
        rebuilds it through demisto-sdk, which constructs a content graph.
        Measured at 63s end-to-end for a one-rule pack on a healthy tenant --
        nearly all of it that rebuild. Inside the integration container that is
        what exhausts the command timeout, and the install dies part-way with
        no useful error.

        The release ZIP from soc-packs-release.yml is already the shape this
        endpoint reads, so the rebuild produces nothing the download did not
        already have.

        skipVerify=true is required -- the ZIP is unsigned and without it the
        endpoint returns 400 errInvalidPackSignature. skipValidation stays
        false so the platform still validates content, which is what surfaces a
        bad correlation rule as 101704 instead of installing nothing quietly.
        """
        with open(zip_path, "rb") as fh:
            resp = self._http_request(
                method="POST",
                full_url=f"{self._api_base_url}/xsoar/contentpacks/installed/upload",
                params={"skipVerify": "true", "skipValidation": "false"},
                files={"file": (os.path.basename(zip_path), fh, "application/zip")},
                resp_type="response",
                timeout=600,
                ok_codes=(200, 201),
            )
        return {
            "success": True,
            "message": f"Installed {os.path.basename(zip_path)} (direct)",
            "status_code": resp.status_code,
        }

    def installed_pack_versions(self) -> dict:
        """Installed pack id -> currentVersion, as the tenant reports it."""
        resp = self._http_request(
            method="GET",
            full_url=f"{self._api_base_url}/xsoar/public/v1/contentpacks/metadata/installed",
            resp_type="json",
            timeout=120,
        )
        packs = resp if isinstance(resp, list) else (resp or {}).get("response", [])
        return {p["id"]: str(p.get("currentVersion") or "") for p in packs if p.get("id")}

    def upload_pack_as_system_content(self, pack_path: str) -> dict:
        """Upload a pack directory as system content via demisto-sdk.

        ``upload_content_entity(xsiam=True, zip=True)`` is the documented path
        for installing a pack as system content. Credentials and TLS verify
        flow in via process env so the SDK call sees the same configuration
        as ContentClient itself.
        """
        self._set_sdk_env()

        # Imported lazily because demisto-sdk is heavy and only needed here.
        from demisto_sdk.commands.common.logger import logging_setup
        from demisto_sdk.commands.upload.upload import upload_content_entity

        # A CRITICAL console threshold suppresses the SDK's FAILED-UPLOADS
        # report, which is the only place the real reason for a failed upload
        # appears. Keep errors visible, and raise to DEBUG on demand.
        logging_setup(
            INTEGRATION_NAME,
            console_threshold="DEBUG" if is_debug_mode() else "ERROR",
            propagate=True,
        )

        try:
            upload_content_entity(
                input=pack_path,
                zip=True,
                xsiam=True,
                insecure=(not self._verify),
            )
            return {"success": True, "message": f"Uploaded {pack_path}"}
        except BaseException as exc:
            # demisto-sdk raises SystemExit (or its own Exit class) on
            # completion. Exit code 0 / None is success.
            code = getattr(exc, "code", getattr(exc, "exit_code", None))
            if code is None:
                raise
            if str(code) not in ("0", "None"):
                raise DemistoException(f"demisto-sdk upload failed with exit code {code}: {exc}") from exc
            return {"success": True, "message": f"Uploaded {pack_path}"}

    # -- internals ----------------------------------------------------------

    def _open_download(self, url: str) -> requests.Response:
        """Open a streaming GET for ``url``, following redirects one hop at a time.

        The download goes through ``self._download_client``, not this client:
        this client's default headers carry the tenant API key, and the
        download host is not the tenant. Every hop is checked against the
        allowed download URLs before it is requested.
        """
        current_url = url
        for _ in range(MAX_DOWNLOAD_REDIRECTS + 1):
            if not is_allowed_download_url(current_url, self._allowed_download_prefixes, is_redirect=current_url != url):
                raise DemistoException(f"Pack download URL is not allowed: {current_url}")
            resp = self._fetch_unauthenticated(current_url)
            if resp.status_code not in REDIRECT_STATUS_CODES:
                if not resp.ok:
                    raise DemistoException(f"Pack download failed with HTTP {resp.status_code} from {current_url}")
                return resp
            location = resp.headers.get("Location") or ""
            resp.close()
            if not location:
                raise DemistoException(f"Pack download redirect from {current_url} has no Location header")
            current_url = urllib.parse.urljoin(current_url, location)
        raise DemistoException(f"Pack download exceeded {MAX_DOWNLOAD_REDIRECTS} redirects starting at {url}")

    def _fetch_unauthenticated(self, url: str) -> requests.Response:
        """Single GET through the credential-free download client, without automatic redirects."""
        return self._download_client._http_request(
            method="GET",
            full_url=url,
            headers={"Accept": "application/zip, application/octet-stream"},
            timeout=DEFAULT_DOWNLOAD_TIMEOUT,
            resp_type="response",
            ok_codes=(200, *REDIRECT_STATUS_CODES),
            stream=True,
            allow_redirects=False,
        )

    def _set_sdk_env(self) -> None:
        """Set env vars required by ``demisto-sdk upload_content_entity``."""
        os.environ["DEMISTO_API_KEY"] = self._api_key
        os.environ["XSIAM_AUTH_ID"] = self._api_id
        os.environ["DEMISTO_BASE_URL"] = self._api_base_url
        os.environ["DEMISTO_SDK_IGNORE_CONTENT_WARNING"] = "1"
        os.environ["DEMISTO_SDK_SKIP_LOGGER_SETUP"] = "yes"
        os.environ["DEMISTO_SDK_OFFLINE_ENV"] = "False"
        os.environ["ARTIFACTS_FOLDER"] = "/tmp/artifacts"
        os.environ["DEMISTO_SDK_LOG_NO_COLORS"] = "true"


# ---------------------------------------------------------------------------
# Safe ZIP extraction (ZipSlip / path-traversal hardened)
# ---------------------------------------------------------------------------


def _safe_extract_zip(zip_path: str, target_dir: str) -> None:
    """Extract ``zip_path`` into ``target_dir`` rejecting any member that
    would escape the destination directory via ``..`` or absolute paths.

    Mitigates ZipSlip (CWE-22) and bounds total uncompressed size to the
    same cap used for the download.
    """
    target_root = os.path.realpath(target_dir)

    with zipfile.ZipFile(zip_path, "r") as zf:
        # Pre-flight: validate every member path and size.
        total_uncompressed = 0
        for info in zf.infolist():
            member_name = info.filename
            if not member_name or member_name.endswith("/"):
                continue  # directories handled by extractall

            # Reject absolute paths and Windows drive paths.
            if Path.is_absolute(Path(member_name)) or (len(member_name) > 1 and member_name[1] == ":"):  # type: ignore[arg-type]
                raise DemistoException(f"Refusing to extract absolute path from ZIP: {member_name}")

            dest_path = os.path.realpath(os.path.join(target_root, member_name))
            if dest_path != target_root and not dest_path.startswith(target_root + os.sep):
                raise DemistoException(f"Refusing to extract member outside destination " f"(ZipSlip): {member_name}")

            total_uncompressed += info.file_size
            if total_uncompressed > MAX_DOWNLOAD_BYTES:
                raise DemistoException("Pack ZIP uncompressed size exceeds limit " f"(> {MAX_DOWNLOAD_BYTES} bytes)")

        # Validation passed — safe to extract.
        zf.extractall(target_root)


def _safe_flatten_one_level(pack_path: str) -> None:
    """Flatten ``pack_path/<single_root>/*`` up into ``pack_path/*``.

    Many pack ZIPs ship as ``<packname>/<files>``; this strips the leading
    directory. Every move target is validated to stay inside ``pack_path``.
    """
    pack_root = os.path.realpath(pack_path)
    entries = os.listdir(pack_root)
    if len(entries) != 1:
        return

    inner = os.path.join(pack_root, entries[0])
    if not os.path.isdir(inner):
        return

    inner_real = os.path.realpath(inner)
    if not inner_real.startswith(pack_root + os.sep):
        # Shouldn't happen post-extract, but verify anyway.
        return

    for item in os.listdir(inner_real):
        src = os.path.join(inner_real, item)
        dst = os.path.realpath(os.path.join(pack_root, item))
        if dst != pack_root and not dst.startswith(pack_root + os.sep):
            raise DemistoException(f"Refusing to flatten file outside pack root: {item}")
        shutil.move(src, dst)
    Path(inner_real).rmdir()


def _prepare_pack_dir(zip_path: str, filename: str) -> str:
    """Extract ``zip_path`` into ``Packs/<packname>/`` and flatten one level.

    Mirrors the layout demisto-sdk's ``upload_content_entity`` expects.
    Creates ``Tests/Marketplace/landingPage_sections.json`` to suppress SDK
    warnings during upload.
    """
    pack_name = pack_dir_name(filename)
    packs_path = os.path.join(os.getcwd(), "Packs")
    pack_path = os.path.join(packs_path, pack_name)
    os.makedirs(pack_path, exist_ok=True)

    if not zipfile.is_zipfile(zip_path):
        raise DemistoException("Downloaded file is not a valid zip.")

    test_path = os.path.join(os.getcwd(), "Tests", "Marketplace")
    os.makedirs(test_path, exist_ok=True)
    landing_page = os.path.join(test_path, "landingPage_sections.json")
    if not os.path.exists(landing_page):
        with open(landing_page, "w") as fh:
            fh.write('{"sections": []}')

    # ZipSlip-hardened extract.
    _safe_extract_zip(zip_path, pack_path)

    # Confirm the pack actually has metadata before we hand it to the SDK.
    if not _has_pack_metadata(pack_path):
        raise DemistoException("Zip missing pack_metadata.json — not a valid pack.")

    _safe_flatten_one_level(pack_path)
    return pack_path


def _has_pack_metadata(pack_path: str) -> bool:
    """True if pack_metadata.json is at pack root or one level deep."""
    if os.path.isfile(os.path.join(pack_path, "pack_metadata.json")):
        return True
    for entry in os.listdir(pack_path):
        sub = os.path.join(pack_path, entry)
        if os.path.isdir(sub) and os.path.isfile(os.path.join(sub, "pack_metadata.json")):
            return True
    return False


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def test_module(client: ContentClient) -> str:
    """Connectivity test for the integration instance."""
    client.test_connectivity()
    return "ok"


def _version_from_filename(filename: str) -> str:
    """'soc-crowdstrike-idp-v1.1.8.zip' -> '1.1.8'.

    Release assets are named <pack-id>-v<version>.zip by soc-packs-release.yml,
    so the version being installed is knowable without a catalog lookup.
    Returns "" for anything else, which degrades to the previous
    no-verification behaviour rather than failing a valid install.
    """
    m = re.search(r"-v(\d+\.\d+\.\d+)\.zip$", filename or "")
    return m.group(1) if m else ""


def _pack_id_from_filename(filename: str) -> str:
    """'soc-crowdstrike-idp-v1.1.8.zip' -> 'soc-crowdstrike-idp'."""
    m = re.match(r"^(.+?)-v\d+\.\d+\.\d+\.zip$", filename or "")
    return m.group(1) if m else ""


def install_pack_command(client: ContentClient, args: dict[str, Any]) -> CommandResults:
    """Download a pack ZIP from ``url`` and install it as system content.

    The ``url`` argument is declared ``required: true`` in the YAML, so the
    XSOAR engine rejects missing values before this function runs.
    """
    url = (args.get("url") or "").strip()
    filename = (args.get("filename") or "").strip()

    if not is_allowed_download_url(url, client._allowed_download_prefixes):
        raise DemistoException(
            f"Pack download URL is not allowed: {url}. Packs can be installed only from "
            f"{', '.join(client._allowed_download_prefixes)}. To allow another source, add its https URL prefix "
            "to the 'Additional allowed download URL prefixes' instance parameter."
        )

    if not filename:
        filename = url.rstrip("/").split("/")[-1]
    # Strip any path components from the filename to prevent the pack name
    # (derived from filename) from escaping Packs/ via "../" segments.
    filename = os.path.basename(filename)
    if not filename or filename in (".", ".."):
        raise DemistoException("filename argument resolves to an empty or unsafe value")
    if not filename.endswith(".zip"):
        filename += ".zip"

    tmp_dir = tempfile.mkdtemp()
    zip_path = os.path.join(tmp_dir, filename)
    try:
        client.stream_download_zip(url, zip_path)

        # Default is the demisto-sdk path. The direct ZIP POST was made the
        # default and REVERTED: it registers the pack version on the tenant and
        # installs NO CONTENT. Verified on deathstar 19 Sep 2026 with
        # soc-optimization-unified v3.20.3 -- direct POST set the version and
        # left all 24 scripts and lists missing; the same zip through the SDK
        # path installed all 24. The speed difference (27s vs 63s) was the
        # absence of the work, not an optimisation.
        #
        # use_sdk=false still selects the direct POST, for a caller that wants
        # a pack record without content. It must not be the default.
        if not argToBoolean(args.get("use_sdk", True)):
            result = client.upload_pack_zip_direct(zip_path)
        else:
            pack_path = _prepare_pack_dir(zip_path, filename)
            result = client.upload_pack_as_system_content(pack_path)

        # Verify the version actually landed before reporting success.
        #
        # The upload call returning without raising is NOT proof the pack
        # installed. Reproduced on a live tenant 19 Sep 2026: requesting
        # soc-crowdstrike-idp 1.1.2 returned "installed successfully" while the
        # tenant stayed on 1.1.8. Because the pack id is already present on any
        # upgrade, nothing downstream notices -- the operator is told it worked,
        # reinstalls change nothing, and the tenant keeps serving old content.
        # That is the failure mode behind "the pack installed but my rule isn't
        # there".
        expected = _version_from_filename(filename)
        pack_id = _pack_id_from_filename(filename)
        installed = ""
        if expected and pack_id:
            try:
                installed = client.installed_pack_versions().get(pack_id, "")
            except Exception as exc:  # verification must not mask the install
                demisto.debug(f"post-install version check failed: {exc}\n{traceback.format_exc()}")
                installed = ""

            if installed and installed != expected:
                raise DemistoException(
                    f"Install of {filename} did NOT take. Tenant reports "
                    f"{pack_id} at {installed}, expected {expected}. The pack "
                    f"was not upgraded and the tenant is still running the "
                    f"older content -- do not treat this as installed."
                )

        verified = " (verified)" if (expected and installed == expected) else ""
        return CommandResults(
            outputs_prefix="SOCFramework.PackInstall",
            outputs_key_field="filename",
            outputs={
                "filename": filename,
                "url": url,
                "status": "success",
                "expected_version": expected,
                "installed_version": installed,
                "response": result,
            },
            readable_output=f"Pack **{filename}** installed successfully{verified}.",
        )
    finally:
        try:
            if os.path.exists(zip_path):
                os.unlink(zip_path)
            if os.path.isdir(tmp_dir):
                shutil.rmtree(tmp_dir, ignore_errors=True)
        except Exception:  # pragma: no cover - cleanup is best-effort
            pass


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _is_valid_catalog_url(url: str) -> bool:
    """Whether the value is an absolute http(s) URL with a hostname.

    A relative or scheme-less value resolves against the tenant host when the
    catalog is fetched, which surfaces as a confusing 404 from the tenant rather
    than an obvious misconfiguration of this parameter.
    """
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.hostname)


def get_catalog_url_command(params: dict[str, Any]) -> CommandResults:
    """Return the pack catalog URL configured on this instance.

    The SOCFWPackManager script cannot read another integration's instance
    parameters, so it reads the configured location through this command. That
    keeps the catalog location set once on the instance rather than passed as an
    argument on every run.

    An unusable configured value is reported and ignored rather than returned,
    because the caller would otherwise fetch it and fail somewhere less obvious.
    """
    configured = (params.get("catalog_url") or "").strip()
    if configured and not _is_valid_catalog_url(configured):
        demisto.error(f"Configured pack catalog URL is not an absolute http(s) URL: {configured!r}")
        return CommandResults(
            outputs_prefix="SOCFramework.PackManager",
            outputs={"CatalogURL": DEFAULT_CATALOG_URL},
            raw_response={"catalog_url": DEFAULT_CATALOG_URL},
            readable_output=(
                f"⚠️ The configured pack catalog URL is not an absolute http(s) URL and was ignored: `{configured}`\n\n"
                f"Using the default instead: {DEFAULT_CATALOG_URL}"
            ),
        )
    catalog_url = configured or DEFAULT_CATALOG_URL
    return CommandResults(
        outputs_prefix="SOCFramework.PackManager",
        outputs={"CatalogURL": catalog_url},
        raw_response={"catalog_url": catalog_url},
        readable_output=f"Pack catalog URL: {catalog_url}",
    )


def main() -> None:
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    base_url = (params.get("url") or "").rstrip("/")
    creds = params.get("credentials") or {}
    api_id = str(creds.get("identifier") or "")
    api_key = creds.get("password") or ""
    insecure = argToBoolean(params.get("insecure", False))
    proxy = argToBoolean(params.get("proxy", False))

    client = ContentClient(
        base_url=base_url,
        api_id=api_id,
        api_key=api_key,
        verify=(not insecure),
        proxy=proxy,
        allowed_download_prefixes=parse_download_url_prefixes(params.get("allowed_download_url_prefixes")),
    )

    try:
        if command == "test-module":
            return_results(test_module(client))
        elif command == "socfw-install-pack":
            return_results(install_pack_command(client, args))
        elif command == "socfw-catalog-url-get":
            return_results(get_catalog_url_command(params))
        else:
            raise NotImplementedError(f"Command not implemented: {command}")
    except Exception as exc:
        return_error(f"{INTEGRATION_NAME}: {exc}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()


def xsoar_lint_comparison_sample() -> None:  # CIAC-17462: deliberate xsoar-lint findings, not for merge
    print("xsoar-lint comparison")
    demisto.log("xsoar-lint comparison")
    exit(1)
