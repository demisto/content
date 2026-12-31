import hashlib
import time

import urllib3
from CommonServerPython import *

# Disable insecure warnings
urllib3.disable_warnings()

DEFAULT_AUTH_URL = "https://auth.apps.paloaltonetworks.com/am/oauth2/access_token"
DEFAULT_TOKEN_TTL_SECONDS = 900
TOKEN_REFRESH_BUFFER_SECONDS = 60
OAUTH_CONTEXT_KEY = "oauth_token"
# Values that mean "nothing was configured" but can arrive as a non-empty string.
NON_TOKEN_SENTINELS = frozenset({"null", "none", "nil", "undefined", "<nil>"})

""" CLIENT CLASS """


class Client(BaseClient):
    def __init__(
        self,
        base_url: str,
        verify: bool = True,
        proxy: bool = False,
        ok_codes=(),
        headers: dict = None,
        token: str = None,
        agent: str = "",
        client_id: str = "",
        client_secret: str = "",
        tsg_id: str = "",
        auth_url: str = DEFAULT_AUTH_URL,
    ):
        super().__init__(base_url, verify, proxy, ok_codes, headers)
        self.token = token
        self.agent = self.get_agent(agent)
        self.client_id = client_id
        self.client_secret = client_secret
        self.tsg_id = tsg_id
        self.auth_url = auth_url or DEFAULT_AUTH_URL
        # OAuth2 (Strata Cloud Manager service account) is used when all three values are configured.
        self.use_oauth = bool(client_id and client_secret and tsg_id)
        if token:
            add_sensitive_log_strs(token)
        if client_secret:
            add_sensitive_log_strs(client_secret)
        # In-memory copy of the current token, so the integration context is read at most once per run.
        self._access_token: str | None = None
        self._refresh_at: int = 0
        # True when the current token was generated during this run (and not taken from the cache).
        self.token_is_new = False

    @property
    def oauth_fingerprint(self) -> str:
        """Identifies the configuration a cached token belongs to, so a configuration change invalidates the cache."""
        return hashlib.sha256(f"{self.client_id}|{self.tsg_id}|{self.auth_url}".encode()).hexdigest()

    def get_access_token(self, force_refresh: bool = False) -> str:
        """
        Return an OAuth2 access token for the SCM service account, from the integration context when still valid.

        Args:
            force_refresh: Generate a new token even if a cached one is still valid (used after a 401).

        Returns:
            The access token.
        """
        if not force_refresh:
            if self._access_token and self._refresh_at > time.time():
                return self._access_token
            cached = (get_integration_context() or {}).get(OAUTH_CONTEXT_KEY) or {}
            access_token = cached.get("access_token")
            refresh_at = get_token_refresh_at(cached)
            if access_token and cached.get("fingerprint") == self.oauth_fingerprint and refresh_at > time.time():
                add_sensitive_log_strs(access_token)
                self._access_token, self._refresh_at, self.token_is_new = access_token, refresh_at, False
                return access_token

        demisto.debug(f"Generating a new OAuth2 access token from {self.auth_url}.")
        response = self._http_request(
            "POST",
            full_url=self.auth_url,
            data={
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "grant_type": "client_credentials",
                "scope": f"tsg_id:{self.tsg_id}",
            },
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            resp_type="response",
            ok_codes=(200, 400, 401, 403),
        )
        if response.status_code != 200:
            raise DemistoException(
                f"Failed to generate an OAuth2 access token (status {response.status_code}). "
                f"Verify the Client ID, Client Secret, and TSG ID. Response: {response.text[:500]}"
            )
        try:
            token_data = response.json()
        except ValueError:
            raise DemistoException(f"Failed to parse the authentication response as JSON: {response.text[:500]}")

        access_token = token_data.get("access_token")
        if not access_token:
            raise DemistoException("The authentication response does not contain an access token.")
        add_sensitive_log_strs(access_token)

        expires_in = arg_to_number(token_data.get("expires_in")) or DEFAULT_TOKEN_TTL_SECONDS
        now = int(time.time())
        refresh_at = now + expires_in - token_refresh_buffer(expires_in)
        integration_context = get_integration_context() or {}
        integration_context[OAUTH_CONTEXT_KEY] = {
            "access_token": access_token,
            "expires_at": now + expires_in,
            "refresh_at": refresh_at,
            "fingerprint": self.oauth_fingerprint,
        }
        set_integration_context(integration_context)
        self._access_token, self._refresh_at, self.token_is_new = access_token, refresh_at, True
        return access_token

    @staticmethod
    def get_agent(agent: str = "") -> str:
        """
        Determine the agent header value for WildFire API requests.
        If an override is provided (and is not 'auto'), use it directly.
        When set to 'auto' (default) or empty, auto-detect based on the platform (XSOAR/XSIAM).

        Auto API expects the agent header to be 'xdr' when running from within XSIAM and 'xsoartim' when running from
        within XSOAR (both on-prem and cloud).
        """
        if agent and agent != "auto":
            return agent
        return "xdr" if is_xsiam() else "xsoartim"

    def get_file_report(self, file_hash: str):
        if self.use_oauth:
            return self._get_file_report_with_oauth(file_hash)

        demisto.info(f"Requesting WildFire report for hash {file_hash}, format 'pdf', with agent={self.agent}")
        return self._http_request(
            "POST",
            url_suffix="/get/report",
            params={
                "apikey": self.token,
                "agent": self.agent,
                "format": "pdf",
                "hash": file_hash,
            },
            resp_type="response",
            ok_codes=(200, 401, 404),
        )

    def _get_file_report_with_oauth(self, file_hash: str):
        """
        Request the PDF report with a Bearer token. The apikey and agent fields are never sent in this mode, because
        WildFire ignores the Bearer header when an apikey is present. A 401 for a token taken from the cache triggers
        one token refresh and one retry; a 401 for a token generated during this run is returned as is.
        """
        demisto.info(f"Requesting WildFire report for hash {file_hash}, format 'pdf', with OAuth2 authentication")
        response = None
        for force_refresh in (False, True):
            response = self._http_request(
                "POST",
                url_suffix="/get/report",
                headers={
                    **(self._headers or {}),
                    "Authorization": f"Bearer {self.get_access_token(force_refresh=force_refresh)}",
                },
                params={"format": "pdf", "hash": file_hash},
                resp_type="response",
                ok_codes=(200, 401, 404),
            )
            if response.status_code != 401 or self.token_is_new:
                break
            demisto.debug("Received 401 with a cached OAuth2 token, refreshing the token and retrying once.")
        return response


def token_refresh_buffer(expires_in: int) -> int:
    """How long before expiry a token is replaced: 60 seconds, or half the lifetime for short-lived tokens."""
    return min(TOKEN_REFRESH_BUFFER_SECONDS, max(expires_in, 0) // 2)


def get_token_refresh_at(cached: dict) -> int:
    """Return when a cached token should be replaced (supports entries written without `refresh_at`)."""
    refresh_at = arg_to_number(cached.get("refresh_at"))
    if refresh_at is not None:
        return refresh_at
    return (arg_to_number(cached.get("expires_at")) or 0) - TOKEN_REFRESH_BUFFER_SECONDS


def report_error(description: str, tech_info: str = "") -> dict:
    """Build the structured error returned by internal-wildfire-get-report."""
    return {
        "status": "error",
        "error": {
            "title": "Couldn't fetch the Wildfire report.",
            "description": description,
            "techInfo": tech_info or description,
        },
    }


OAUTH_UNAUTHORIZED_DESCRIPTION = (
    "The OAuth2 access token was rejected by WildFire. Make sure a WildFire API key is bound to the service account "
    "in Strata Cloud Manager."
)


def clean_param(value: Any) -> str:
    """Return a stripped parameter value, or an empty string for blank, masked, or stringified-null values."""
    stripped = (value or "").strip() if isinstance(value, str) else ""
    if not stripped or set(stripped) == {"*"} or stripped.lower() in NON_TOKEN_SENTINELS:
        return ""
    return stripped


def get_oauth_params(params: dict) -> dict:
    """
    Read the OAuth2 parameters. Returns an empty dict when none are configured.

    Raises:
        DemistoException: When only some of the Client ID, Client Secret, and TSG ID are configured.
    """
    client_credentials = params.get("client_credentials") or {}
    oauth_fields = {
        "Client ID": clean_param(client_credentials.get("identifier")),
        "Client Secret": clean_param(client_credentials.get("password")),
        "TSG ID": clean_param(params.get("tsg_id")),
    }
    missing = [name for name, value in oauth_fields.items() if not value]
    if len(missing) == len(oauth_fields):
        return {}
    if missing:
        raise DemistoException(
            f"To use OAuth2 authentication, fill in the Client ID, Client Secret, and TSG ID. Missing: {', '.join(missing)}."
        )
    return {
        "client_id": oauth_fields["Client ID"],
        "client_secret": oauth_fields["Client Secret"],
        "tsg_id": oauth_fields["TSG ID"],
        "auth_url": clean_param(params.get("auth_url")) or DEFAULT_AUTH_URL,
    }


""" COMMAND FUNCTIONS """


def test_module(client: Client) -> str:  # pragma: no coverage
    if client.use_oauth:
        # Validate the Client ID, Client Secret and TSG ID first, so a credentials error is reported as such.
        try:
            client.get_access_token(force_refresh=True)
        except DemistoException as e:
            return f"Authentication Error: {e}"
    try:
        wildfire_hash_example = "dca86121cc7427e375fd24fe5871d727"  # guardrails-disable-line
        res = client.get_file_report(wildfire_hash_example)
        if res.status_code == 401:
            if client.use_oauth:
                return f"Authorization Error: {OAUTH_UNAUTHORIZED_DESCRIPTION}"
            return "Authorization Error: make sure API Key is correctly set"
    except DemistoException as e:
        if "Forbidden" in str(e):
            return "Authorization Error: make sure API Key is correctly set"
        else:
            raise e
    return "ok"


def wildfire_get_report_command(client: Client, args: Dict[str, str]):
    """
    Args:
        client: the Client object
        args: the command arguments from demisto.args(), file hash (sha256) to query on
    """
    sha256 = str(args.get("sha256"))
    if not sha256Regex.match(sha256):
        raise Exception("Invalid hash. Only SHA256 are supported.")

    res = client.get_file_report(sha256)

    if res.status_code == 200:
        return_results({"status": "success", "data": base64.b64encode(res.content).decode()})

    elif res.status_code == 401:
        description = OAUTH_UNAUTHORIZED_DESCRIPTION if client.use_oauth else "Invalid apikey or expired apikey"
        return_results(report_error(description, str(res.content)))

    elif res.status_code == 404:
        return_results({"status": "not found"})


""" MAIN FUNCTION """


def main():  # pragma: no coverage
    command = demisto.command()
    params = demisto.params()
    args = demisto.args()

    base_url = params.get("server")
    if base_url and base_url[-1] == "/":
        base_url = base_url[:-1]
    if base_url and not base_url.endswith("/publicapi"):
        base_url += "/publicapi"
    try:
        oauth_params = get_oauth_params(params)
    except DemistoException as e:
        if command == "test-module":
            return_error(str(e))
        else:
            return_results(report_error(str(e)))
        return

    token = params.get("credentials", {}).get("password") or params.get("token")
    if not token and not oauth_params:
        token = demisto.getLicenseCustomField("WildFire-Reports.token")
    if not token and not oauth_params:
        # If token is empty when test-module is running, return a more readable output to the user.
        if command == "test-module":
            return_error(
                "Authorization Error: It's seems that the token is empty and you have not a TIM license "
                "that is up-to-date, Please fill the token or update your TIM license and try again."
            )
        else:
            return_results(
                {
                    "status": "error",
                    "error": {
                        "title": "Couldn't fetch the Wildfire report.",
                        "description": "The token can't be empty.",
                        "techInfo": "The token can't be empty, Please fill the token in the instance configuration "
                        "or update your TIM license.",
                    },
                }
            )
            sys.exit()
    verify_certificate = not params.get("insecure", False)
    proxy = params.get("proxy", False)
    agent = params.get("agent", "")

    headers = {"Content-Type": "application/x-www-form-urlencoded"}

    demisto.debug(f"Command being called is {command}")

    try:
        client = Client(
            base_url=base_url,
            token=token,
            headers=headers,
            verify=verify_certificate,
            proxy=proxy,
            agent=agent,
            **oauth_params,
        )

        if command == "test-module":
            result = test_module(client)
            return_results(result)

        elif command == "internal-wildfire-get-report":
            wildfire_get_report_command(client, args)

    # Log exceptions and return errors
    except Exception as e:
        # Its not an error because it's not return to the warroom
        return_results(
            {
                "status": "error",
                "error": {
                    "title": "Couldn't fetch the Wildfire report.",
                    "description": f"Failed to download report.\nError:\n{e!s}",
                    "techInfo": f"Failed to execute command {demisto.command()}.\nError:\n{e!s}\n"
                    f"Trace back:\n{traceback.format_exc()}",
                },
            }
        )


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
