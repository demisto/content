import uuid
from datetime import UTC

import jwt

from CommonServerPython import *

from CommonServerUserPython import *

OAUTH_URL = "/oauth_token.do"

""" CONNECTUS (UCP) HELPERS """
# Used by the ServiceNow integrations that run under the ServiceNow standard connector
# (connector `service-now`). The connector delivers the credential through a connection
# profile instead of demisto.params():
#   - plain                      -> Basic authentication (username / password).
#   - oauth2_client_credentials  -> a platform-managed access token (the platform runs the
#                                   client credentials grant against /oauth_token.do).
#   - passthrough (JWT)          -> the JWT Bearer Grant inputs (client id / secret, RSA
#                                   private key, kid, sub, iss). The integration signs the
#                                   assertion itself, as BaseClient has no branch for it.
# Profiles that carry an `interpolation_mapping` (the grouped connector) have already been
# interpolated into demisto.params(), so they are left alone and the legacy path runs.

SERVICENOW_UCP_AUTH_BASIC = "basic"
SERVICENOW_UCP_AUTH_OAUTH2 = "oauth2"
SERVICENOW_UCP_AUTH_JWT = "jwt"
SERVICENOW_UCP_JWT_FIELDS = ("client_id", "client_secret", "private_key", "kid", "sub", "iss")

# The Automation and Remediation sub-capability of the running integration, e.g.
# "automation-and-remediation_servicenow-v2". Several ServiceNow handlers share the
# automation-and-remediation capability with different profiles, so commands select their
# profile by sub-capability. Set once by the integration with set_servicenow_ucp_sub_capability().
SERVICENOW_UCP_SUB_CAPABILITY: str | None = None


def set_servicenow_ucp_sub_capability(sub_capability: str | None) -> None:
    """
    Set the Automation and Remediation sub-capability used to select the UCP profile.

    Args:
        sub_capability: The sub-capability id of the running integration.
    """
    global SERVICENOW_UCP_SUB_CAPABILITY
    SERVICENOW_UCP_SUB_CAPABILITY = sub_capability


def resolve_servicenow_ucp_capability() -> tuple[str, str | None]:
    """
    Resolve the (capability, sub_capability) pair for the current command.

    The sub-capability is only used for Automation and Remediation commands: fetch-incidents
    and fetch-events select their profile by their own capability.

    Returns:
        The capability and the sub-capability (or None).
    """
    capability = resolve_ucp_capability()
    sub_capability = SERVICENOW_UCP_SUB_CAPABILITY if capability == "automation-and-remediation" else None
    return capability, sub_capability


def get_servicenow_ucp_method_unique_id() -> str:
    """
    Return the method_unique_id of the UCP profile for the current command.

    Returns:
        The method_unique_id.
    """
    capability, sub_capability = resolve_servicenow_ucp_capability()
    return get_ucp_method_unique_id(capability, sub_capability)


def _is_servicenow_ucp_enabled() -> bool:
    """
    Check whether the instance runs under ConnectUs (UCP).

    Older CommonServerPython versions do not define the UCP helpers, so a missing helper
    means the instance is not a UCP instance.

    Returns:
        True if UCP connector metadata is present.
    """
    try:
        return is_ucp_enabled()
    except NameError:
        return False


def _get_servicenow_ucp_profile() -> dict[str, Any]:
    """
    Return the connection profile UCP selected for the current command.

    Returns:
        The profile dict from the connector metadata, or an empty dict when it cannot be found.
    """
    try:
        method_unique_id = get_servicenow_ucp_method_unique_id()
        for profile in (demisto.unifiedConnectorMetadata() or {}).get("connectionProfiles") or []:
            if profile.get("method_unique_id") == method_unique_id:
                return profile
    except Exception as e:
        demisto.debug(f"[UCP][ServiceNowApiModule.py] Could not resolve the connection profile ({e}).")
    return {}


def _is_interpolated_profile(profile: dict[str, Any]) -> bool:
    """
    Check whether a connection profile is interpolated into demisto.params().

    Args:
        profile: The connection profile from the connector metadata.

    Returns:
        True if the profile carries an `interpolation_mapping`.
    """
    return bool(((profile.get("metadata") or {}).get("xsoar") or {}).get("interpolation_mapping"))


def get_servicenow_ucp_passthrough_parameters(credentials: dict[str, Any]) -> dict[str, Any]:
    """
    Read the fields of a `passthrough` credential envelope.

    The envelope is {"type": "passthrough", "passthrough": {"parameters": {...}}}; older
    platform versions put the fields directly under "passthrough".

    Args:
        credentials: The credential envelope returned by get_ucp_credentials().

    Returns:
        The passthrough fields, keyed by their `metadata.auth.parameter`.
    """
    type_data = credentials.get("passthrough") or {}
    parameters = type_data.get("parameters", type_data)
    return parameters if isinstance(parameters, dict) else {}


def get_servicenow_ucp_auth() -> dict[str, Any]:
    """
    Read the UCP credential of the selected connection profile in a flat shape.

    Returns:
        {} when UCP is off or the profile is interpolated into the params, otherwise one of:
        {"type": "basic", "username": ..., "password": ...}
        {"type": "oauth2"}  (the access token is fetched per request)
        {"type": "jwt", "client_id": ..., "client_secret": ..., "private_key": ..., "kid": ..., "sub": ..., "iss": ...}

    Raises:
        UcpException: If the credential type is not supported, or a required secret is empty.
    """
    if not _is_servicenow_ucp_enabled():
        return {}
    if _is_interpolated_profile(_get_servicenow_ucp_profile()):
        demisto.debug("[UCP][ServiceNowApiModule.py] The profile is interpolated; using the integration params.")
        return {}

    credentials = get_ucp_credentials(get_servicenow_ucp_method_unique_id()) or {}
    envelope_type = str(credentials.get("type") or "")
    demisto.debug(f"[UCP][ServiceNowApiModule.py] Credential envelope type: {envelope_type}.")

    if envelope_type.startswith("oauth2"):
        return {"type": SERVICENOW_UCP_AUTH_OAUTH2}

    if envelope_type == "plain":
        plain = credentials.get("plain", credentials)
        if not plain.get("username"):
            demisto.error("[UCP][ServiceNowApiModule.py] The username is empty in the UCP plain credentials.")
            raise UcpException
        return {"type": SERVICENOW_UCP_AUTH_BASIC, "username": plain["username"], "password": plain.get("password") or ""}

    if envelope_type == "passthrough":
        parameters = get_servicenow_ucp_passthrough_parameters(credentials)
        jwt_auth = {field: str(parameters.get(field) or "") for field in SERVICENOW_UCP_JWT_FIELDS}
        missing = [field for field in ("client_id", "client_secret", "private_key", "kid", "sub") if not jwt_auth[field]]
        if missing:
            demisto.error(f"[UCP][ServiceNowApiModule.py] The JWT credentials are missing {missing}.")
            raise UcpException
        return {"type": SERVICENOW_UCP_AUTH_JWT, **jwt_auth}

    demisto.error(f'[UCP][ServiceNowApiModule.py] Unsupported credential type "{envelope_type}".')
    raise UcpException


def apply_servicenow_ucp_auth(params: dict[str, Any]) -> dict[str, Any]:
    """
    Return the integration params with the UCP credential written into the legacy auth params.

    The ServiceNow integrations read their credentials from `basic_credentials`, `credentials`,
    `use_oauth`, `use_jwt`, `private_key`, `kid`, `sub` and `iss`. Under the standard
    connector those params are not set, so this fills them from the selected profile and the
    rest of the integration runs unchanged. Without UCP the params are returned as they are.

    Args:
        params: The integration params (demisto.params()).

    Returns:
        A copy of the params with the auth params set from the UCP credential.
    """
    ucp_auth = get_servicenow_ucp_auth()
    if not ucp_auth:
        return params

    params = dict(params)
    auth_type = ucp_auth["type"]
    if auth_type == SERVICENOW_UCP_AUTH_BASIC:
        basic = {"identifier": ucp_auth["username"], "password": ucp_auth["password"]}
        params.update({"use_oauth": False, "use_jwt": False, "basic_credentials": basic, "credentials": basic})
    elif auth_type == SERVICENOW_UCP_AUTH_OAUTH2:
        params.update({"use_oauth": True, "use_jwt": False, "credentials": {}, "client_credentials": {}})
    else:
        params.update(
            {
                "use_oauth": False,
                "use_jwt": True,
                "credentials": {"identifier": ucp_auth["client_id"], "password": ucp_auth["client_secret"]},
                "private_key": {"password": ucp_auth["private_key"]},
                "kid": ucp_auth["kid"],
                "sub": ucp_auth["sub"],
                "iss": ucp_auth["iss"] or ucp_auth["client_id"],
            }
        )
    demisto.debug(f"[UCP][ServiceNowApiModule.py] Applied the UCP {auth_type} credential to the params.")
    return params


def is_servicenow_ucp_oauth2() -> bool:
    """
    Check whether the access token comes from a platform-managed UCP OAuth 2.0 profile.

    Returns:
        True if the selected profile is an OAuth 2.0 profile that is not interpolated.
    """
    if not _is_servicenow_ucp_enabled():
        return False
    try:
        return get_servicenow_ucp_auth().get("type") == SERVICENOW_UCP_AUTH_OAUTH2
    except UcpException:
        return False


def get_servicenow_ucp_access_token(force_refresh: bool = False) -> str:
    """
    Return the platform-managed access token of the selected UCP OAuth 2.0 profile.

    Args:
        force_refresh: Drop the cached credential first, e.g. after a 401 response.

    Returns:
        The access token.

    Raises:
        UcpException: If the access token is empty.
    """
    method_unique_id = get_servicenow_ucp_method_unique_id()
    if force_refresh:
        invalidate_ucp_credentials(method_unique_id)
    credentials = get_ucp_credentials(method_unique_id) or {}
    access_token = (credentials.get("oauth2") or credentials).get("access_token", "")
    if not access_token:
        demisto.error("[UCP][ServiceNowApiModule.py] The access token is empty in the UCP OAuth 2.0 credentials.")
        raise UcpException
    return access_token


class ServiceNowClient(BaseClient):
    def __init__(
        self,
        username: str = "",
        password: str = "",
        use_oauth: bool = False,
        client_id: str = "",
        client_secret: str = "",
        url: str = "",
        verify: bool = False,
        proxy: bool = False,
        headers: dict = None,
        jwt_params: dict = None,
    ):
        """
        ServiceNow Client class. The class can use either basic authorization with username and password, or OAuth2.
        Args:
            - username: the username for authentication.
            - password: the password for authentication.
            - client_id: the client id of the application of the user.
            - client_secret - the client secret of the application of the user.
            - url: the instance url of the user, i.e: https://<instance>.service-now.com.
                   NOTE - url should be given without an API specific suffix as it is also used for the OAuth process.
            - verify: Whether the request should verify the SSL certificate.
            - proxy: Whether to run the integration using the system proxy.
            - headers: The request headers, for example: {'Accept`: `application/json`}. Can be None.
            - use_oauth: a flag indicating whether the user wants to use OAuth 2.0 or basic authorization.
            - jwt_params: a dict containing the JWT parameters
        """
        self.auth = None
        self.use_oauth = use_oauth
        self.username = username
        self.password = password
        # A platform-managed access token from a UCP OAuth 2.0 profile (standard connector).
        # The platform runs the token exchange, so no client id/secret or refresh token is kept.
        self.use_ucp_oauth = bool(use_oauth and not jwt_params and is_servicenow_ucp_oauth2())

        if self.use_oauth:  # if user selected the `Use OAuth` box use OAuth authorization, else use basic authorization
            self.client_id = client_id
            self.client_secret = client_secret
        else:
            self.auth = (self.username, self.password)

        self.jwt = self.create_jwt(jwt_params) if jwt_params else None

        if "@" in client_id:  # for use in OAuth test-playbook
            self.client_id, refresh_token = client_id.split("@")
            set_integration_context({"refresh_token": refresh_token})

        self.base_url = url
        super().__init__(base_url=self.base_url, verify=verify, proxy=proxy, headers=headers, auth=self.auth)  # type
        # : ignore[misc]

    def _resolve_ucp_capability(self):
        """
        Select the UCP profile by the integration's Automation and Remediation sub-capability.
        """
        return resolve_servicenow_ucp_capability()

    def http_request(
        self,
        method,
        url_suffix,
        full_url=None,
        headers=None,
        json_data=None,
        params=None,
        data=None,
        files=None,
        return_empty_response=False,
        auth=None,
        timeout=None,
    ):
        ok_codes = (200, 201, 401)  # includes responses that are ok (200) and error responses that should be
        # handled by the client and not in the BaseClient
        try:
            if self.use_oauth:  # add a valid access token to the headers when using OAuth
                access_token = self.get_access_token()
                self._headers.update({"Authorization": "Bearer " + access_token})
            res = super()._http_request(
                method=method,
                url_suffix=url_suffix,
                full_url=full_url,
                resp_type="response",
                headers=headers,
                json_data=json_data,
                params=params,
                data=data,
                files=files,
                ok_codes=ok_codes,
                return_empty_response=return_empty_response,
                auth=auth,
                timeout=timeout,
            )
            if res.status_code in [200, 201]:
                try:
                    return res.json()
                except ValueError as exception:
                    raise DemistoException(f"Failed to parse json object from response: {res.content}", exception)

            if res.status_code in [401]:
                if self.use_ucp_oauth:
                    raise DemistoException(f"Unauthorized request: \n{res.text}")
                if self.use_oauth:
                    if demisto.getIntegrationContext().get("expiry_time", 0) <= date_to_timestamp(datetime.now()):
                        access_token = self.get_access_token()
                        self._headers.update({"Authorization": "Bearer " + access_token})
                        return self.http_request(method, url_suffix, full_url=full_url, params=params)
                    try:
                        err_msg = f"Unauthorized request: \n{res.json()!s}"
                    except ValueError:
                        err_msg = f"Unauthorized request: \n{res!s}"
                    raise DemistoException(err_msg)
                else:
                    raise Exception(f"Authorization failed. Please verify that the username and password are correct.\n{res}")

        except Exception as e:
            if self._verify and "SSL Certificate Verification Failed" in e.args[0]:
                return_error(
                    "SSL Certificate Verification Failed - try selecting 'Trust any certificate' "
                    "checkbox in the integration configuration."
                )
            raise DemistoException(e.args[0])

    def login(self, username: str, password: str):
        """
        Generate a refresh token using the given client credentials and save it in the integration context.
        """
        if self.use_ucp_oauth:
            raise DemistoException(
                "The OAuth 2.0 login command is not needed when the connection uses the OAuth 2.0 Client Credentials "
                "profile of the ServiceNow connector: the platform obtains and renews the access token."
            )
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "username": username,
            "password": password,
            "grant_type": "password",
        }
        try:
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            res = super()._http_request(method="POST", url_suffix=OAUTH_URL, resp_type="response", headers=headers, data=data)
            try:
                res = res.json()
            except ValueError as exception:
                raise DemistoException(f"Failed to parse json object from response: {res.content}", exception)
            if "error" in res:
                return_error(
                    f"Error occurred while creating an access token. Please check the Client ID, Client Secret "
                    f"and that the given username and password are correct.\n{res}"
                )
            if res.get("refresh_token"):
                refresh_token = {"refresh_token": res.get("refresh_token")}
                set_integration_context(refresh_token)
        except Exception as e:
            return_error(
                f"Login failed. Please check the instance configuration and the given username and password.\n{e.args[0]}"
            )

    @staticmethod
    def _validate_and_format_private_key(private_key: str) -> str:
        """
        Validate the private key format and reformat it to a valid PEM format.

        Supports these private key types:
            - PRIVATE KEY
            - RSA PRIVATE KEY
            - EC PRIVATE KEY
            - ENCRYPTED PRIVATE KEY

        Args:
            private_key (str): The user Private key.

        Raises:
            ValueError: If the private key format is incorrect.

        Returns:
            str: Key formatted in valid PEM with consistent newlines.
        """
        # Match and extract the first valid private key block
        pem_pattern = re.compile(
            r"-----BEGIN (?P<label>(ENCRYPTED )?(RSA |EC )?PRIVATE KEY)-----\s*" r"(?P<content>.*?)" r"\s*-----END \1-----",
            re.DOTALL,
        )

        match = pem_pattern.search(private_key)
        if not match:
            raise ValueError("Invalid private key format.")

        key_type = match.group("label")
        key_content = match.group("content")

        # Clean content: remove all non-base64 characters
        key_content = re.sub(r"[^A-Za-z0-9+/=]", "", key_content)

        # Format content into 64-character lines
        key_lines = [key_content[i : i + 64] for i in range(0, len(key_content), 64)]

        # Reattach markers
        processed_key = f"-----BEGIN {key_type}-----\n" + "\n".join(key_lines) + f"\n-----END {key_type}-----"

        return processed_key

    def create_jwt(self, jwt_params: dict) -> str:
        """
        Create JWT token
        Returns:
            JWT token
        """
        private_key = self._validate_and_format_private_key(jwt_params.get("private_key", ""))

        header = {
            "alg": "RS256",  # Signing algorithm
            "typ": "JWT",  # Token type
            "kid": jwt_params.get("kid"),
        }
        now = datetime.now(UTC)
        payload = {
            "sub": jwt_params.get("sub"),
            "aud": jwt_params.get("aud"),
            "iss": jwt_params.get("iss"),
            "iat": now,
            "exp": now + timedelta(hours=1),
            "jti": str(uuid.uuid4()),  # Unique JWT ID
        }
        try:
            jwt_token = jwt.encode(payload, private_key, algorithm="RS256", headers=header)
        except Exception:
            # Regenerate if failed
            jwt_token = jwt.encode(payload, private_key, algorithm="RS256", headers=header)
        return jwt_token

    def get_access_token(self, retry_attempted: bool = False):
        """
        Get an access token that was previously created if it is still valid, else, generate a new access token using
        one of the following methods (in order of precedence):
        1. Refresh token - if a refresh token exists in the integration context.
        2. JWT assertion - if JWT parameters were configured.
        3. Auto-login - if OAuth is enabled and username/password credentials are available,
           automatically performs a login to obtain a new refresh token.

        If the refresh token has expired and credentials are available, the method will automatically
        re-login and retry once.

        Args:
            retry_attempted: Internal flag to prevent infinite retry loops. Should not be set by callers.
        """
        if self.use_ucp_oauth:
            return get_servicenow_ucp_access_token(force_refresh=retry_attempted)

        ok_codes = (200, 201, 401)
        previous_token = get_integration_context()

        # Check if there is an existing valid access token
        if previous_token.get("access_token") and previous_token.get("expiry_time") > date_to_timestamp(datetime.now()):
            return previous_token.get("access_token")
        else:
            data = {"client_id": self.client_id, "client_secret": self.client_secret}

            # Check if a refresh token exists. If not, raise an exception indicating to call the login function first.
            if previous_token.get("refresh_token"):
                data["refresh_token"] = previous_token.get("refresh_token")
                data["grant_type"] = "refresh_token"
            elif not self.jwt:
                if self.use_oauth and self.username and self.password and not retry_attempted:
                    self.login(username=self.username, password=self.password)
                    return self.get_access_token(retry_attempted=True)

                raise Exception(
                    "Could not create an access token. The user may not be logged in. "
                    "Please run the oauth-login command, or ensure that username and password "
                    "parameters are set in your instance configuration to enable auto-login."
                )

            try:
                headers = {"Content-Type": "application/x-www-form-urlencoded"}
                if self.jwt:
                    data["assertion"] = self.jwt
                    data["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer"

                res = super()._http_request(
                    method="POST", url_suffix=OAUTH_URL, resp_type="response", headers=headers, data=data, ok_codes=ok_codes
                )
                try:
                    res = res.json()
                except ValueError as exception:
                    raise DemistoException(f"Failed to parse json object from response: {res.content}", exception)
                if "error" in res:
                    # NOTE: This token regeneration logic is inherited by all integrations but currently relies on
                    # the 'username' and 'password' fields. The Event Collector is the only integration that
                    # supplies these fields under the OAuth method to utilize this retry logic.
                    # Other inherited integrations require modification to function here
                    if self.use_oauth and self.username and self.password and not retry_attempted:
                        demisto.debug("Refresh token may have expired, automatically generating new refresh token via login")
                        self.login(username=self.username, password=self.password)
                        return self.get_access_token(retry_attempted=True)

                    # If retry was already attempted or credentials not available, raise the error
                    return_error(
                        f"Error occurred while creating an access token. Please check the Client ID, Client Secret "
                        f"and try to run again the login command to generate a new refresh token.\n{res}"
                    )
                if res.get("access_token"):
                    expiry_time = date_to_timestamp(datetime.now(), date_format="%Y-%m-%dT%H:%M:%S")
                    expiry_time += res.get("expires_in", 0) * 1000 - 10
                    new_token = {
                        "access_token": res.get("access_token"),
                        "refresh_token": res.get("refresh_token"),
                        "expiry_time": expiry_time,
                    }
                    set_integration_context(new_token)
                    return res.get("access_token")
            except Exception as e:
                return_error(
                    f"Error occurred while creating an access token. Please check the instance configuration.\n\n{e.args[0]}"
                )
