# noqa: F401
# noqa: F401
# noqa: F401
# noqa: F401
import traceback

import demistomock as demisto  # noqa: F401
import urllib3
from CommonServerPython import *  # noqa: F401

# Disable insecure warnings
urllib3.disable_warnings()

IAM_GET_USER_ATTRIBUTES = ["id", "user_name", "email"]
# The Automation and Remediation sub-capability of this integration in the ServiceNow connector.
UCP_SUB_CAPABILITY = "automation-and-remediation_servicenow-iam"


def get_ucp_basic_credentials() -> tuple[str, str]:
    """
    Read Basic credentials from a `plain` UCP profile, when the connector has one.

    The ServiceNow standard connector uses an OAuth 2.0 Client Credentials profile, which
    BaseClient applies as a Bearer token on every request; this returns empty strings for it.
    A profile that carries an `interpolation_mapping` (grouped connector) is already in
    demisto.params() and is skipped.

    Returns:
        (username, password), or empty strings when UCP is off or the profile is not `plain`.
    """
    try:
        if not is_ucp_enabled():
            return "", ""
    except NameError:  # CommonServerPython without the UCP helpers
        return "", ""

    method_unique_id = get_ucp_method_unique_id("automation-and-remediation", UCP_SUB_CAPABILITY)
    for profile in (demisto.unifiedConnectorMetadata() or {}).get("connectionProfiles") or []:
        if profile.get("method_unique_id") == method_unique_id and (
            ((profile.get("metadata") or {}).get("xsoar") or {}).get("interpolation_mapping")
        ):
            return "", ""

    credentials = get_ucp_credentials(method_unique_id) or {}
    if credentials.get("type") != "plain":
        demisto.debug(f"[UCP][ServiceNowIAMApiModule.py] The UCP profile is {credentials.get('type')}, not plain.")
        return "", ""
    plain = credentials.get("plain", credentials)
    if not plain.get("username"):
        demisto.error("[UCP][ServiceNowIAMApiModule.py] The username is empty in the UCP plain credentials.")
        raise UcpException
    return plain["username"], plain.get("password") or ""


"""CLIENT CLASS"""


class Client(BaseClient):
    """
    ServiceNow IAM Client class that implements logic to authenticate with ServiceNow.

    Under the ServiceNow standard connector BaseClient applies the connector's OAuth 2.0
    Client Credentials token as a Bearer header. Without UCP, or under the grouped connector,
    the client authenticates with Basic credentials.
    """

    def _resolve_ucp_capability(self):
        """
        Select the UCP profile by this integration's Automation and Remediation sub-capability.

        The grouped connector declares the sub-capability; the standard connector does not, and
        get_ucp_method_unique_id() then falls back to the capability.
        """
        capability = resolve_ucp_capability()
        return capability, UCP_SUB_CAPABILITY if capability == "automation-and-remediation" else None

    def test(self):
        uri = "/table/sys_user?sysparm_limit=1"
        self._http_request(method="GET", url_suffix=uri)

    def get_user(self, filter_name: str, filter_value: str):
        uri = "table/sys_user"
        query_params = {filter_name: filter_value}

        res = self._http_request(method="GET", url_suffix=uri, params=query_params)

        if res and len(res.get("result", [])) > 0:
            return res.get("result")[0]
        return None

    def create_user(self, user_data):
        uri = "table/sys_user"
        res = self._http_request(method="POST", url_suffix=uri, json_data=user_data)
        return res.get("result")

    def update_user(self, user_id, user_data):
        uri = f"/table/sys_user/{user_id}"
        res = self._http_request(method="PATCH", url_suffix=uri, json_data=user_data)
        return res.get("result")

    def get_service_now_fields(self):
        service_now_fields = {}
        uri = "table/sys_dictionary?sysparm_query=name=sys_user"
        res = self._http_request(method="GET", url_suffix=uri)

        elements = res.get("result", [])
        for elem in elements:
            if elem.get("element"):
                field_name = elem.get("element")
                description = elem.get("sys_name")
                service_now_fields[field_name] = description

        return service_now_fields


"""HELPER FUNCTIONS"""


def handle_exception(user_profile, e, action):
    """Handles failed responses from ServiceNow API by setting the User Profile object with the results.

    Args:
        user_profile (IAMUserProfile): The User Profile object.
        e (Exception): The exception error. If DemistoException, holds the response json.
        action (IAMActions): An enum represents the current action (get, update, create, etc).
    """
    if e.__class__ is DemistoException and hasattr(e, "res") and e.res is not None:
        error_code = e.res.status_code
        try:
            resp = e.res.json()
            error_message = get_error_details(resp)
        except ValueError:
            error_message = str(e)
    else:
        error_code = ""
        error_message = str(e)

    user_profile.set_result(action=action, success=False, error_code=error_code, error_message=error_message)

    demisto.error(traceback.format_exc())


def get_error_details(res):
    """Parses the error details retrieved from ServiceNow and outputs the resulted string.

    Args:
        res (dict): The data retrieved from ServiceNow.

    Returns:
        (str) The parsed error details.
    """
    message = res.get("error", {}).get("message")
    details = res.get("error", {}).get("detail")
    return f"{message}: {details}"


"""COMMAND FUNCTIONS"""


def test_module(client):
    client.test()
    return_results("ok")


def get_mapping_fields_command(client):
    service_now_fields = client.get_service_now_fields()
    incident_type_scheme = SchemeTypeMapping(type_name=IAMUserProfile.DEFAULT_INCIDENT_TYPE)

    for field, description in service_now_fields.items():
        incident_type_scheme.add_field(field, description)

    return GetMappingFieldsResponse([incident_type_scheme])


def get_user_command(client, args, mapper_in, mapper_out):
    user_profile = IAMUserProfile(
        user_profile=args.get("user-profile"), mapper=mapper_out, incident_type=IAMUserProfile.UPDATE_INCIDENT_TYPE
    )
    try:
        iam_attr, iam_attr_value = user_profile.get_first_available_iam_user_attr(IAM_GET_USER_ATTRIBUTES)
        service_now_filter_name: str = "sys_id" if iam_attr == "id" else iam_attr
        service_now_user = client.get_user(service_now_filter_name, iam_attr_value)
        if not service_now_user:
            error_code, error_message = IAMErrors.USER_DOES_NOT_EXIST
            user_profile.set_result(action=IAMActions.GET_USER, success=False, error_code=error_code, error_message=error_message)
        else:
            user_profile.update_with_app_data(service_now_user, mapper_in)
            user_profile.set_result(
                action=IAMActions.GET_USER,
                success=True,
                active=service_now_user.get("active") == "true",
                iden=service_now_user.get("sys_id"),
                email=service_now_user.get("email"),
                username=service_now_user.get("user_name"),
                details=service_now_user,
            )

    except Exception as e:
        handle_exception(user_profile, e, IAMActions.GET_USER)

    return user_profile


def disable_user_command(client, args, is_command_enabled, mapper_out):
    user_profile = IAMUserProfile(
        user_profile=args.get("user-profile"), mapper=mapper_out, incident_type=IAMUserProfile.UPDATE_INCIDENT_TYPE
    )
    if not is_command_enabled:
        user_profile.set_result(action=IAMActions.DISABLE_USER, skip=True, skip_reason="Command is disabled.")
    else:
        try:
            iam_attr, iam_attr_value = user_profile.get_first_available_iam_user_attr(IAM_GET_USER_ATTRIBUTES)
            service_now_filter_name: str = "sys_id" if iam_attr == "id" else iam_attr
            service_now_user = client.get_user(service_now_filter_name, iam_attr_value)
            if not service_now_user:
                _, error_message = IAMErrors.USER_DOES_NOT_EXIST
                user_profile.set_result(action=IAMActions.DISABLE_USER, skip=True, skip_reason=error_message)
            else:
                if service_now_user.get("active", "true") == "false":
                    user_profile.set_user_is_already_disabled(service_now_user)
                else:
                    user_id = service_now_user.get("sys_id")
                    user_data = {"active": False}
                    updated_user = client.update_user(user_id, user_data)
                    user_profile.set_result(
                        action=IAMActions.DISABLE_USER,
                        success=True,
                        active=False,
                        iden=updated_user.get("sys_id"),
                        email=updated_user.get("email"),
                        username=updated_user.get("user_name"),
                        details=updated_user,
                    )

        except Exception as e:
            handle_exception(user_profile, e, IAMActions.DISABLE_USER)

    return user_profile


def create_user_command(client, args, mapper_out, is_command_enabled, is_update_enabled, is_enable_enabled):
    user_profile = IAMUserProfile(
        user_profile=args.get("user-profile"), mapper=mapper_out, incident_type=IAMUserProfile.CREATE_INCIDENT_TYPE
    )

    if not is_command_enabled:
        user_profile.set_result(action=IAMActions.CREATE_USER, skip=True, skip_reason="Command is disabled.")
    else:
        try:
            iam_attr, iam_attr_value = user_profile.get_first_available_iam_user_attr(IAM_GET_USER_ATTRIBUTES)
            service_now_filter_name: str = "sys_id" if iam_attr == "id" else iam_attr
            service_now_user = client.get_user(service_now_filter_name, iam_attr_value)
            if service_now_user:
                # if user exists, update it
                user_profile = update_user_command(client, args, mapper_out, is_update_enabled, is_enable_enabled, False, False)

            else:
                service_now_profile = user_profile.map_object(mapper_out, incident_type=IAMUserProfile.CREATE_INCIDENT_TYPE)
                created_user = client.create_user(service_now_profile)
                user_profile.set_result(
                    action=IAMActions.CREATE_USER,
                    success=True,
                    active=created_user.get("active") == "true",
                    iden=created_user.get("sys_id"),
                    email=created_user.get("email"),
                    username=created_user.get("user_name"),
                    details=created_user,
                )

        except Exception as e:
            handle_exception(user_profile, e, IAMActions.CREATE_USER)

    return user_profile


def update_user_command(
    client, args, mapper_out, is_command_enabled, is_enable_enabled, is_create_user_enabled, create_if_not_exists
):
    user_profile = IAMUserProfile(
        user_profile=args.get("user-profile"), mapper=mapper_out, incident_type=IAMUserProfile.UPDATE_INCIDENT_TYPE
    )
    allow_enable = args.get("allow-enable") == "true"
    if not is_command_enabled:
        user_profile.set_result(action=IAMActions.UPDATE_USER, skip=True, skip_reason="Command is disabled.")
    else:
        try:
            iam_attr, iam_attr_value = user_profile.get_first_available_iam_user_attr(IAM_GET_USER_ATTRIBUTES)
            service_now_filter_name: str = "sys_id" if iam_attr == "id" else iam_attr
            service_now_user = client.get_user(service_now_filter_name, iam_attr_value)
            if service_now_user:
                user_id = service_now_user.get("sys_id")
                service_now_profile = user_profile.map_object(mapper_out, incident_type=IAMUserProfile.UPDATE_INCIDENT_TYPE)

                if allow_enable and is_enable_enabled:
                    service_now_profile["active"] = True
                    service_now_profile["locked_out"] = False

                updated_user = client.update_user(user_id, service_now_profile)
                user_profile.set_result(
                    action=IAMActions.UPDATE_USER,
                    success=True,
                    active=updated_user.get("active") == "true",
                    iden=updated_user.get("sys_id"),
                    email=updated_user.get("email"),
                    username=updated_user.get("user_name"),
                    details=updated_user,
                )
            else:
                if create_if_not_exists:
                    user_profile = create_user_command(client, args, mapper_out, is_create_user_enabled, False, False)
                else:
                    _, error_message = IAMErrors.USER_DOES_NOT_EXIST
                    user_profile.set_result(action=IAMActions.UPDATE_USER, skip=True, skip_reason=error_message)

        except Exception as e:
            handle_exception(user_profile, e, IAMActions.UPDATE_USER)

    return user_profile


def run_servicenow_iam_integration():
    user_profile = None
    params = demisto.params()
    api_version = params.get("api_version", "")
    base_url = urljoin(params["url"].strip("/"), "/api/now/")
    if api_version:
        base_url += api_version
    username = (params.get("credentials") or {}).get("identifier")
    password = (params.get("credentials") or {}).get("password")
    mapper_in = params.get("mapper_in")
    mapper_out = params.get("mapper_out")
    verify_certificate = not params.get("insecure", False)
    proxy = params.get("proxy", False)
    command = demisto.command()
    args = demisto.args()

    is_create_enabled = params.get("create_user_enabled")
    is_disable_enabled = params.get("disable_user_enabled")
    is_enable_enabled = params.get("enable_user_enabled")
    is_update_enabled = demisto.params().get("update_user_enabled")
    create_if_not_exists = demisto.params().get("create_if_not_exists")

    headers = {"Content-Type": "application/json", "Accept": "application/json"}

    ucp_username, ucp_password = get_ucp_basic_credentials()
    if ucp_username:
        username, password = ucp_username, ucp_password

    # No Basic auth without a username: under the standard connector BaseClient sets the
    # Bearer header, and an empty Basic auth tuple would overwrite it.
    auth = (username, password) if username else None
    client = Client(base_url=base_url, verify=verify_certificate, proxy=proxy, headers=headers, ok_codes=(200, 201), auth=auth)

    demisto.debug(f"Command being called is {command}")

    if command == "iam-get-user":
        user_profile = get_user_command(client, args, mapper_in, mapper_out)

    elif command == "iam-create-user":
        user_profile = create_user_command(client, args, mapper_out, is_create_enabled, is_update_enabled, is_enable_enabled)

    elif command == "iam-update-user":
        user_profile = update_user_command(
            client, args, mapper_out, is_update_enabled, is_enable_enabled, is_create_enabled, create_if_not_exists
        )

    elif command == "iam-disable-user":
        user_profile = disable_user_command(client, args, is_disable_enabled, mapper_out)

    if user_profile:
        return_results(user_profile)

    try:
        if command == "test-module":
            test_module(client)

        elif command == "get-mapping-fields":
            return_results(get_mapping_fields_command(client))

    except Exception as e:
        # For any other integration command exception, return an error
        return_error(f"Failed to execute {command} command. Error: {e!s}")


from IAMApiModule import *  # noqa E402
