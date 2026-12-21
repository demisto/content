import hashlib
import secrets
import string
from datetime import datetime, timedelta
from itertools import zip_longest
from urllib.parse import urlparse

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from CoreIRApiModule import *

FORWARD_USER_RUN_RBAC = False
TIME_FORMAT = "%Y-%m-%dT%H:%M:%S"
NONCE_LENGTH = 64
API_KEY_LENGTH = 128

INTEGRATION_CONTEXT_BRAND = "PaloAltoNetworksXDR"
XDR_INCIDENT_TYPE_NAME = "Cortex XDR Incident Schema"
INTEGRATION_NAME = "Cortex XDR - IR"
ALERTS_LIMIT_PER_INCIDENTS: int = -1
REMOVE_ALERTS_NULL_VALUES = "null_values"
FIELDS_TO_EXCLUDE = ["network_artifacts", "file_artifacts"]

XDR_INCIDENT_FIELDS = {
    "status": {
        "description": 'Current status of the incident: "new","under_'
        'investigation","resolved_known_issue",'
        '"resolved_duplicate","resolved_false_positive",'
        '"resolved_true_positive","resolved_security_testing","resolved_other"',
        "xsoar_field_name": "xdrstatusv2",
    },
    "assigned_user_mail": {"description": "Email address of the assigned user.", "xsoar_field_name": "xdrassigneduseremail"},
    "assigned_user_pretty_name": {
        "description": "Full name of the user assigned to the incident.",
        "xsoar_field_name": "xdrassigneduserprettyname",
    },
    "resolve_comment": {
        "description": "Comments entered by the user when the incident was resolved.",
        "xsoar_field_name": "xdrresolvecomment",
    },
    "manual_severity": {
        "description": "Incident severity assigned by the user. This does not affect the calculated severity low medium high",
        "xsoar_field_name": "severity",
    },
    "close_reason": {"description": "The close reason of the XSOAR incident", "xsoar_field_name": "closeReason"},
}

MIRROR_DIRECTION = {"None": None, "Incoming": "In", "Outgoing": "Out", "Both": "Both"}

XSOAR_TO_XDR = "XSOAR -> XDR"
XDR_TO_XSOAR = "XDR -> XSOAR"

XDR_OPEN_STATUS_TO_XSOAR = ["under_investigation", "new"]

BIOC_AND_CR_SEVERITY_MAPPING = {
    "info": "SEV_010_INFO",
    "low": "SEV_020_LOW",
    "medium": "SEV_030_MEDIUM",
    "high": "SEV_040_HIGH",
    "critical": "SEV_050_CRITICAL",
}

ISSUE_STATUSES_MAP = {"new": "New", "in_progress": "In Progress", "resolved": "Resolved"}

ISSUE_REASON_MAP = {
    "resolved_threat_handled": "resolved - threat handled",
    "resolved_known_issue": "resolved - known issue",
    "resolved_duplicate": "resolved - duplicate issue",
    "resolved_false_positive": "resolved - false positive",
    "resolved_other": "resolved - other",
    "resolved_true_positive": "resolved - true positive",
    "resolved_security_testing": "resolved - security testing",
}

INCIDENT_TO_CASE_FIELD_MAP = {
    "incident_id": "case_id",
    "incident_name": "case_name",
    "status": "status_progress",
    "incident_domain": "case_domain",
    "alert_count": "issue_count",
    "low_severity_alert_count": "low_severity_issue_count",
    "med_severity_alert_count": "med_severity_issue_count",
    "high_severity_alert_count": "high_severity_issue_count",
    "critical_severity_alert_count": "critical_severity_issue_count",
    "alert_categories": "issue_categories",
}


def convert_epoch_to_milli(timestamp):
    if timestamp is None:
        return None
    if 9 < len(str(timestamp)) < 13:
        timestamp = int(timestamp) * 1000
    return int(timestamp)


def convert_datetime_to_epoch(the_time: (int | datetime) = 0):
    if the_time is None:
        return None
    try:
        if isinstance(the_time, datetime):
            return int(the_time.strftime("%s"))
    except Exception as err:
        demisto.debug(err)
        return 0


def convert_datetime_to_epoch_millis(the_time: (int | datetime) = 0):
    return convert_epoch_to_milli(convert_datetime_to_epoch(the_time=the_time))


def generate_current_epoch_utc():
    return convert_datetime_to_epoch_millis(datetime.now(timezone.utc))


def generate_key():
    return "".join([secrets.choice(string.ascii_letters + string.digits) for _ in range(API_KEY_LENGTH)])


def create_auth(api_key):
    nonce = "".join([secrets.choice(string.ascii_letters + string.digits) for _ in range(NONCE_LENGTH)])
    timestamp = str(generate_current_epoch_utc())  # Get epoch time utc millis
    hash_ = hashlib.sha256()
    hash_.update((api_key + nonce + timestamp).encode("utf-8"))
    return nonce, timestamp, hash_.hexdigest()


def clear_trailing_whitespace(res):
    index = 0
    while index < len(res):
        for key, value in res[index].items():
            if isinstance(value, str):
                res[index][key] = value.rstrip()
        index += 1
    return res


def replace_dots_in_keys(data: Any) -> Any:
    """
    Recursively replaces dots with underscores in dictionary keys.

    Args:
        data (Any): The input data structure (dictionary, list, or primitive) to process.

    Returns:
        Any: The data structure with all dictionary keys having dots replaced by underscores.
    """
    if isinstance(data, dict):
        return {k.replace(".", "_"): replace_dots_in_keys(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [replace_dots_in_keys(i) for i in data]
    return data


def filter_and_save_unseen_incident(incidents: List, limit: int, number_of_already_filtered_incidents: int) -> List:
    """
    Filters incidents that were seen already and saves the unseen incidents to LastRun object.
    :param incidents: List of incident - must be list
    :param limit: the maximum number of incident per fetch
    :param number_of_already_filtered_incidents: number of incidents that were fetched already
    :return: the filtered incidents.
    """
    last_run_obj = demisto.getLastRun()
    fetched_starred_incidents = last_run_obj.pop("fetched_starred_incidents", {})
    filtered_incidents = []
    for incident in incidents:
        incident_id = incident.get("incident_id")
        if incident_id in fetched_starred_incidents:
            demisto.debug(f"incident (ID {incident_id}) was already fetched in the past.")
            continue
        fetched_starred_incidents[incident_id] = True
        filtered_incidents.append(incident)
        number_of_already_filtered_incidents += 1
        if number_of_already_filtered_incidents >= limit:
            break

    last_run_obj["fetched_starred_incidents"] = fetched_starred_incidents
    demisto.setLastRun(last_run_obj)
    return filtered_incidents


def get_xsoar_close_reasons():
    """
    Get the default XSOAR close-reasons in addition to custom close-reasons from server configuration.
    """
    default_xsoar_close_reasons = list(XSOAR_RESOLVED_STATUS_TO_XDR.keys())
    custom_close_reasons: List[str] = []
    try:
        server_config = get_server_config()
        demisto.debug(f"get_xsoar_close_reasons server-config: {server_config!s}")
        if server_config:
            custom_close_reasons = argToList(server_config.get("incident.closereasons", ""))
    except Exception as e:
        demisto.error(f"Could not get server configuration: {e}")
    return default_xsoar_close_reasons + custom_close_reasons


def validate_custom_close_reasons_mapping(mapping: str, direction: str):
    """Check validity of provided custom close-reason mappings."""

    xdr_statuses = [status.replace("resolved_", "").replace("_", " ").title() for status in XDR_RESOLVED_STATUS_TO_XSOAR]
    xsoar_statuses = get_xsoar_close_reasons()

    exception_message = (
        'Improper custom mapping ({direction}) provided: "{key_or_value}" is not a valid Cortex '
        "{xsoar_or_xdr} close-reason. Valid Cortex {xsoar_or_xdr} close-reasons are: {statuses}"
    )

    def to_xdr_status(status):
        return "resolved_" + "_".join(status.lower().split(" "))

    custom_mapping = comma_separated_mapping_to_dict(mapping)

    valid_key = valid_value = True  # If no mapping was provided.

    for key, value in custom_mapping.items():
        if direction == XSOAR_TO_XDR:
            xdr_close_reason = to_xdr_status(value)
            valid_key = key in xsoar_statuses
            valid_value = xdr_close_reason in XDR_RESOLVED_STATUS_TO_XSOAR
        elif direction == XDR_TO_XSOAR:
            xdr_close_reason = to_xdr_status(key)
            valid_key = xdr_close_reason in XDR_RESOLVED_STATUS_TO_XSOAR
            valid_value = value in xsoar_statuses

        if not valid_key:
            raise DemistoException(
                exception_message.format(
                    direction=direction,
                    key_or_value=key,
                    xsoar_or_xdr="XSOAR" if direction == XSOAR_TO_XDR else "XDR",
                    statuses=xsoar_statuses if direction == XSOAR_TO_XDR else xdr_statuses,
                )
            )
        elif not valid_value:
            raise DemistoException(
                exception_message.format(
                    direction=direction,
                    key_or_value=value,
                    xsoar_or_xdr="XDR" if direction == XSOAR_TO_XDR else "XSOAR",
                    statuses=xdr_statuses if direction == XSOAR_TO_XDR else xsoar_statuses,
                )
            )


def handle_excluded_data_from_alerts_param(excluded_alert_fields: list = []) -> tuple[list, bool]:
    """handles the excluded_alert_fields parameter

    Args:
        excluded_alert_fields (list, optional): the fields from alerts to exclude. Defaults to [].

    Returns:
        (list, bool): (Which fields of alerts should be excluded from the response,
        and whether null values should be excluded from the response)
    """
    remove_nulls_from_alerts = REMOVE_ALERTS_NULL_VALUES in excluded_alert_fields
    demisto.debug(f"handle_excluded_data_from_alerts_param {remove_nulls_from_alerts=}, {excluded_alert_fields=}")
    formatted_excluded_data = [field for field in excluded_alert_fields if field != REMOVE_ALERTS_NULL_VALUES]
    return formatted_excluded_data, remove_nulls_from_alerts


def normalize_url_host(url: str) -> str:
    """
    Normalizes a URL down to a comparable host, stripping the scheme, port, path,
    and common API-host prefixes (e.g. 'api-' / 'api.') used to distinguish a tenant's
    API endpoint from its UI endpoint.

    Args:
        url (str): The URL to normalize.

    Returns:
        str: The normalized hostname, or an empty string if the input is empty or has no host.
    """
    if not url:
        return ""
    url = url.strip()
    # urlparse() requires a scheme (or a leading '//') to correctly identify the netloc/hostname,
    # otherwise a schemeless input like 'host:port' is misparsed (e.g. 'host' is read as the scheme).
    if "://" not in url:
        url = f"//{url}"
    host = urlparse(url).hostname or ""
    for api_prefix in ("api-", "api."):
        if host.startswith(api_prefix):
            host = host[len(api_prefix) :]
            break
    return host


def check_self_pointing_url(configured_url: str, local_server_url: str) -> None:
    """
    Verifies that the Cortex XDR server URL configured for this integration instance does not
    point back to the local tenant it is running on. Pointing the integration at itself can
    lead to recursive fetch/mirror loops and other undefined behavior.

    This check is only relevant on the Cortex Platform, where this integration is used to connect
    to a *different* Cortex XDR/XSIAM tenant, and same-tenant actions are available via the
    built-in Cortex Platform commands instead. It is not relevant for Cortex XSOAR customers,
    who commonly connect their XSOAR tenant to their own (single) Cortex XDR tenant.

    Args:
        configured_url (str): The 'url' parameter configured on the integration instance.
        local_server_url (str): The local tenant's own server URL, as reported by the platform.

    Raises:
        DemistoException: If running on the Cortex Platform and the configured URL and the local
            server URL resolve to the same host.
    """
    if not is_platform():
        return
    normalized_configured = normalize_url_host(configured_url)
    normalized_local = normalize_url_host(local_server_url)
    if not normalized_configured or not normalized_local:
        return
    if normalized_configured == normalized_local:
        raise DemistoException(
            "The configured Cortex XDR server URL points to the tenant this integration instance is running on. "
            "Configure this integration with the URL of a different Cortex XDR/XSIAM tenant. "
            "For same-tenant actions, use the built-in Cortex Platform commands instead."
        )


class Client(CoreClient):
    def __init__(self, base_url, proxy, verify, timeout, params=None):
        if not params:
            params = {}
        self._params = params
        check_self_pointing_url(params.get("url") or "", demisto.demistoUrls().get("server") or "")
        super().__init__(base_url=base_url, proxy=proxy, verify=verify, headers=self.headers, timeout=timeout)

    @property
    def headers(self):
        return get_headers(self._params)

    def test_module(self, first_fetch_time):
        """
        Performs basic get request to get item samples
        """
        last_one_day, _ = parse_date_range(first_fetch_time, TIME_FORMAT)
        try:
            self.get_incidents(lte_creation_time=last_one_day, limit=1)
        except Exception as err:
            if "API request Unauthorized" in str(err):
                # this error is received from the XDR server when the client clock is not in sync to the server
                raise DemistoException(f"{err!s} please validate that your both XSOAR and XDR server clocks are in sync")
            else:
                raise

        # XSOAR -> XDR
        validate_custom_close_reasons_mapping(
            mapping=self._params.get("custom_xsoar_to_xdr_close_reason_mapping"), direction=XSOAR_TO_XDR
        )

        # XDR -> XSOAR
        validate_custom_close_reasons_mapping(
            mapping=self._params.get("custom_xdr_to_xsoar_close_reason_mapping"), direction=XDR_TO_XSOAR
        )

    def handle_fetch_starred_incidents(self, limit: int, page_number: int, request_data: dict) -> List:
        """
        handles pagination and filter of starred incidents that were fetched.
        :param limit: the maximum number of incident per fetch
        :param page_number: page number
        :param request_data: the api call request data
        :return: the filtered starred incidents.
        """
        res = self._http_request(
            method="POST",
            url_suffix="/incidents/get_incidents/",
            json_data={"request_data": request_data},
            headers=self.headers,
            timeout=self.timeout,
        )
        raw_incidents = res.get("reply", {}).get("incidents", [])

        # we want to avoid duplications of starred incidents in the fetch-incident command (we fetch all incidents
        # in the fetch window).
        filtered_incidents = filter_and_save_unseen_incident(raw_incidents, limit, 0)

        # we want to support pagination on starred incidents.
        while len(filtered_incidents) < limit:
            page_number += 1
            search_from = page_number * limit
            search_to = search_from + limit
            request_data["search_from"] = search_from
            request_data["search_to"] = search_to

            res = self._http_request(
                method="POST",
                url_suffix="/incidents/get_incidents/",
                json_data={"request_data": request_data},
                headers=self.headers,
                timeout=self.timeout,
            )
            raw_incidents = res.get("reply", {}).get("incidents", [])
            if not raw_incidents:
                break
            filtered_incidents += filter_and_save_unseen_incident(raw_incidents, limit, len(filtered_incidents))

        return filtered_incidents

    def update_incident(
        self,
        incident_id,
        status=None,
        assigned_user_mail=None,
        severity=None,
        resolve_comment=None,
        unassign_user=None,
        add_comment=None,
    ):
        update_data: dict[str, Any] = {}

        if unassign_user and assigned_user_mail:
            raise ValueError("Can't provide both assignee_email/assignee_name and unassign_user")
        if unassign_user:
            update_data["assigned_user_mail"] = "none"

        if assigned_user_mail:
            update_data["assigned_user_mail"] = assigned_user_mail

        if status:
            update_data["status"] = status

        if severity:
            update_data["manual_severity"] = severity

        if resolve_comment:
            update_data["resolve_comment"] = resolve_comment

        if add_comment:
            update_data["comment"] = {"comment_action": "add", "value": add_comment}

        request_data = {
            "incident_id": incident_id,
            "update_data": update_data,
        }

        self._http_request(
            method="POST",
            url_suffix="/incidents/update_incident/",
            json_data={"request_data": request_data},
            headers=self.headers,
            timeout=self.timeout,
        )

    def get_incident_extra_data(
        self,
        incident_id,
        alerts_limit=1000,
        exclude_artifacts: bool = False,
        excluded_alert_fields: List = [],
        remove_nulls_from_alerts: bool = False,
    ):
        """
        Returns incident by id

        :param incident_id: The id of incident
        :param alerts_limit: Maximum number alerts to get
        :return:
        """
        request_data = {"incident_id": incident_id, "alerts_limit": alerts_limit, "full_alert_fields": True}
        if excluded_alert_fields:
            request_data["alert_fields_to_exclude"] = excluded_alert_fields
        if remove_nulls_from_alerts:
            request_data["drop_nulls"] = True

        reply = self._http_request(
            method="POST",
            url_suffix="/incidents/get_incident_extra_data/",
            json_data={"request_data": request_data},
            headers=self.headers,
            timeout=self.timeout,
        )

        incident = reply.get("reply")

        set_sorted_paths_and_names(incident)
        # workaround for excluding fields which is not supported with the get_incident_extra_data endpoint
        if exclude_artifacts:
            for field in FIELDS_TO_EXCLUDE:
                incident.pop(field, None)
        return incident

    def save_modified_incidents_to_integration_context(self):
        last_modified_incidents = self.get_incidents(limit=100, sort_by_modification_time="desc")
        modified_incidents_context = {}
        for incident in last_modified_incidents:
            incident_id = incident.get("incident_id")
            modified_incidents_context[incident_id] = incident.get("modification_time")

        set_integration_context({"modified_incidents": modified_incidents_context})

    def get_contributing_event_by_alert_id(self, alert_id: int) -> dict:
        request_data = {
            "request_data": {
                "alert_id": alert_id,
            }
        }

        reply = self._http_request(
            method="POST",
            url_suffix="/alerts/get_correlation_alert_data/",
            json_data=request_data,
            headers=self.headers,
            timeout=self.timeout,
        )

        return reply.get("reply", {})

    def replace_featured_field(self, field_type: str, fields: list[dict]) -> dict:
        request_data = {"request_data": {"fields": fields}}

        reply = self._http_request(
            method="POST",
            url_suffix=f"/featured_fields/replace_{field_type}",
            json_data=request_data,
            timeout=self.timeout,
            headers=self.headers,
            raise_on_status=True,
        )

        return reply.get("reply")

    def get_api_keys(self, request_data: dict):
        """
        Gets a list of existing API keys.
        Args:
            request_data (dict): The request data
        Returns:
            list: A list of API keys.
        """
        res = self._http_request(
            method="POST",
            url_suffix="/api_keys/get_api_keys/",
            json_data={"request_data": request_data},
            headers=self.headers,
            timeout=self.timeout,
        )
        return res.get("reply", {}).get("DATA", [])

    def delete_api_keys(self, request_data: dict):
        """
        Deletes the specified API keys.
        Args:
            request_data (dict): List of API key IDs to delete.
        Returns:
            dict: The API response.
        """
        return self._http_request(
            method="POST",
            url_suffix="/api_keys/delete/",
            json_data={"request_data": request_data},
            headers=self.headers,
            timeout=self.timeout,
        )

    def get_tenant_info(self):
        reply = self._http_request(
            method="POST",
            url_suffix="/system/get_tenant_info/",
            json_data={"request_data": {}},
            headers=self.headers,
            timeout=self.timeout,
        )
        return reply.get("reply", {})

    def get_multiple_incidents_extra_data(
        self,
        exclude_artifacts,
        incident_id_list=[],
        gte_creation_time_milliseconds=0,
        lte_creation_time_milliseconds=0,
        statuses=[],
        alert_sources: Optional[List[str]] = None,
        starred=None,
        starred_incidents_fetch_window=None,
        page_number=0,
        limit=100,
        search_from=0,
        sort_field=None,
        sort_order=None,
        excluded_alert_fields=[],
        remove_nulls_from_alerts=False,
    ):
        """
        Returns incident by id
        :param incident_id_list: The list ids of incidents
        :param lte_creation_time_milliseconds: Filters incidents created before this timestamp (in milliseconds).
        :param search_from: The starting offset for pagination (maps to the search_from field).
        :param sort_field: The field by which to sort the results (creation_time, modification_time, incident_id).
        :param sort_order: The sort order (asc/desc).
        :return:
        Maximum number alerts to get in Maximum number alerts to get in "get_multiple_incidents_extra_data" is 50, not sorted
        """
        global ALERTS_LIMIT_PER_INCIDENTS
        request_data = {
            "search_to": limit,
            "sort": {
                "field": sort_field or "creation_time",
                "keyword": sort_order or "asc",
            },
            "full_alert_fields": True,
        }
        if search_from is not None:
            request_data["search_from"] = search_from
        filters: list[dict] = []
        if incident_id_list:
            incident_id_list = argToList(incident_id_list, transform=str)
            filters.append({"field": "incident_id_list", "operator": "in", "value": incident_id_list})
        if statuses:
            filters.append({"field": "status", "operator": "in", "value": statuses})
        if alert_sources:
            filters.append({"field": "alert_sources", "operator": "in", "value": alert_sources})
        if lte_creation_time_milliseconds:
            filters.append({"field": "creation_time", "operator": "lte", "value": lte_creation_time_milliseconds})
        demisto.debug(f"{excluded_alert_fields=}, {remove_nulls_from_alerts=}, {exclude_artifacts=}")
        if exclude_artifacts:
            request_data["fields_to_exclude"] = FIELDS_TO_EXCLUDE
        if excluded_alert_fields:
            request_data["alert_fields_to_exclude"] = excluded_alert_fields
        if remove_nulls_from_alerts:
            request_data["drop_nulls"] = True

        if starred and starred_incidents_fetch_window:
            filters.append({"field": "starred", "operator": "eq", "value": True})
            filters.append({"field": "creation_time", "operator": "gte", "value": starred_incidents_fetch_window})
            if demisto.command() == "fetch-incidents":
                if len(filters) > 0:
                    request_data["filters"] = filters
                incidents = self.handle_fetch_starred_incidents(limit, page_number, request_data)
                return incidents
        elif gte_creation_time_milliseconds:
            filters.append({"field": "creation_time", "operator": "gte", "value": gte_creation_time_milliseconds})
        if len(filters) > 0:
            request_data["filters"] = filters

        demisto.debug(f"before fetch: {request_data=}")
        res = self._http_request(
            method="POST",
            url_suffix="/incidents/get_multiple_incidents_extra_data/",
            json_data={"request_data": request_data},
            headers=self.headers,
            timeout=self.timeout,
        )

        reply = res.get("reply", {})
        set_sorted_paths_and_names(reply)
        if ALERTS_LIMIT_PER_INCIDENTS < 0:
            ALERTS_LIMIT_PER_INCIDENTS = arg_to_number(reply.get("alerts_limit_per_incident")) or 50
            demisto.debug(f"Setting alerts limit per incident to {ALERTS_LIMIT_PER_INCIDENTS}")

        # pop the incidents and then log the reply data so as not to overload the logs
        incidents = reply.pop("incidents", []) if isinstance(reply, dict) else reply  # type: ignore
        demisto.debug(f"reply data: {reply}")
        demisto.debug(f'Incidents fetched: {[i.get("incident", i).get("incident_id") for i in incidents]}')
        return incidents

    def update_alerts_in_xdr_request(self, alerts_ids, severity, status, comment) -> List[Any]:
        request_data = {
            "request_data": {
                "alert_id_list": alerts_ids,
            }
        }
        update_data = assign_params(severity=severity, status=status, comment=comment)
        request_data["request_data"]["update_data"] = update_data
        response = self._http_request(
            method="POST",
            url_suffix="/alerts/update_alerts",
            json_data=request_data,
            headers=self.headers,
            timeout=self.timeout,
        )
        if "reply" not in response or "alerts_ids" not in response["reply"]:
            raise DemistoException(f"Parse Error. Response not in format, can't find reply key. The response {response}.")
        return response["reply"]["alerts_ids"]

    def get_biocs(self, request_data: dict):
        reply = self._http_request(
            method="POST",
            url_suffix="/bioc/get",
            json_data=request_data,
        )
        return reply

    def insert_or_update_biocs(self, request_data):
        reply = self._http_request(
            method="POST",
            url_suffix="/bioc/insert",
            json_data=request_data,
        )
        return reply

    def delete_biocs(self, request_data: dict):
        reply = self._http_request(
            method="POST",
            url_suffix="/bioc/delete",
            json_data=request_data,
        )
        return reply

    def get_correlation_rules(self, request_data: dict):
        reply = self._http_request(
            method="POST",
            url_suffix="/correlations/get",
            json_data=request_data,
        )
        return reply

    def create_or_update_correlation_rules(self, request_data: dict):
        reply = self._http_request(
            method="POST",
            url_suffix="/correlations/insert",
            json_data=request_data,
        )
        return reply

    def delete_correlation_rules(self, request_data: dict):
        reply = self._http_request(
            method="POST",
            url_suffix="/correlations/delete",
            json_data=request_data,
        )
        return reply

    def get_asset(self, asset_id: str):
        try:
            res = self._http_request(
                method="GET",
                url_suffix=f"/assets/{asset_id}",
            )
            return res.get("reply", {}).get("data", [])
        except DemistoException as e:
            raise DemistoException(f"Error for asset with ID {asset_id}: {e.message}")

    def list_assets(self, request_data: dict):
        res = self._http_request(
            method="POST",
            url_suffix="/assets",
            json_data=request_data,
        )
        return res.get("reply", {}).get("data", [])

    def get_asset_schema(self):
        res = self._http_request(
            method="GET",
            url_suffix="/assets/schema",
        )
        return res.get("reply", {}).get("data", [])

    def get_asset_schema_field_options(self, field_name: str):
        res = self._http_request(
            method="GET",
            url_suffix=f"/assets/enum/{field_name}",
        )
        return res.get("reply", {}).get("data", [])

    def create_asset_group(self, request_data: dict):
        res = self._http_request(
            method="POST",
            url_suffix="/asset-groups/create",
            json_data=request_data,
        )
        return res.get("reply", {})

    def delete_asset_group(self, group_id: str):
        self._http_request(
            method="POST",
            url_suffix=f"/asset-groups/delete/{group_id}",
        )

    def list_asset_groups(self, request_data: dict):
        res = self._http_request(
            method="POST",
            url_suffix="/asset-groups",
            json_data=request_data,
        )
        return res.get("reply", {}).get("data", [])

    def update_asset_group(self, group_id: str, request_data: dict):
        self._http_request(
            method="POST",
            url_suffix=f"/asset-groups/update/{group_id}",
            json_data=request_data,
        )

    def get_vulnerability_details(self, vulnerability_id: str):
        """
        Gets vulnerability details by ID.
        API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Vulnerabilities
        """
        res = self._http_request(
            method="GET",
            url_suffix="../uvem/v1/vulnerabilities",  # we want to remove the v1 from the endpoint so we use ..
            params={"vulnerabilityId": vulnerability_id},
        )
        return res

    def run_healthcheck(self):
        """
        Runs a system health check.
        API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/System-Health-Check
        """
        res = self._http_request(
            method="GET",
            url_suffix="/healthcheck",
        )
        return res

    def get_triage_presets(self):
        """
        Gets triage presets.
        API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Get-triage-presets
        """
        res = self._http_request(
            method="POST",
            url_suffix="/get_triage_presets",
            json_data={"request_data": {}},  # required to be empty
        )
        return res.get("reply", {}).get("triage_presets", [])

    def triage_endpoint(self, request_data: dict):
        """
        Initiates forensics triage on endpoints.
        API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Initiate-Forensics-Triage
        """
        res = self._http_request(
            method="POST",
            url_suffix="/triage_endpoint",
            json_data=request_data,
        )
        return res.get("reply", {})

    def create_automation_script(self, files: dict):
        """
        Creates or updates an automation script by uploading a file.
        API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Insert-or-update-a-script

        Args:
            files (dict): A dictionary containing the file to upload, e.g. {'file': (filename, file_content)}.

        Returns:
            dict: The API response.
        """
        res = self._http_request(
            method="POST",
            url_suffix="/scripts/insert",
            files=files,
        )
        return res

    def get_automation_script(self, request_data: dict) -> bytes:
        """
        Gets an automation script.
        API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Get-a-script

        Args:
            request_data (dict): The request data containing the filter to identify the script.

        Returns:
            bytes: The script file content.
        """
        return self._http_request(method="POST", url_suffix="/scripts/get", json_data=request_data, resp_type="content")

    def delete_automation_script(self, request_data: dict):
        """
        Deletes an automation script.
        API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Delete-API-keys

        Args:
            request_data (dict): The request data containing the filter to identify the script to delete.
        """
        self._http_request(
            method="POST",
            url_suffix="/scripts/delete",
            json_data=request_data,
        )

    def create_automation_playbook(self, files: dict):
        """
        Creates or updates an automation playbook by uploading a file.
        API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Insert-or-update-playbooks

        Args:
            files (dict): A dictionary containing the file to upload, e.g. {'file': (filename, file_content)}.

        Returns:
            dict: The API response.
        """
        return self._http_request(
            method="POST",
            url_suffix="/playbooks/insert",
            files=files,
        )

    def get_automation_playbook(self, request_data: dict) -> bytes:
        """
        Gets an automation playbook.
        API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Get-a-playbook

        Args:
            request_data (dict): The request data containing the filter to identify the playbook.

        Returns:
            bytes: The playbook file content.
        """
        return self._http_request(
            method="POST",
            url_suffix="/playbooks/get",
            json_data=request_data,
            resp_type="content",
        )

    def delete_automation_playbook(self, request_data: dict):
        """
        Deletes an automation playbook.
        API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Delete-a-playbook

        Args:
            request_data (dict): The request data containing the filter to identify the playbook to delete.
        """
        self._http_request(
            method="POST",
            url_suffix="/playbooks/delete",
            json_data=request_data,
        )

    def search_cases(self, request_data: dict):
        res = self._http_request(
            method="POST",
            url_suffix="/case/search",
            json_data=request_data,
        )
        return res.get("reply", {}).get("DATA", [])

    def update_case(self, case_id: str, request_data: dict):
        return self._http_request(
            method="POST", url_suffix=f"/case/update/{case_id}", json_data=request_data, resp_type="response"
        )

    def get_case_artifacts(self, case_id: str):
        res = self._http_request(
            method="GET",
            url_suffix=f"/case/artifacts/{case_id}",
        )
        return res

    def list_issues(self, request_data: dict) -> list:
        res = self._http_request(
            method="POST",
            url_suffix="/issue/search",
            json_data=request_data,
        )
        return res.get("reply", {}).get("DATA", [])

    def create_issue(self, request_data: dict) -> dict:
        res = self._http_request(
            method="POST",
            url_suffix="/issue",
            json_data=request_data,
        )
        return res.get("reply", {})

    def update_issue(self, issue_id: str, request_data: dict) -> None:
        self._http_request(method="POST", url_suffix=f"/issue/{issue_id}", json_data=request_data, resp_type="response")


def extract_paths_and_names(paths: list) -> tuple:
    """
    Takes the output of map_file_path_to_file_name and returns two lists.

    :param file_mapping: Dictionary mapping file names to file paths
    :return: Tuple containing (list of file paths, list of file names)
    """
    from pathlib import PureWindowsPath, PurePosixPath

    if not paths:
        return [], []

    file_mapping = {p: (PureWindowsPath(p).name if "\\" in p else PurePosixPath(p).name) for p in paths}

    file_paths = list(file_mapping.keys())
    file_names = list(file_mapping.values())

    return file_paths, file_names


def set_sorted_paths_and_names(reply: dict):
    """
    Processes file paths in alerts data and sorts them with corresponding file names.

    Handles two different response formats:
    - Single incident response from incidents/get_incident_extra_data endpoint
    - Multiple incidents response from incidents/get_multiple_incidents_extra_data endpoint

    For each alert found, extracts file paths and updates the alert data with sorted
    file paths and corresponding file names.

    :param reply: Response dictionary containing either single incident or multiple incidents data
    :return: None (modifies the reply dictionary in-place)
    """
    alerts_data = reply.get("alerts", {}).get("data", [])
    if alerts_data:
        update_alerts_file_data(alerts_data)

    else:
        incidents = reply.get("incidents", [])

        for incident in incidents:
            alerts_data = incident.get("alerts", {}).get("data", [])
            update_alerts_file_data(alerts_data)


def update_alerts_file_data(alerts_data):
    """
    Updates alert data with sorted file paths and corresponding file names.

    Iterates through alert data and processes file paths for each alert, replacing
    the original file paths with sorted paths and adding corresponding file names.

    :param alerts_data: List of alert dictionaries containing file path data
    :return: None (modifies the alerts_data list in-place)
    """
    for alert in alerts_data:
        alert_paths = alert.get("action_file_path", [])
        paths, names = extract_paths_and_names(alert_paths)
        alert["action_file_path"] = paths
        alert["action_file_name"] = names


def get_headers(params: dict) -> dict:
    api_key = params.get("apikey_creds", {}).get("password", "") or params.get("apikey", "")
    api_key_id = params.get("apikey_id_creds", {}).get("password", "") or params.get("apikey_id")
    nonce: str = "".join([secrets.choice(string.ascii_letters + string.digits) for _ in range(64)])
    timestamp: str = str(int(datetime.now(timezone.utc).timestamp()) * 1000)
    auth_key = f"{api_key}{nonce}{timestamp}"
    auth_key = auth_key.encode("utf-8")
    api_key_hash: str = hashlib.sha256(auth_key).hexdigest()

    if argToBoolean(params.get("prevent_only", False)):
        api_key_hash = api_key

    headers: dict = {
        "x-xdr-timestamp": timestamp,
        "x-xdr-nonce": nonce,
        "x-xdr-auth-id": str(api_key_id),
        "Authorization": api_key_hash,
    }

    return headers


def get_tenant_info_command(client: Client):
    tenant_info = client.get_tenant_info()
    readable_output = tableToMarkdown(
        "Tenant Information", tenant_info, headerTransform=pascalToSpace, removeNull=True, is_auto_json_transform=True
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.TenantInformation",
        outputs=tenant_info,
        raw_response=tenant_info,
    )


def update_incident_command(client, args):
    incident_id = args.get("incident_id")
    assigned_user_mail = args.get("assigned_user_mail")
    status = args.get("status")
    demisto.debug(f"this_is_the_status {status}")
    severity = args.get("manual_severity")
    unassign_user = args.get("unassign_user") == "true"
    resolve_comment = args.get("resolve_comment")
    add_comment = args.get("add_comment")
    resolve_alerts = argToBoolean(args.get("resolve_alerts", False))

    client.update_incident(
        incident_id=incident_id,
        assigned_user_mail=assigned_user_mail,
        unassign_user=unassign_user,
        status=status,
        severity=severity,
        resolve_comment=resolve_comment,
        add_comment=add_comment,
    )
    is_closed = resolve_comment or (status and argToList(status, "_")[0] == "RESOLVED")
    if resolve_alerts and is_closed:
        args["status"] = args["status"].lower()
        update_related_alerts(client, args)

    return f"Incident {incident_id} has been updated", None, None


def check_if_incident_was_modified_in_xdr(incident_id, last_mirrored_in_time_timestamp, last_modified_incidents_dict):
    if incident_id in last_modified_incidents_dict:  # search the incident in the dict of modified incidents
        incident_modification_time_in_xdr = int(str(last_modified_incidents_dict[incident_id]))

        demisto.debug(
            f"XDR incident {incident_id}\n"
            f"modified time:         {incident_modification_time_in_xdr}\n"
            f"last mirrored in time: {last_mirrored_in_time_timestamp}"
        )

        if incident_modification_time_in_xdr > last_mirrored_in_time_timestamp:  # need to update this incident
            demisto.info(f"Incident '{incident_id}' was modified. performing extra-data request.")
            return True
        # the incident was not modified
    return False


def get_last_mirrored_in_time(args):
    demisto_incidents = demisto.get_incidents()  # type: ignore

    if demisto_incidents:  # handling 5.5 version
        demisto_incident = demisto_incidents[0]
        last_mirrored_in_time = demisto_incident.get("CustomFields", {}).get("lastmirroredintime")
        if not last_mirrored_in_time:  # this is an old incident, update anyway
            return 0
        last_mirrored_in_timestamp = arg_to_timestamp(last_mirrored_in_time, "last_mirrored_in_time")

    else:  # handling 6.0 version
        last_mirrored_in_time = arg_to_timestamp(args.get("last_update"), "last_update")
        last_mirrored_in_timestamp = last_mirrored_in_time - (120 * 1000)

    return last_mirrored_in_timestamp


def sort_incident_data(raw_incident):
    """
    Sorts and processes the raw incident data into a cleaned incident dict.

    Parameters:
    -  raw_incident (dict): The raw incident data as provided by the API.

    Returns:
    - dict: A dictionary containing the processed incident data with:
            - organized alerts.
            - file artifact
            - network artifacts.
    """
    incident = raw_incident.get("incident", {})
    raw_alerts = raw_incident.get("alerts", {}).get("data", [])
    file_artifacts = raw_incident.get("file_artifacts", {}).get("data", [])
    network_artifacts = raw_incident.get("network_artifacts", {}).get("data", [])
    context_alerts = clear_trailing_whitespace(raw_alerts)
    if context_alerts:
        for alert in context_alerts:
            alert["host_ip_list"] = alert.get("host_ip").split(",") if alert.get("host_ip") else []
    incident.update({"alerts": context_alerts, "file_artifacts": file_artifacts, "network_artifacts": network_artifacts})
    return incident


def get_incident_extra_data_command(client, args):
    global ALERTS_LIMIT_PER_INCIDENTS
    incident_id = args.get("incident_id")
    alerts_limit = int(args.get("alerts_limit", 1000))
    exclude_artifacts = argToBoolean(args.get("excluding_artifacts", "False"))
    alert_fields_to_exclude = args.get("alert_fields_to_exclude", [])
    drop_nulls = args.get("drop_nulls", False)
    demisto.debug(f"{exclude_artifacts=} , {alert_fields_to_exclude=}, {drop_nulls=}")
    return_only_updated_incident = argToBoolean(args.get("return_only_updated_incident", "False"))
    if return_only_updated_incident:
        last_mirrored_in_time = get_last_mirrored_in_time(args)
        last_modified_incidents_dict = get_integration_context().get("modified_incidents", {})

        if check_if_incident_was_modified_in_xdr(incident_id, last_mirrored_in_time, last_modified_incidents_dict):
            pass  # the incident was modified. continue to perform extra-data request

        else:  # the incident was not modified
            return "The incident was not modified in XDR since the last mirror in.", {}, {}
    raw_incident = client.get_multiple_incidents_extra_data(
        incident_id_list=[incident_id],
        exclude_artifacts=exclude_artifacts,
        excluded_alert_fields=alert_fields_to_exclude,
        remove_nulls_from_alerts=drop_nulls,
    )

    if not raw_incident:
        raise DemistoException(f"Incident {incident_id} is not found")
    if isinstance(raw_incident, list):
        raw_incident = raw_incident[0]
    if raw_incident.get("incident", {}).get("alert_count") > ALERTS_LIMIT_PER_INCIDENTS:
        demisto.debug(f'for incident:{incident_id} using the old call since "\
            "alert_count:{raw_incident.get("incident", {}).get("alert_count")} >" \
            "limit:{ALERTS_LIMIT_PER_INCIDENTS}')
        raw_incident = client.get_incident_extra_data(
            incident_id,
            alerts_limit,
            exclude_artifacts=exclude_artifacts,
            excluded_alert_fields=alert_fields_to_exclude,
            remove_nulls_from_alerts=drop_nulls,
        )
    readable_output = [tableToMarkdown(f"Incident {incident_id}", raw_incident.get("incident"), removeNull=True)]

    incident = sort_incident_data(raw_incident)

    if incident_alerts := incident.get("alerts"):
        readable_output.append(
            tableToMarkdown(
                "Alerts", incident_alerts, headers=[key for key in incident_alerts[0] if key != "host_ip"], removeNull=True
            )
        )
    readable_output.append(tableToMarkdown("Network Artifacts", incident.get("network_artifacts"), removeNull=True))
    readable_output.append(tableToMarkdown("File Artifacts", incident.get("file_artifacts"), removeNull=True))

    account_context_output = assign_params(Username=incident.get("users", ""))
    endpoint_context_output = []

    for alert in incident.get("alerts") or []:
        alert_context = {}
        if hostname := alert.get("host_name"):
            alert_context["Hostname"] = hostname
        if endpoint_id := alert.get("endpoint_id"):
            alert_context["ID"] = endpoint_id
        if alert_context:
            endpoint_context_output.append(alert_context)
    context_output = {f"{INTEGRATION_CONTEXT_BRAND}.Incident(val.incident_id==obj.incident_id)": incident}
    if account_context_output:
        context_output["Account(val.Username==obj.Username)"] = account_context_output
    if endpoint_context_output:
        context_output["Endpoint(val.Hostname==obj.Hostname)"] = endpoint_context_output
    file_context, process_context, domain_context, ip_context = get_indicators_context(incident)
    if file_context:
        context_output[Common.File.CONTEXT_PATH] = file_context
    if domain_context:
        context_output[Common.Domain.CONTEXT_PATH] = domain_context
    if ip_context:
        context_output[Common.IP.CONTEXT_PATH] = ip_context
    if process_context:
        context_output["Process(val.Name && val.Name == obj.Name)"] = process_context

    return ("\n".join(readable_output), context_output, raw_incident)


def create_parsed_alert(
    product, vendor, local_ip, local_port, remote_ip, remote_port, event_timestamp, severity, alert_name, alert_description
):
    alert = {
        "product": product,
        "vendor": vendor,
        "local_ip": local_ip,
        "local_port": local_port,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "event_timestamp": event_timestamp,
        "severity": severity,
        "alert_name": alert_name,
        "alert_description": alert_description,
    }

    return alert


def insert_parsed_alert_command(client, args):
    product = args.get("product")
    vendor = args.get("vendor")
    local_ip = args.get("local_ip")
    local_port = arg_to_int(arg=args.get("local_port"), arg_name="local_port")
    remote_ip = args.get("remote_ip")
    remote_port = arg_to_int(arg=args.get("remote_port"), arg_name="remote_port")

    severity = args.get("severity")
    alert_name = args.get("alert_name")
    alert_description = args.get("alert_description", "")

    event_timestamp = int(round(time.time() * 1000)) if args.get("event_timestamp") is None else int(args.get("event_timestamp"))

    alert = create_parsed_alert(
        product=product,
        vendor=vendor,
        local_ip=local_ip,
        local_port=local_port,
        remote_ip=remote_ip,
        remote_port=remote_port,
        event_timestamp=event_timestamp,
        severity=severity,
        alert_name=alert_name,
        alert_description=alert_description,
    )

    client.insert_alerts([alert])

    return ("Alert inserted successfully", None, None)


def insert_cef_alerts_command(client, args):
    # parsing alerts list. the reason we don't use argToList is because cef_alerts could contain comma (,) so
    # we shouldn't split them by comma
    alerts = args.get("cef_alerts")
    if isinstance(alerts, list):
        pass
    elif isinstance(alerts, str):
        alerts = json.loads(alerts) if alerts[0] == "[" and alerts[-1] == "]" else [alerts]
    else:
        raise ValueError('Invalid argument "cef_alerts". It should be either list of strings (cef alerts), or single string')

    client.insert_cef_alerts(alerts)

    return ("Alerts inserted successfully", None, None)


def sort_all_list_incident_fields(incident_data):
    """Sorting all lists fields in an incident - without this, elements may shift which results in false
    identification of changed fields"""
    if incident_data.get("hosts", []):
        incident_data["hosts"] = sorted(incident_data.get("hosts", []))
        incident_data["hosts"] = [host.upper() for host in incident_data.get("hosts", [])]

    if incident_data.get("users", []):
        incident_data["users"] = sorted(incident_data.get("users", []))
        incident_data["users"] = [user.upper() for user in incident_data.get("users", [])]

    if incident_data.get("incident_sources", []):
        incident_data["incident_sources"] = sorted(incident_data.get("incident_sources", []))
    format_sublists = not argToBoolean(demisto.params().get("dont_format_sublists", False))
    if incident_data.get("alerts", []):
        incident_data["alerts"] = sort_by_key(incident_data.get("alerts", []), main_key="alert_id", fallback_key="name")
        if format_sublists:
            reformat_sublist_fields(incident_data["alerts"])

    if incident_data.get("file_artifacts", []):
        incident_data["file_artifacts"] = sort_by_key(
            incident_data.get("file_artifacts", []), main_key="file_name", fallback_key="file_sha256"
        )
        if format_sublists:
            reformat_sublist_fields(incident_data["file_artifacts"])

    if incident_data.get("network_artifacts", []):
        incident_data["network_artifacts"] = sort_by_key(
            incident_data.get("network_artifacts", []), main_key="network_domain", fallback_key="network_remote_ip"
        )
        if format_sublists:
            reformat_sublist_fields(incident_data["network_artifacts"])


def sync_incoming_incident_owners(incident_data):
    if incident_data.get("assigned_user_mail") and demisto.params().get("sync_owners"):
        user_info = demisto.findUser(email=incident_data.get("assigned_user_mail"))
        if user_info:
            demisto.debug(
                f"Syncing incident owners: XDR incident {incident_data.get('incident_id')}, owner {user_info.get('username')}"
            )
            incident_data["owner"] = user_info.get("username")

        else:
            demisto.debug(f"The user assigned to XDR incident {incident_data.get('incident_id')} is not registered on XSOAR")


def handle_incoming_user_unassignment(incident_data):
    incident_data["assigned_user_mail"] = ""
    incident_data["assigned_user_pretty_name"] = ""
    if demisto.params().get("sync_owners"):
        demisto.debug(f'Unassigning owner from XDR incident {incident_data.get("incident_id")}')
        incident_data["owner"] = ""


def resolve_xsoar_close_reason(xdr_close_reason: str):
    """
    Resolving XSOAR close reason from possible custom XDR->XSOAR close-reason mapping or default mapping.
    :param xdr_close_reason: XDR raw status/close reason e.g. 'resolved_false_positive'.
    :return: XSOAR close reason.
    """
    possible_xsoar_close_reasons = get_xsoar_close_reasons()

    # Check if incoming XDR close-reason has a non-default mapping to XSOAR close-reason.
    if demisto.params().get("custom_xdr_to_xsoar_close_reason_mapping"):
        custom_xdr_to_xsoar_close_reason_mapping = comma_separated_mapping_to_dict(
            demisto.params().get("custom_xdr_to_xsoar_close_reason_mapping")
        )
        # XDR raw status/close-reason is prefixed with 'resolved_' and is given in snake_case format,
        # e.g. 'resolved_false_positive', whilst custom XDR->XSOAR close-reason mapping
        # is using title case format e.g. 'False Positive', therefore we need to adapt it accordingly.
        title_cased_xdr_close_reason = xdr_close_reason.replace("resolved_", "").replace("_", " ").title()
        xsoar_close_reason = custom_xdr_to_xsoar_close_reason_mapping.get(title_cased_xdr_close_reason)
        if xsoar_close_reason in possible_xsoar_close_reasons:
            demisto.debug(f"XDR->XSOAR custom close-reason exists, using {xdr_close_reason}={xsoar_close_reason}")
            return xsoar_close_reason

    # Otherwise, we use default mapping.
    xsoar_close_reason = XDR_RESOLVED_STATUS_TO_XSOAR.get(xdr_close_reason)
    demisto.debug(
        f"XDR->XSOAR custom close-reason does not exists, using default mapping {xdr_close_reason}={xsoar_close_reason}"
    )
    return xsoar_close_reason


def close_incident_in_xsoar(incident_data):
    xsoar_close_reason = resolve_xsoar_close_reason(incident_data.get("status"))
    closing_entry: dict = {
        "Type": EntryType.NOTE,
        "Contents": {
            "dbotIncidentClose": True,
            "closeReason": xsoar_close_reason,
            "closeNotes": incident_data.get("resolve_comment", ""),
        },
        "ContentsFormat": EntryFormat.JSON,
    }
    incident_data["closeReason"] = closing_entry["Contents"]["closeReason"]
    incident_data["closeNotes"] = closing_entry["Contents"]["closeNotes"]
    demisto.debug(f"close_incident_in_xsoar {incident_data['closeReason']=} {incident_data['closeNotes']=}")

    if incident_data.get("status") == "resolved_known_issue":
        close_notes = f'Known Issue.\n{incident_data.get("closeNotes", "")}'
        closing_entry["Contents"]["closeNotes"] = close_notes
        incident_data["closeNotes"] = close_notes
        demisto.debug(f"close_incident_in_xsoar {close_notes=}")
    demisto.debug(f"The closing entry, {closing_entry=}")
    return closing_entry


def reopen_incident_in_xsoar():
    opening_entry = {"Type": EntryType.NOTE, "Contents": {"dbotIncidentReopen": True}, "ContentsFormat": EntryFormat.JSON}
    demisto.debug(f"The opening entry, {opening_entry=}")
    return opening_entry


def handle_incoming_incident(incident_data) -> dict:
    incident_id = incident_data.get("incident_id")
    incoming_incident_status = incident_data.get("status")
    demisto.debug(f"handle_incoming_incident {incoming_incident_status=}, {incident_id=}, {incident_data=}")
    if incoming_incident_status in XDR_RESOLVED_STATUS_TO_XSOAR:
        demisto.debug(f"handle_incoming_incident Incident is closed: {incident_id}")
        return close_incident_in_xsoar(incident_data)
    elif incoming_incident_status in XDR_OPEN_STATUS_TO_XSOAR:
        demisto.debug(f"handle_incoming_incident Incident is opened (or reopened): {incident_id}")
        return reopen_incident_in_xsoar()
    return {}


def get_mapping_fields_command():
    xdr_incident_type_scheme = SchemeTypeMapping(type_name=XDR_INCIDENT_TYPE_NAME)
    for field in XDR_INCIDENT_FIELDS:
        xdr_incident_type_scheme.add_field(name=field, description=XDR_INCIDENT_FIELDS[field].get("description"))

    mapping_response = GetMappingFieldsResponse()
    mapping_response.add_scheme_type(xdr_incident_type_scheme)

    return mapping_response


def get_modified_remote_data_command(client, args, mirroring_last_update: str = "", xdr_delay: int = 1):
    remote_args = GetModifiedRemoteDataArgs(args)
    last_update: str
    if mirroring_last_update:
        last_update = mirroring_last_update
        demisto.debug(f"using {mirroring_last_update=} for last_update")
    else:
        last_update = remote_args.last_update
        demisto.debug(f"using {remote_args.last_update=} for last_update")

    if not last_update:
        default_last_update = datetime_to_string(datetime.utcnow() - timedelta(minutes=xdr_delay + 1))
        demisto.debug(f"Mirror last update is: {last_update=} will set it to {default_last_update=}")
        last_update = default_last_update

    last_update_utc = dateparser.parse(
        last_update, settings={"TIMEZONE": "UTC", "RETURN_AS_TIMEZONE_AWARE": False}
    )  # convert to utc format
    if not last_update_utc:
        raise DemistoException(f"Failed to parse {last_update=} got {last_update_utc=}")

    gte_modification_time_milliseconds = last_update_utc
    lte_modification_time_milliseconds = datetime.utcnow() - timedelta(minutes=xdr_delay)
    demisto.debug(
        f"Performing get-modified-remote-data command {last_update=} | {gte_modification_time_milliseconds=} |"
        f"{lte_modification_time_milliseconds=}"
    )
    raw_incidents = client.get_incidents(
        gte_modification_time_milliseconds=gte_modification_time_milliseconds,
        lte_modification_time_milliseconds=lte_modification_time_milliseconds,
        limit=100,
    )
    last_run_mirroring = lte_modification_time_milliseconds + timedelta(milliseconds=1)
    last_run_mirroring_str = last_run_mirroring.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    id_to_modification_time = {raw.get("incident_id"): raw.get("modification_time") for raw in raw_incidents}
    demisto.debug(f"{last_run_mirroring_str=}, modified incidents {id_to_modification_time=}")

    return GetModifiedRemoteDataResponse(list(id_to_modification_time.keys())), last_run_mirroring_str


def get_remote_data_command(client, args, excluded_alert_fields=[], remove_nulls_from_alerts=False):
    demisto.debug(f"{excluded_alert_fields=}, {remove_nulls_from_alerts=}")
    remote_args = GetRemoteDataArgs(args)
    demisto.debug(f"Performing get-remote-data command with incident id: {remote_args.remote_incident_id}")

    incident_data = {}
    try:
        # when Demisto version is 6.1.0 and above, this command will only be automatically executed on incidents
        # returned from get_modified_remote_data_command so we want to perform extra-data request on those incidents.
        return_only_updated_incident = not is_demisto_version_ge("6.1.0")  # True if version is below 6.1 else False
        requested_data = {
            "incident_id": remote_args.remote_incident_id,
            "alerts_limit": 1000,
            "return_only_updated_incident": return_only_updated_incident,
            "last_update": remote_args.last_update,
        }
        if excluded_alert_fields:
            requested_data["alert_fields_to_exclude"] = excluded_alert_fields
        if remove_nulls_from_alerts:
            requested_data["drop_nulls"] = True
        incident_data = get_incident_extra_data_command(client, requested_data)
        if "The incident was not modified" not in incident_data[0]:
            demisto.debug(f"Updating XDR incident {remote_args.remote_incident_id}")

            incident_data = incident_data[2].get("incident")
            incident_data["id"] = incident_data.get("incident_id")

            sort_all_list_incident_fields(incident_data)

            # deleting creation time as it keeps updating in the system
            del incident_data["creation_time"]

            # handle unasignment
            if incident_data.get("assigned_user_mail") is None:
                handle_incoming_user_unassignment(incident_data)

            else:
                # handle owner sync
                sync_incoming_incident_owners(incident_data)

            # handle closed issue in XDR and handle outgoing error entry
            entries = []
            if argToBoolean(client._params.get("close_xsoar_incident", True)):
                entries = [handle_incoming_incident(incident_data)]

            reformatted_entries = []
            for entry in entries:
                if entry:
                    reformatted_entries.append(entry)

            incident_data["in_mirror_error"] = ""

            return GetRemoteDataResponse(mirrored_object=incident_data, entries=reformatted_entries)

        else:  # no need to update this incident
            incident_data = {"id": remote_args.remote_incident_id, "in_mirror_error": ""}

            return GetRemoteDataResponse(mirrored_object=incident_data, entries=[])

    except Exception as e:
        demisto.debug(f"Error in XDR incoming mirror for incident {remote_args.remote_incident_id} \nError message: {e!s}")

        if "Rate limit exceeded" in str(e):
            return_error("API rate limit")

        if incident_data:
            incident_data["in_mirror_error"] = str(e)
            sort_all_list_incident_fields(incident_data)

            # deleting creation time as it keeps updating in the system
            del incident_data["creation_time"]

        else:
            incident_data = {"id": remote_args.remote_incident_id, "in_mirror_error": str(e)}

        return GetRemoteDataResponse(mirrored_object=incident_data, entries=[])


def update_remote_system_command(client, args):
    parsed_args = UpdateRemoteSystemArgs(args)
    demisto.debug(
        f"update_remote_system_command command args are:"
        f"id: {parsed_args.remote_incident_id}, "
        f"data: {parsed_args.data}, "
        f"entries: {parsed_args.entries}, "
        f"incident_changed: {parsed_args.incident_changed}, "
        f"remote_incident_id: {parsed_args.remote_incident_id}, "
        f"inc_status: {parsed_args.inc_status}, "
        f"delta: {parsed_args.delta}"
    )

    try:
        if parsed_args.incident_changed:
            demisto.debug(
                f"For incident ID: {parsed_args.remote_incident_id} got the following"
                f" delta keys {list(parsed_args.delta.keys())!s} to update."
            )
            xsoar_to_xdr_delta = get_update_args(parsed_args)
            demisto.debug(f"update_remote_system_command: After returning from get_update_args, {xsoar_to_xdr_delta=}")
            xsoar_to_xdr_delta["incident_id"] = parsed_args.remote_incident_id

            should_close_xdr_incident = argToBoolean(client._params.get("close_xdr_incident", True))
            status = ""
            # If the client does not want to close the incident in XDR, temporarily remove the status from the arguments
            # to update the incident, and add it back later to close the alerts.
            if not should_close_xdr_incident and (xsoar_to_xdr_delta.get("status") in XSOAR_RESOLVED_STATUS_TO_XDR.values()):
                status = xsoar_to_xdr_delta.pop("status")
                resolve_comment = xsoar_to_xdr_delta.pop("resolve_comment", None)
                demisto.debug(
                    f"Popped status {status} and {resolve_comment=} from update_args,"
                    f" incident status won't be updated in XDR."
                )

            demisto.debug(f"update_remote_system_command: Update incident with the following delta {xsoar_to_xdr_delta}")
            update_incident_command(client, xsoar_to_xdr_delta)  # updating xdr with the delta

            should_close_alerts_in_xdr = argToBoolean(client._params.get("close_alerts_in_xdr", False))

            if should_close_alerts_in_xdr and xsoar_to_xdr_delta.get("status") in XDR_RESOLVED_STATUS_TO_XSOAR:
                if status:
                    xsoar_to_xdr_delta["status"] = status
                    demisto.debug(f"Restored {status=} in order to update the alerts status.")
                update_related_alerts(client, xsoar_to_xdr_delta)
                demisto.debug("update_remote_system_command: closed xdr alerts")
        else:
            demisto.debug(
                f"Skipping updating remote incident fields [{parsed_args.remote_incident_id}] as it is not new nor changed"
            )
        return parsed_args.remote_incident_id

    except Exception as e:
        demisto.debug(f"Error in outgoing mirror for incident {parsed_args.remote_incident_id} \nError message: {e!s}")

        return parsed_args.remote_incident_id


def update_related_alerts(client: Client, args: dict):
    new_status = args.get("status")
    incident_id = args.get("incident_id")
    comment = f"Resolved by XSOAR, due to incident {incident_id} that has been resolved."
    demisto.debug(f"{new_status=}, {comment=}")
    if not new_status:
        raise DemistoException(f"Failed to update alerts related to incident {incident_id},no status found")
    incident_extra_data = client.get_incident_extra_data(incident_id=incident_id)
    if "alerts" in incident_extra_data and "data" in incident_extra_data["alerts"]:
        alerts_array = incident_extra_data["alerts"]["data"]
        related_alerts_ids_array = [str(alert["alert_id"]) for alert in alerts_array if "alert_id" in alert]
        demisto.debug(f"{related_alerts_ids_array=}")
        args_for_command = {"alert_ids": related_alerts_ids_array, "status": new_status, "comment": comment}
        return_results(update_alerts_in_xdr_command(client, args_for_command))


def fetch_incidents(
    client: Client,
    first_fetch_time,
    integration_instance,
    exclude_artifacts: bool,
    last_run: dict,
    max_fetch: int = 10,
    statuses: list = [],
    starred: Optional[bool] = None,
    starred_incidents_fetch_window: str = None,
    excluded_alert_fields: list = [],
    remove_nulls_from_alerts: bool = True,
    alert_sources: Optional[List[str]] = None,
):
    global ALERTS_LIMIT_PER_INCIDENTS
    # Get the last fetch time, if exists
    last_fetch = last_run.get("time")
    incidents_from_previous_run = last_run.get("incidents_from_previous_run", [])

    next_dedup_incidents = dedup_incidents = last_run.get("dedup_incidents") or []

    demisto.debug(f"{incidents_from_previous_run=}")
    # Handle first time fetch, fetch incidents retroactively
    if last_fetch is None:
        last_fetch, _ = parse_date_range(first_fetch_time, to_timestamp=True)
        demisto.debug(f"last_fetch after parsing date range {last_fetch}")

    if starred:
        starred_incidents_fetch_window, _ = parse_date_range(starred_incidents_fetch_window, to_timestamp=True)
        demisto.debug(f"starred_incidents_fetch_window after parsing date range {starred_incidents_fetch_window}")

    if incidents_from_previous_run:
        demisto.debug("Using incidents from last run")
        raw_incidents = incidents_from_previous_run
        ALERTS_LIMIT_PER_INCIDENTS = last_run.get("alerts_limit_per_incident", -1)
        demisto.debug(f"{ALERTS_LIMIT_PER_INCIDENTS=}")
    else:
        demisto.debug("Fetching incidents")
        raw_incidents = client.get_multiple_incidents_extra_data(
            gte_creation_time_milliseconds=last_fetch,
            # adding len of deduped events so that we don't loop on the same incidents infinitely.
            # There might be a case where deduped incident doesn't come back and we are returning more than the limit.
            statuses=statuses,
            alert_sources=alert_sources,
            limit=max_fetch + len(dedup_incidents),
            starred=starred,
            starred_incidents_fetch_window=starred_incidents_fetch_window,
            exclude_artifacts=exclude_artifacts,
            excluded_alert_fields=excluded_alert_fields,
            remove_nulls_from_alerts=remove_nulls_from_alerts,
        )

    # remove duplicate incidents
    raw_incidents = [inc for inc in raw_incidents if inc.get("incident", inc).get("incident_id") not in dedup_incidents]

    # save the last 100 modified incidents to the integration context - for mirroring purposes
    client.save_modified_incidents_to_integration_context()

    # maintain a list of non created incidents in a case of a rate limit exception
    non_created_incidents: list = raw_incidents.copy()
    try:
        incidents = []
        for raw_incident in raw_incidents:
            incident_data: dict[str, Any] = sort_incident_data(raw_incident) if raw_incident.get("incident") else raw_incident
            incident_id = incident_data.get("incident_id")
            incident_name = incident_data.get("incident_name")
            alert_count = arg_to_number(incident_data.get("alert_count")) or 0
            if alert_count > ALERTS_LIMIT_PER_INCIDENTS:
                demisto.debug(f'for incident:{incident_id} using the old call since alert_count:{alert_count} >" \
                              "limit:{ALERTS_LIMIT_PER_INCIDENTS}')
                raw_incident_ = client.get_incident_extra_data(
                    incident_id=incident_id,
                    exclude_artifacts=exclude_artifacts,
                    excluded_alert_fields=excluded_alert_fields,
                    remove_nulls_from_alerts=remove_nulls_from_alerts,
                )
                incident_data = sort_incident_data(raw_incident_)
            sort_all_list_incident_fields(incident_data)
            incident_data |= {
                "mirror_direction": MIRROR_DIRECTION.get(demisto.params().get("mirror_direction", "None")),
                "mirror_instance": integration_instance,
                "last_mirrored_in": int(datetime.now().timestamp() * 1000),
            }
            description = incident_data.get("description")
            occurred = timestamp_to_datestring(incident_data["creation_time"], TIME_FORMAT + "Z")
            incident: dict[str, Any] = {
                "name": f"XDR Incident {incident_id} - {incident_name or description}",
                "occurred": occurred,
                "rawJSON": json.dumps(incident_data),
                "details": description,
            }
            if demisto.params().get("sync_owners") and incident_data.get("assigned_user_mail"):
                incident["owner"] = demisto.findUser(email=incident_data["assigned_user_mail"]).get("username")
            # Update last run and add incident if the incident is newer than last fetch
            creation_time = incident_data.get("creation_time", 0)
            demisto.debug(f"creation time for {incident_id=} {creation_time=}")
            if creation_time > last_fetch:
                demisto.debug(f"updating last_fetch,  {incident_id=}")
                last_fetch = incident_data["creation_time"]
                next_dedup_incidents = [incident_id]
            elif creation_time == last_fetch:
                demisto.debug(f"got incident at same time for dedup, {incident_id=}")
                next_dedup_incidents.append(incident_id)
            else:
                demisto.debug(f"{incident_data['creation_time']=} < last_fetch; {incident_id=}")

            incidents.append(incident)
            non_created_incidents.remove(raw_incident)

    except Exception as e:
        if "Rate limit exceeded" in str(e):
            demisto.info(
                f"Cortex XDR - rate limit exceeded, number of non created incidents is: "
                f"{len(non_created_incidents)!r}.\n The incidents will be created in the next fetch"
            )
        else:
            raise

    next_run = {"incidents_from_previous_run": non_created_incidents, "time": last_fetch, "dedup_incidents": next_dedup_incidents}

    if non_created_incidents:
        next_run["alerts_limit_per_incident"] = ALERTS_LIMIT_PER_INCIDENTS  # type: ignore[assignment]

    demisto.debug(f"{next_run=}")
    return next_run, incidents


def get_endpoints_by_status_command(client: Client, args: Dict) -> CommandResults:
    status = args.get("status")

    status = argToList(status)
    last_seen_gte = arg_to_timestamp(arg=args.get("last_seen_gte"), arg_name="last_seen_gte")

    last_seen_lte = arg_to_timestamp(arg=args.get("last_seen_lte"), arg_name="last_seen_lte")

    endpoints_count, raw_res = client.get_endpoints_by_status(status, last_seen_gte=last_seen_gte, last_seen_lte=last_seen_lte)

    ec = {"status": status, "count": endpoints_count}

    return CommandResults(
        readable_output=f"{status} endpoints count: {endpoints_count}",
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.EndpointsStatus",
        outputs_key_field="status",
        outputs=ec,
        raw_response=raw_res,
    )


def file_details_results(client: Client, args: Dict, add_to_context: bool) -> None:
    return_entry, file_results = retrieve_file_details_command(client, args, add_to_context)
    demisto.results(return_entry)
    if file_results:
        demisto.results(file_results)


def get_contributing_event_command(client: Client, args: Dict) -> CommandResults:
    if alert_ids := argToList(args.get("alert_ids")):
        alerts = []

        for alert_id in alert_ids:
            if alert := client.get_contributing_event_by_alert_id(int(alert_id)):
                page_number = max(int(args.get("page_number", 1)), 1) - 1  # Min & default zero (First page)
                page_size = max(int(args.get("page_size", 50)), 0)  # Min zero & default 50
                offset = page_number * page_size
                limit = max(int(args.get("limit", 0)), 0) or offset + page_size

                alert_with_events = {
                    "alertID": str(alert_id),
                    "events": alert.get("events", [])[offset:limit],
                }
                alerts.append(alert_with_events)

        readable_output = tableToMarkdown(
            "Contributing events", alerts, headerTransform=pascalToSpace, removeNull=True, is_auto_json_transform=True
        )
        return CommandResults(
            readable_output=readable_output,
            outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.ContributingEvent",
            outputs_key_field="alertID",
            outputs=alerts,
            raw_response=alerts,
        )

    else:
        return CommandResults(readable_output="The alert_ids argument cannot be empty.")


def replace_featured_field_command(client: Client, args: Dict) -> CommandResults:
    field_type = args.get("field_type", "")
    values = argToList(args.get("values"))
    len_values = len(values)
    comments = argToList(args.get("comments"))[:len_values]
    ad_type = argToList(args.get("ad_type", "group"))[:len_values]

    if field_type == "ad_groups":
        fields = [
            {"value": field[0], "comment": field[1], "type": field[2]}
            for field in zip_longest(values, comments, ad_type, fillvalue="")
        ]
    else:
        fields = [{"value": field[0], "comment": field[1]} for field in zip_longest(values, comments, fillvalue="")]

    client.replace_featured_field(field_type, fields)

    result = {"fieldType": field_type, "fields": fields}

    readable_output = tableToMarkdown(
        f'Replaced featured: {result.get("fieldType")}', result.get("fields"), headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.FeaturedField",
        outputs_key_field="fieldType",
        outputs=result,
        raw_response=result,
    )


def update_alerts_in_xdr_command(client: Client, args: Dict) -> CommandResults:
    """
    Deprecated. Use update_issue_command (xdr-issue-update) instead.

    Update one or more alerts with the provided arguments.
    """
    alerts_list = argToList(args.get("alert_ids"))
    array_of_all_ids = []
    severity = args.get("severity")
    status = args.get("status")
    comment = args.get("comment")
    if not severity and not status and not comment:
        raise DemistoException(
            f"Can not find a field to update for alerts {alerts_list}, please fill in severity/status/comment."
        )
    # API is limited to 100 alerts per request, doing the request in batches of 100.
    for index in range(0, len(alerts_list), 100):
        alerts_sublist = alerts_list[index : index + 100]
        demisto.debug(f"{alerts_sublist=}, {severity=}, {status=}, {comment=}")
        array_of_sublist_ids = client.update_alerts_in_xdr_request(alerts_sublist, severity, status, comment)
        array_of_all_ids += array_of_sublist_ids
    if not array_of_all_ids:
        raise DemistoException("Could not find alerts to update, please make sure you used valid alert IDs.")
    return CommandResults(readable_output="Alerts with IDs {} have been updated successfully.".format(",".join(array_of_all_ids)))


def create_filters_for_bioc_and_correlation_rules(args: dict) -> list:
    """
    Creates a list of filters for BIOC and correlation rules based on the provided arguments.

    Args:
        args (dict): The command arguments containing filter criteria.

    Returns:
        list: A list of filter dictionaries compatible with the Cortex XDR API.
    """
    filters = []
    if name := args.get("name"):
        filters.append({"field": "name", "operator": "EQ", "value": name})
    if severity := args.get("severity"):
        filters.append({"field": "severity", "operator": "EQ", "value": BIOC_AND_CR_SEVERITY_MAPPING.get(severity, severity)})
    if bioc_type := args.get("type"):
        filters.append({"field": "type", "operator": "EQ", "value": bioc_type})
    if is_xql := args.get("is_xql"):
        filters.append({"field": "is_xql", "operator": "EQ", "value": argToBoolean(is_xql)})
    if comment := args.get("comment"):
        filters.append({"field": "comment", "operator": "EQ", "value": comment})
    if status := args.get("status"):
        filters.append({"field": "status", "operator": "EQ", "value": status})
    if indicator := args.get("indicator"):
        filters.append({"field": "indicator", "operator": "EQ", "value": indicator})
    if mitre_technique := argToList(args.get("mitre_technique_id_and_name")):
        filters.append({"field": "mitre_technique_id_and_name", "operator": "EQ", "value": mitre_technique})
    if mitre_tactic := argToList(args.get("mitre_tactic_id_and_name")):
        filters.append({"field": "mitre_tactic_id_and_name", "operator": "EQ", "value": mitre_tactic})
    if xql_query := args.get("xql_query"):
        filters.append({"field": "xql_query", "operator": "EQ", "value": xql_query})
    if is_enabled := args.get("is_enabled"):
        filters.append({"field": "is_enabled", "operator": "EQ", "value": argToBoolean(is_enabled)})
    if description := args.get("description"):
        filters.append({"field": "description", "operator": "EQ", "value": description})
    if alert_name := args.get("alert_name"):
        filters.append({"field": "alert_name", "operator": "EQ", "value": alert_name})
    if alert_category := args.get("alert_category"):
        filters.append({"field": "alert_category", "operator": "EQ", "value": alert_category})
    if alert_description := args.get("alert_description"):
        filters.append({"field": "alert_description", "operator": "EQ", "value": alert_description})
    if alert_fields := argToList(args.get("alert_fields")):
        filters.append({"field": "alert_fields", "operator": "EQ", "value": alert_fields})
    if execution_mode := args.get("execution_mode"):
        filters.append({"field": "execution_mode", "operator": "EQ", "value": execution_mode})
    if search_window := args.get("search_window"):
        filters.append({"field": "search_window", "operator": "EQ", "value": search_window})
    if simple_schedule := args.get("schedule"):
        filters.append({"field": "schedule", "operator": "EQ", "value": simple_schedule})
    if timezone := args.get("timezone"):
        filters.append({"field": "timezone", "operator": "EQ", "value": timezone})
    if crontab := args.get("schedule_linux"):
        filters.append({"field": "schedule_linux", "operator": "EQ", "value": crontab})
    if suppression_enabled := args.get("suppression_enabled"):
        filters.append({"field": "suppression_enabled", "operator": "EQ", "value": argToBoolean(suppression_enabled)})
    if suppression_duration := args.get("suppression_duration"):
        filters.append({"field": "suppression_duration", "operator": "EQ", "value": suppression_duration})
    if suppression_fields := args.get("suppression_fields"):
        filters.append({"field": "suppression_fields", "operator": "EQ", "value": suppression_fields})
    if dataset := args.get("dataset"):
        filters.append({"field": "dataset", "operator": "EQ", "value": dataset})
    if user_defined_severity := args.get("user_defined_severity"):
        filters.append({"field": "user_defined_severity", "operator": "EQ", "value": user_defined_severity})
    if user_defined_category := args.get("user_defined_category"):
        filters.append({"field": "user_defined_category", "operator": "EQ", "value": user_defined_category})
    if mitre_defs := args.get("mitre_defs_json"):
        try:
            mitre_defs_json = json.loads(mitre_defs)
        except ValueError:
            raise DemistoException("Unable to parse 'mitre_defs'. Please use the JSON format.")
        filters.append({"field": "mitre_defs", "operator": "EQ", "value": mitre_defs_json})
    if investigation_query_link := args.get("investigation_query_link"):
        filters.append({"field": "investigation_query_link", "operator": "EQ", "value": investigation_query_link})
    if drilldown_query_timeframe := args.get("drilldown_query_timeframe"):
        filters.append({"field": "drilldown_query_timeframe", "operator": "EQ", "value": drilldown_query_timeframe})
    if mapping_strategy := args.get("mapping_strategy"):
        filters.append({"field": "mapping_strategy", "operator": "EQ", "value": mapping_strategy})
    if alert_domain := args.get("alert_domain"):
        filters.append({"field": "alert_domain", "operator": "EQ", "value": alert_domain})
    return filters


def bioc_list_command(client: Client, args: Dict) -> CommandResults:
    """
    API Docs https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Get-BIOCs
    Returns a list of BIOCs.
    Args:
        client (Client): The client to use.
        args (Dict): The command arguments.
    Returns:
        CommandResults: The command results.
    """
    filters = create_filters_for_bioc_and_correlation_rules(args)
    page = arg_to_number(args.get("page")) or 0
    limit = arg_to_number(args.get("limit")) or 50
    page_size = arg_to_number(args.get("page_size")) or limit
    extended_view = argToBoolean(args.get("extra_data", False))

    request_data = assign_params(
        extended_view=extended_view,
        search_from=page * page_size,
        search_to=(page + 1) * page_size,
    )
    request_data["filters"] = filters
    reply = client.get_biocs({"request_data": request_data})
    biocs = reply.get("objects", [])
    readable_output = tableToMarkdown(
        name="BIOCs List",
        t=biocs,
        headerTransform=string_to_table_header,
        headers=["rule_id", "name", "type", "severity", "status"],
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.BIOC",
        outputs_key_field="rule_id",
        outputs=biocs,
        raw_response=reply,
    )


def bioc_create_or_update_helper(client: Client, args: Dict) -> dict:
    """
    Creates or updates BIOC indicators based on provided arguments.
    Args:
        client (Client): The client to use.
        args (Dict): The command arguments containing rule configuration.
    Returns:
        dict: The raw response from the client containing the update/creation results.
    """
    bioc_data = {
        # required for updating
        "rule_id": args.get("rule_id"),
        # required fields
        "name": args.get("name"),
        "severity": BIOC_AND_CR_SEVERITY_MAPPING.get(args.get("severity", "")),
        # not required but need to be null
        "type": args.get("type"),
        "is_xql": argToBoolean(args.get("is_xql")) if args.get("is_xql") else None,
        "comment": args.get("comment"),
        "status": args.get("status"),
        "mitre_technique_id_and_name": args.get("mitre_technique_id_and_name") or [],
        "mitre_tactic_id_and_name": args.get("mitre_tactic_id_and_name") or [],
    }
    indicator = args.get("indicator")  # required
    if indicator:
        try:
            indicator = json.loads(indicator)
            bioc_data["indicator"] = indicator
        except ValueError:
            raise DemistoException("Unable to parse 'indicator'. Please use the JSON format.")

    return client.insert_or_update_biocs({"request_data": [bioc_data]})


def bioc_create_command(client: Client, args: Dict) -> CommandResults:
    """
    API Docs https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Insert-or-update-BIOCs
    Creates a new BIOC.
    Args:
        client (Client): The client to use.
        args (Dict): The command arguments.
    Returns:
        CommandResults: The command results.
    """
    reply = bioc_create_or_update_helper(client, args)
    if added_objects := reply.get("added_objects", []):
        message = added_objects[0].get("status")
        outputs = {"rule_id": added_objects[0].get("id")}
    else:
        message = "No BIOCs created."
        outputs = {}

    return CommandResults(
        readable_output=message,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.BIOC",
        outputs_key_field="rule_id",
        outputs=outputs,
        raw_response=reply,
    )


def bioc_update_command(client: Client, args: Dict) -> CommandResults:
    """
    API Docs https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Insert-or-update-BIOCs
    Updates an existing BIOC.
    Args:
        client (Client): The client to use.
        args (Dict): The command arguments.
    Returns:
        CommandResults: The command results.
    """
    reply = bioc_create_or_update_helper(client, args)
    if updated_objects := reply.get("updated_objects"):
        message = updated_objects[0].get("status")
        outputs = {"rule_id": updated_objects[0].get("id")}
    else:
        message = "No BIOCs updated."
        outputs = {}

    return CommandResults(
        readable_output=message,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.BIOC",
        outputs_key_field="rule_id",
        outputs=outputs,
        raw_response=reply,
    )


def bioc_delete_command(client: Client, args: Dict) -> CommandResults:
    """
    API Docs https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Delete-BIOCs
    Deletes a BIOC.
    Args:
        client (Client): The client to use.
        args (Dict): The command arguments.
    Returns:
        str: Success message.
    """
    filters: list = create_filters_for_bioc_and_correlation_rules(args)
    request_data = {"request_data": {"filters": filters}}
    res = client.delete_biocs(request_data)
    rule_ids = res.get("objects", [])
    count = len(rule_ids)

    if count == 1:
        return CommandResults(readable_output=f"BIOC with id {rule_ids[0]} deleted successfully.")

    elif count > 1:
        ids_str = ", ".join(map(str, rule_ids))
        return CommandResults(readable_output=f"BIOCs with ids {ids_str} deleted successfully.")

    else:
        return CommandResults(readable_output="No BIOCs were found to delete.")


def correlation_rule_list_command(client: Client, args: Dict) -> CommandResults:
    """
    Returns a list of correlation rules.
    Args:
        client (Client): The client to use.
        args (Dict): The command arguments.
    Returns:
        CommandResults: The command results.
    """
    filters = create_filters_for_bioc_and_correlation_rules(args)
    if filter_json := args.get("filter_json"):
        try:
            filter_json = json.loads(filter_json)
            filters.extend(filter_json)
        except ValueError:
            raise DemistoException("Unable to parse 'filter_json'. Please use the JSON format.")

    page = arg_to_number(args.get("page")) or 0
    limit = arg_to_number(args.get("limit")) or 50
    page_size = arg_to_number(args.get("page_size")) or limit

    request_data = assign_params(
        extended_view=argToBoolean(args.get("extra_data", False)),
        search_from=page * page_size,
        search_to=(page + 1) * page_size,
    )
    request_data["filters"] = filters
    reply = client.get_correlation_rules({"request_data": request_data})
    rules = reply.get("objects", [])
    readable_output = tableToMarkdown(
        name="Correlation Rules List",
        t=rules,
        headers=["rule_id", "name", "severity", "description", "is_enabled"],
        removeNull=True,
        headerTransform=string_to_table_header,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.CorrelationRule",
        outputs_key_field="rule_id",
        outputs=rules,
        raw_response=reply,
    )


def correlation_rule_create_or_update_helper(client: Client, args: Dict) -> dict:
    """
    Creates or updates correlation rules based on provided arguments.
    Args:
        client (Client): The client to use.
        args (Dict): The command arguments containing rule configuration.
    Returns:
        dict: The raw response from the client containing the update/creation results.
    """
    severity_arg = args.get("severity")
    severity_mapped = BIOC_AND_CR_SEVERITY_MAPPING.get(severity_arg) if severity_arg else None

    rule_data = {
        # Required fields
        "rule_id": args.get("rule_id"),
        "name": args.get("name"),
        "severity": severity_mapped,
        "xql_query": args.get("xql_query"),
        "is_enabled": argToBoolean(args.get("is_enabled")) if args.get("is_enabled") else None,
        "action": "ALERTS",
        "timezone": args.get("timezone"),
        "dataset": args.get("dataset"),
        "alert_category": args.get("alert_category", "").upper() if args.get("alert_category") else None,
        "execution_mode": args.get("execution_mode", "").upper() if args.get("execution_mode") else None,
        "mapping_strategy": args.get("mapping_strategy", "").upper() if args.get("mapping_strategy") else None,
        # Use 'or None' to convert empty strings ("") into JSON null. We must put a value for those fields.
        "description": args.get("description") or None,
        "alert_name": args.get("alert_name") or None,
        "alert_description": args.get("alert_description") or None,
        "search_window": args.get("search_window") or None,
        "crontab": args.get("schedule_linux") or None,
        "simple_schedule": args.get("schedule") or None,
        "drilldown_query_timeframe": args.get("drilldown_query_timeframe") or None,
        "investigation_query_link": args.get("investigation_query_link") or None,
        "suppression_enabled": argToBoolean(args.get("suppression_enabled")) if args.get("suppression_enabled") else None,
        "suppression_duration": args.get("suppression_duration") or None,
        "suppression_fields": args.get("suppression_fields") or None,
        # User Defined Severity (Must be None unless Severity is "User Defined")
        "user_defined_severity": args.get("user_defined_severity") or None,
        "user_defined_category": args.get("user_defined_category") or None,
        # Defaults to "{}" string if missing so json.loads doesn't fail
        "mitre_defs": json.loads(args.get("mitre_defs_json") or "{}"),
        "alert_fields": json.loads(args.get("alert_fields") or "{}"),
    }

    return client.create_or_update_correlation_rules({"request_data": [rule_data]})


def correlation_rule_create_command(client: Client, args: Dict) -> CommandResults:
    """
    API Docs https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Insert-or-update-Correlation-Rules
    Creates a new correlation rule.
    Args:
        client (Client): The client to use.
        args (Dict): The command arguments.
    Returns:
        CommandResults: The command results.
    """
    reply = correlation_rule_create_or_update_helper(client, args)
    if added_objects := reply.get("added_objects", []):
        message = added_objects[0].get("status")
        outputs = {"rule_id": added_objects[0].get("id")}
    else:
        message = "No Correlation Rules created."
        outputs = {}
    return CommandResults(
        readable_output=message,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.CorrelationRule",
        outputs_key_field="rule_id",
        outputs=outputs,
        raw_response=reply,
    )


def correlation_rule_update_command(client: Client, args: Dict) -> CommandResults:
    """
    API Docs https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Insert-or-update-Correlation-Rules
    Updates an existing correlation rule.
    Args:
        client (Client): The client to use.
        args (Dict): The command arguments.
    Returns:
        CommandResults: The command results.
    """
    reply = correlation_rule_create_or_update_helper(client, args)
    if updated_objects := reply.get("updated_objects"):
        message = updated_objects[0].get("status")
        outputs = {"rule_id": updated_objects[0].get("id")}
    else:
        message = "No Correlation Rules updated."
        outputs = {}
    return CommandResults(
        readable_output=message,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.CorrelationRule",
        outputs_key_field="rule_id",
        outputs=outputs,
        raw_response=reply,
    )


def correlation_rule_delete_command(client: Client, args: Dict) -> CommandResults:
    """
    API Docs  https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Delete-Correlation-Rules
    Deletes correlation rules.
    Args:
        client (Client): The client to use.
        args (Dict): The command arguments.
    Returns:
        str: Success message.
    """
    rule_ids = argToList(args.get("rule_id"))
    rule_id_list = []
    for rule_id in rule_ids:
        try:
            rule_id_list.append({"field": "rule_id", "operator": "EQ", "value": int(rule_id)})
        except (ValueError, TypeError):
            # If rule_id is None, "abc", or "", skip it safely
            continue

    reply = client.delete_correlation_rules({"request_data": {"filters": rule_id_list}})
    deleted_ids = reply.get("objects", [])
    objects_count = reply.get("objects_count")

    if objects_count == 0:
        status = "Could not find any correlation rules to delete."
    elif objects_count == 1:
        status = f"Correlation Rule {deleted_ids[0]} was deleted."
    else:
        ids_str = ", ".join(map(str, deleted_ids))
        status = f"Correlation Rules {ids_str} were deleted."

    return CommandResults(readable_output=status, raw_response=reply)


def api_key_list_command(client: Client, args: Dict[str, Any]) -> CommandResults:
    """
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Get-existing-API-keys
    Gets a list of existing API keys.
    Args:
        client (Client): The Cortex XDR client.
        args (dict): The command arguments.
    Returns:
        CommandResults: The results of the command.
    """
    api_ids = [int(x) for x in argToList(args.get("api_id", []))] or None
    roles_list = argToList(args.get("role", []))
    expires_before = (
        arg_to_timestamp(args.get("expires_before"), arg_name="expires_before") if args.get("expires_before") else None
    )
    expires_after = arg_to_timestamp(args.get("expires_after"), arg_name="expires_after") if args.get("expires_after") else None

    filters = []

    if api_ids:
        filters.append({"field": "id", "operator": "in", "value": api_ids})

    if roles_list:
        filters.append({"field": "roles", "operator": "contains", "value": roles_list})

    if expires_before:
        filters.append({"field": "expiration", "operator": "lte", "value": expires_before})

    if expires_after:
        filters.append({"field": "expiration", "operator": "gte", "value": expires_after})

    api_keys = client.get_api_keys({"filters": filters})
    readable_output = tableToMarkdown(
        name="API Keys",
        t=api_keys,
        headers=["id", "roles", "created_by", "creation_time", "expiration", "comment"],
        date_fields=["creation_time", "expiration"],
        removeNull=True,
        headerTransform=string_to_table_header,
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.APIKeyData",
        outputs=api_keys,
        outputs_key_field="id",
        raw_response=api_keys,
    )


def api_key_delete_command(client: Client, args: Dict[str, Any]) -> CommandResults:
    """
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Delete-API-keys
    Deletes the specified API keys.
    Args:
        client (Client): The Cortex XDR client.
        args (dict): The command arguments.
    Returns:
        CommandResults: The results of the command.
    """
    api_ids = [int(x) for x in argToList(args.get("api_id", []))] or None
    request_data = {"filters": [{"field": "id", "operator": "in", "value": api_ids}]}
    client.delete_api_keys(request_data=request_data)
    return CommandResults(readable_output="API Keys deleted successfully.")


def get_asset_list_command(client: Client, args: Dict) -> CommandResults:
    """
    Returns a list of assets.

    Parameters:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - CommandResults: A CommandResults object containing the assets.
    """
    asset_id_list = argToList(args.get("asset_id", ""))
    sort_field = args.get("sort_field", "").lower()
    sort_order = args.get("sort_order", "").upper()
    filter_json = args.get("filter_json", "")
    if filter_json:
        try:
            filter_json = json.loads(filter_json)
        except ValueError:
            raise DemistoException("Unable to parse 'filter_json'. Please use the JSON format.")
    limit = arg_to_number(args.get("limit")) or 50
    page_size = arg_to_number(args.get("page_size")) or limit
    page = arg_to_number(args.get("page")) or 0

    assets = []
    if asset_id_list:
        for asset_id in asset_id_list:
            assets.extend(client.get_asset(asset_id))
    else:
        request_data: Dict[str, Any] = {
            "request_data": {
                "search_from": page * page_size,
                "search_to": (page + 1) * page_size,
            }
        }
        if filter_json:
            request_data["request_data"]["filters"] = filter_json
        if sort_field:
            request_data["request_data"]["sort"] = [{"FIELD": sort_field, "ORDER": sort_order or "ASC"}]
        assets = client.list_assets(request_data=request_data)

    readable_assets = []
    for asset in assets:
        readable_asset = {
            "ID": asset.get("xdm.asset.id"),
            "Name": asset.get("xdm.asset.name"),
            "Critical Cases Count": asset.get("xdm.asset.related_issues.critical_assets"),
            "Critical Issues Count": asset.get("xdm.asset.related_issues.critical_issues"),
        }
        if asset.get("xdm.asset.first_observed"):
            readable_asset["First Observed"] = timestamp_to_datestring(asset.get("xdm.asset.first_observed"))
        if asset.get("xdm.asset.last_observed"):
            readable_asset["Last Observed"] = timestamp_to_datestring(asset.get("xdm.asset.last_observed"))
        readable_assets.append(readable_asset)

    readable_output = tableToMarkdown(
        name="Cortex XDR Assets",
        t=readable_assets,
        headers=["ID", "Name", "First Observed", "Last Observed", "Critical Cases Count", "Critical Issues Count"],
        removeNull=True,
    )

    assets = replace_dots_in_keys(assets)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.Asset",
        outputs_key_field="xdm_asset_id",
        outputs=assets,
        raw_response=assets,
    )


def get_asset_schema_command(client: Client, args: Dict) -> CommandResults:
    """
    Gets the schema of the asset inventory.

    Parameters:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments (not in use).

    Returns:
    - CommandResults: A CommandResults object containing the asset schema.
    """
    schema = client.get_asset_schema()
    readable_output = tableToMarkdown(
        name="Cortex XDR Asset Schema",
        t=schema,
        headerTransform=string_to_table_header,
        headers=["field_pretty_name", "field_name", "field_type"],
        removeNull=True,
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.AssetSchema",
        outputs=schema,
        outputs_key_field="field_name",
        raw_response=schema,
    )


def get_asset_schema_field_options_command(client: Client, args: Dict) -> CommandResults:
    """
    Gets the enum values of a specified field in the asset schema.

    Parameters:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - CommandResults: A CommandResults object containing the field options.
    """
    field_name = args.get("field_name", "")
    options = client.get_asset_schema_field_options(field_name)

    readable_output = tableToMarkdown(
        name=f"Cortex XDR Asset Schema Options for {field_name}",
        t=options,
        headerTransform=string_to_table_header,
        removeNull=True,
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.AssetSchema",
        outputs_key_field="field_name",
        outputs={"field_name": field_name, "options": options},
        raw_response=options,
    )


def create_asset_group_command(client: Client, args: Dict) -> CommandResults:
    """
    Creates an asset group.

    Parameters:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - CommandResults: A CommandResults object containing the created asset group.
    """
    group_name = args.get("group_name", "")
    group_type = args.get("group_type", "")
    group_description = args.get("group_description", "")
    membership_predicate_json = args.get("membership_predicate_json", "")
    if membership_predicate_json:
        try:
            membership_predicate_json = json.loads(membership_predicate_json)
        except ValueError:
            raise DemistoException("Unable to parse 'membership_predicate_json'. Please use the JSON format.")

    update_data = assign_params(
        group_name=group_name,
        group_type=group_type,
        group_description=group_description,
    )

    request_data = {"request_data": {"asset_group": update_data}}
    if membership_predicate_json:
        request_data["request_data"]["asset_group"]["membership_predicate"] = membership_predicate_json

    res = client.create_asset_group(request_data=request_data)

    return CommandResults(readable_output="Asset group created successfully", raw_response=res)


def delete_asset_group_command(client: Client, args: Dict) -> CommandResults:
    """
    Deletes an asset group.

    Parameters:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - CommandResults: A CommandResults object.
    """
    group_id = args.get("group_id", "")
    client.delete_asset_group(group_id)
    return CommandResults(readable_output="Asset group deleted successfully.")


def list_asset_groups_command(client: Client, args: Dict) -> CommandResults:
    """
    Returns a list of asset groups.

    Parameters:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - CommandResults: A CommandResults object containing the asset groups.
    """
    sort_field = args.get("sort_field", "").upper()
    sort_order = args.get("sort_order", "").upper()
    filter_json = args.get("filter_json", "")
    if filter_json:
        try:
            filter_json = json.loads(filter_json)
        except ValueError:
            raise DemistoException("Unable to parse 'filter_json'. Please use the JSON format.")
    limit = arg_to_number(args.get("limit")) or 50
    page_size = arg_to_number(args.get("page_size")) or limit
    page = arg_to_number(args.get("page")) or 0

    request_data: Dict[str, Any] = {
        "request_data": {
            "search_from": page * page_size,
            "search_to": (page + 1) * page_size,
        }
    }
    if filter_json:
        request_data["request_data"]["filters"] = filter_json
    if sort_field:
        request_data["request_data"]["sort"] = [{"FIELD": sort_field, "ORDER": sort_order or "ASC"}]

    groups = client.list_asset_groups(request_data=request_data)

    readable_groups = []
    for group in groups:
        readable_asset = {
            "ID": group.get("XDM.ASSET_GROUP.ID"),
            "Name": group.get("XDM.ASSET_GROUP.NAME"),
            "Type": group.get("XDM.ASSET_GROUP.TYPE"),
            "Description": group.get("XDM.ASSET_GROUP.DESCRIPTION"),
        }
        readable_groups.append(readable_asset)

    readable_output = tableToMarkdown(
        name="Cortex XDR Asset Groups",
        t=readable_groups,
        headers=["ID", "Name", "Type", "Description"],
        headerTransform=string_to_table_header,
        removeNull=True,
    )

    groups = replace_dots_in_keys(groups)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.AssetGroup",
        outputs_key_field="XDM_ASSET_GROUP_ID",
        outputs=groups,
        raw_response=groups,
    )


def update_asset_group_command(client: Client, args: Dict) -> CommandResults:
    """
    Updates an asset group.

    Parameters:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - CommandResults: A CommandResults object.
    """
    group_id = args.get("group_id", "")
    group_name = args.get("group_name", "")
    group_type = args.get("group_type", "")
    group_description = args.get("group_description", "")
    membership_predicate_json = args.get("membership_predicate_json", "")
    if membership_predicate_json:
        try:
            membership_predicate_json = json.loads(membership_predicate_json)
        except ValueError:
            raise DemistoException("Unable to parse 'membership_predicate_json'. Please use the JSON format.")

    update_data = assign_params(
        group_name=group_name,
        group_type=group_type,
        group_description=group_description,
        membership_predicate=membership_predicate_json,
    )
    request_data = {"request_data": {"asset_group": update_data}}
    client.update_asset_group(group_id, request_data=request_data)

    return CommandResults(readable_output="Asset group updated successfully")


def get_vulnerability_details_command(client: Client, args: Dict) -> CommandResults:
    """
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Vulnerabilities
    Gets vulnerability details by ID.
    Args:
        client (Client): The Cortex XDR client.
        args (Dict): The command arguments.
    Returns:
        CommandResults: The command results.
    """
    vulnerability_id = args.get("vulnerability_id", "")
    response = client.get_vulnerability_details(vulnerability_id)

    hr_data = {
        "Vulnerability ID": response.get("vulnerabilityID"),
        "Description": response.get("description"),
        "Score": response.get("cvss", {}).get("score"),
        "Publish Date": arg_to_timestamp(response.get("publishedDate"), "publishedDate")
        if response.get("publishedDate")
        else None,
    }

    readable_output = tableToMarkdown(
        name="Vulnerability Details",
        t=hr_data,
        headers=["Vulnerability ID", "Description", "Score", "Publish Date"],
        removeNull=True,
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.Vulnerability",
        outputs_key_field="vulnerabilityID",
        outputs=response,
        raw_response=response,
    )


def endpoint_triage_preset_list_command(client: Client) -> CommandResults:
    """
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Get-triage-presets
    Gets triage presets.
    Args:
        client (Client): The Cortex XDR client.
    Returns:
        CommandResults: The command results.
    """
    presets: list = client.get_triage_presets()
    readable_output = tableToMarkdown(
        name="Endpoint Triage Presets",
        t=presets,
        headers=["name", "uuid", "os", "type", "created_by", "description"],
        headerTransform=string_to_table_header,
        removeNull=True,
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.EndpointTriagePreset",
        outputs=presets,
        outputs_key_field="uuid",
        raw_response=presets,
    )


def healthcheck_run_command(client: Client) -> CommandResults:
    """
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/System-Health-Check
    Runs a system health check.
    Args:
        client (Client): The Cortex XDR client.
    Returns:
        CommandResults: The command results.
    """
    response = client.run_healthcheck()
    status = response.get("status", "unknown")

    return CommandResults(
        readable_output=f"**Cortex XDR health status: {status}**",
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.HealthStatus",
        outputs=response,
        raw_response=response,
    )


def endpoint_triage_command(client: Client, args: Dict) -> CommandResults:
    """
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Initiate-Forensics-Triage
    Initiates forensics triage on endpoints.
    Args:
        client (Client): The Cortex XDR client.
        args (Dict): The command arguments.
    Returns:
        CommandResults: The command results.
    """
    agent_ids = argToList(args.get("endpoint_id"))
    collector_uuid = args.get("collector_uuid")

    request_data: Dict[str, Any] = {"agent_ids": agent_ids}
    if collector_uuid:
        request_data["collector_uuid"] = collector_uuid

    raw_response = client.triage_endpoint({"request_data": request_data})

    readable_output = tableToMarkdown(
        name="Triage Endpoint Results",
        t=raw_response,
        headers=["TRIAGE_ID", "SUCCESSFUL_AGENT_IDS", "UNSUCCESSFUL_AGENT_IDS"],
        headerTransform=string_to_table_header,
        removeNull=True,
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.EndpointTriage",
        outputs=raw_response,
        outputs_key_field="EndpointTriage",
        raw_response=raw_response,
    )


def automation_script_create_command(client: Client, args: Dict) -> CommandResults:
    """
    Creates or updates an automation script by uploading a file.
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Insert-or-update-a-script

    Args:
        client (Client): The Cortex XDR client.
        args (dict): The command arguments.

    Returns:
        CommandResults: The results of the command.
    """
    entry_id = args.get("entry_id")
    file_info = demisto.getFilePath(entry_id)

    file_path = file_info.get("path", "")
    file_name = file_info.get("name", "")
    demisto.debug(f"Got file info {file_info}")

    with open(file_path, "rb") as f:
        file_content = f.read()

    files = {"file": (file_name, file_content)}
    client.create_automation_script(files)
    return CommandResults(readable_output="Automation script created successfully.")


def automation_script_get_command(client: Client, args: Dict) -> dict:
    """
    Gets an automation script and returns it as a file.
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Get-a-script

    Args:
        client (Client): The Cortex XDR client.
        args (dict): The command arguments.

    Returns:
        dict: A file result dictionary.
    """
    field = args.get("field", "")
    value = args.get("value", "")

    request_data = {"request_data": {"filter": {"field": field, "value": value}}}
    file_content = client.get_automation_script(request_data)
    return fileResult(filename=f"automation_script_{value}", data=file_content)


def automation_script_delete_command(client: Client, args: Dict) -> CommandResults:
    """
    Deletes an automation script.
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Delete-API-keys

    Args:
        client (Client): The Cortex XDR client.
        args (dict): The command arguments.

    Returns:
        CommandResults: The results of the command.
    """
    field = args.get("field", "")
    value = args.get("value", "")

    request_data = {"request_data": {"filter": {"field": field, "value": value}}}
    client.delete_automation_script(request_data)
    return CommandResults(readable_output="Automation script deleted successfully.")


def automation_playbook_create_command(client: Client, args: Dict) -> CommandResults:
    """
    Creates or updates an automation playbook by uploading a file.
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Insert-or-update-playbooks

    Args:
        client (Client): The Cortex XDR client.
        args (dict): The command arguments.

    Returns:
        CommandResults: The results of the command.
    """
    entry_id = args.get("entry_id")
    file_info = demisto.getFilePath(entry_id)

    demisto.debug(f"Got file info {file_info}")
    file_path = file_info.get("path", "")
    file_name = file_info.get("name", "")

    with open(file_path, "rb") as f:
        file_content = f.read()

    files = {"file": (file_name, file_content)}
    client.create_automation_playbook(files)
    return CommandResults(readable_output="Automation playbook created successfully.")


def automation_playbook_get_command(client: Client, args: Dict) -> dict:
    """
    Gets an automation playbook and returns it as a file.
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Get-a-playbook

    Args:
        client (Client): The Cortex XDR client.
        args (dict): The command arguments.

    Returns:
        dict: A file result dictionary.
    """
    field = args.get("field", "")
    value = args.get("value", "")

    request_data = {"request_data": {"filter": {"field": field, "value": value}}}
    file_content = client.get_automation_playbook(request_data)
    return fileResult(filename=f"automation_playbook_{value}", data=file_content)


def automation_playbook_delete_command(client: Client, args: Dict) -> CommandResults:
    """
    Deletes an automation playbook.
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Delete-a-playbook

    Args:
        client (Client): The Cortex XDR client.
        args (dict): The command arguments.

    Returns:
        CommandResults: The results of the command.
    """
    field = args.get("field", "")
    value = args.get("value", "")
    request_data = {"request_data": {"filter": {"field": field, "value": value}}}
    client.delete_automation_playbook(request_data)
    return CommandResults(readable_output="Automation playbook deleted successfully.")


def normalize_case_data_record(incident_record: Dict[str, Any]) -> Dict[str, Any]:
    """
    Normalizes a single record returned by the get_multiple_incidents_extra_data endpoint
    into the case-shaped output used by the xdr-case-list command.

    Args:
    - incident_record (dict): A single record from the endpoint, of the form
      {"incident": {...}, "alerts": {...}, "file_artifacts": {...}, "network_artifacts": {...}}.
      Flat records (without an "incident" wrapper) are also supported.

    Returns:
    - dict: The normalized case record.
    """
    incident = incident_record.get("incident", incident_record)

    case: dict[str, Any] = {}
    for field, value in incident.items():
        case[INCIDENT_TO_CASE_FIELD_MAP.get(field, field)] = value

    case_id = case.get("case_id")

    nested_data_map = {
        "alerts": "Issues",
        "file_artifacts": "FileArtifacts",
        "network_artifacts": "NetworkArtifacts",
    }
    for source_key, case_key in nested_data_map.items():
        records = dict_safe_get(incident_record, [source_key, "data"], default_return_value=[], return_type=list)
        if records:
            for record in records:
                if case_key == "Issues":
                    if "alert_id" in record:
                        record["issue_id"] = record.pop("alert_id")
                    host_ip = record.get("host_ip")
                    record["host_ip_list"] = host_ip.split(",") if host_ip else []
                record.setdefault("case_id", case_id)
            case[case_key] = records

    return case


def case_list_command(client: Client, args: Dict[str, Any]) -> CommandResults:
    """
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Retrieve-cases-based-on-filters
    Returns a list of cases.

    Args:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - CommandResults: A CommandResults object.
    """
    case_ids = argToList(args.get("case_id"))
    case_domains = argToList(args.get("case_domain"))
    severities = argToList(args.get("severity"))
    statuses = argToList(args.get("status"))
    alert_sources = argToList(args.get("alert_sources"))
    created_before = arg_to_timestamp(args.get("created_before"), "created_before") if args.get("created_before") else None
    created_after = arg_to_timestamp(args.get("created_after"), "created_after") if args.get("created_after") else None
    sort_field = args.get("sort_field")
    sort_order = args.get("sort_order")
    page = arg_to_number(args.get("page"))
    page_size = arg_to_number(args.get("page_size"))
    manual_pagination = page is not None or page_size is not None
    limit = arg_to_number(args.get("limit")) or 50

    if manual_pagination:
        page = page or 0
        page_size = page_size or limit
        search_from = page * page_size
        search_to = (page + 1) * page_size
    else:
        search_from = 0
        search_to = limit
    extra_data = argToBoolean(args.get("extra_data", False))

    if extra_data:
        return case_list_with_extra_data(
            client=client,
            case_ids=case_ids,
            statuses=statuses,
            alert_sources=alert_sources,
            created_after=created_after,
            created_before=created_before,
            sort_field=sort_field,
            sort_order=sort_order,
            search_from=search_from,
            search_to=search_to,
        )

    filters = []
    if case_ids:
        try:
            converted_ids = list(map(int, case_ids))
            filters.append({"field": "case_id", "operator": "in", "value": converted_ids})
        except ValueError:
            raise DemistoException(f"Invalid case IDs: {case_ids}. Case IDs must be a comma-separated list of integers.")
    if case_domains:
        filters.append({"field": "case_domain", "operator": "in", "value": case_domains})
    if severities:
        filters.append({"field": "severity", "operator": "in", "value": severities})
    if statuses:
        filters.append({"field": "status_progress", "operator": "in", "value": statuses})
    if created_before:
        filters.append({"field": "creation_time", "operator": "lte", "value": created_before})
    if created_after:
        filters.append({"field": "creation_time", "operator": "gte", "value": created_after})

    request_data = {
        "search_from": search_from,
        "search_to": search_to,
        "filters": filters,
    }
    if sort_field:
        request_data["sort"] = {"field": sort_field, "keyword": sort_order or "desc"}
    else:
        request_data["sort"] = {}

    cases = client.search_cases({"request_data": request_data})

    readable_output = tableToMarkdown(
        name="Cortex XDR Cases",
        t=cases,
        headers=["case_id", "case_name", "case_domain", "creation_time", "modification_time", "description"],
        date_fields=["creation_time", "modification_time"],
        headerTransform=string_to_table_header,
        removeNull=True,
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.Case",
        outputs_key_field="case_id",
        outputs=cases,
        raw_response=cases,
    )


def case_list_with_extra_data(
    client: Client,
    case_ids: List[str],
    statuses: List[str],
    created_after: Optional[Union[int, float]],
    created_before: Optional[Union[int, float]],
    sort_field: Optional[str],
    sort_order: Optional[str],
    search_from: int,
    search_to: int,
    alert_sources: Optional[List[str]] = None,
) -> CommandResults:
    mapped_sort_field = {
        "case_id": "incident_id",
        "creation_time": "creation_time",
    }.get(sort_field or "")

    raw_records = client.get_multiple_incidents_extra_data(
        exclude_artifacts=False,
        incident_id_list=case_ids,
        statuses=statuses,
        alert_sources=alert_sources or [],
        gte_creation_time_milliseconds=arg_to_number(created_after) or 0,
        lte_creation_time_milliseconds=arg_to_number(created_before) or 0,
        sort_field=mapped_sort_field,
        sort_order=sort_order,
        search_from=search_from,
        limit=search_to,
    )

    cases = [normalize_case_data_record(record) for record in raw_records]

    readable_output = tableToMarkdown(
        name="Cortex XDR Cases",
        t=cases,
        headers=["case_id", "case_name", "case_domain", "creation_time", "modification_time", "description"],
        date_fields=["creation_time", "modification_time"],
        headerTransform=string_to_table_header,
        removeNull=True,
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.Case",
        outputs_key_field="case_id",
        outputs=cases,
        raw_response=raw_records,
    )


def case_update_command(client: Client, args: Dict[str, Any]) -> CommandResults:
    """
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Update-existing-case
    Updates an existing case via the public_api/v1/case/update/{case-id} endpoint.

    Maps user-friendly argument values to the exact API strings and enforces the
    API's conditional rules client-side:
      - resolve_reason / resolve_comment are only valid when status is "Resolved".
      - resolving (status "Resolved") requires a resolve_reason.
      - at least one valid field must be sent (an empty update_data returns 400).

    Args:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - CommandResults: A CommandResults object.
    """
    # Maps friendly status inputs to the exact API strings expected by status_progress.
    status_mapper = {
        "new": "New",
        "in_progress": "In Progress",
        "in progress": "In Progress",
        "under_investigation": "In Progress",
        "resolved": "Resolved",
    }
    # Maps snake_case resolve reasons to the exact API strings (all six supported).
    resolve_reason_mapper = {
        "resolved_known_issue": "Resolved - Known Issue",
        "resolved_duplicate": "Resolved - Duplicate Case",
        "resolved_false_positive": "Resolved - False Positive",
        "resolved_true_positive": "Resolved - True Positive",
        "resolved_security_testing": "Resolved - Security Testing",
        "resolved_other": "Resolved - Other",
    }

    case_id = args.get("case_id", "")  # required

    status_arg = args.get("status", "")
    if status_arg:
        status = status_mapper.get(status_arg.strip().lower())
        if not status:
            raise DemistoException(f"Invalid status '{status_arg}'. Supported values are: New, In Progress, Resolved.")
    else:
        status = None

    resolve_reason_arg = args.get("resolve_reason")
    if resolve_reason_arg:
        resolve_reason = resolve_reason_mapper.get(resolve_reason_arg.strip().lower())
        if not resolve_reason:
            raise DemistoException(
                f"Invalid resolve_reason '{resolve_reason_arg}'. Supported values are: "
                f"{', '.join(sorted(resolve_reason_mapper))}."
            )
    else:
        resolve_reason = None

    resolve_comment = args.get("resolve_comment")
    user_severity = args.get("user_severity")
    assigned_user = args.get("assigned_user")
    notes = args.get("notes")
    custom_fields_arg = args.get("custom_fields")

    is_resolving = status == "Resolved"

    # Enforce the API's conditional rules client-side with clear error messages.
    if (resolve_reason or resolve_comment) and not is_resolving:
        raise DemistoException(
            "The 'resolve_reason' and 'resolve_comment' arguments can only be provided when 'status' is set to 'Resolved'."
        )
    if is_resolving and not resolve_reason:
        raise DemistoException("The 'resolve_reason' argument is required when resolving a case (status 'Resolved').")

    # assign_params drops None / empty values, which keeps null values out of the payload.
    update_data = assign_params(
        status_progress=status,
        resolve_reason=resolve_reason,
        resolve_comment=resolve_comment,
        assigned_user=assigned_user,
        notes=notes,
    )

    # user_severity must allow an explicit empty string "" (used to clear the severity),
    # so it is handled separately to avoid being dropped by assign_params.
    if user_severity is not None:
        update_data["user_severity"] = user_severity

    # custom_fields lets users send tenant-defined fields directly inside update_data.
    # We only validate that the input is a valid JSON object (a dict); field names/values
    # are the user's responsibility and are NOT validated by the integration.
    if custom_fields_arg is not None:
        try:
            parsed_custom_fields = json.loads(custom_fields_arg)
        except (ValueError, TypeError):
            raise DemistoException("The 'custom_fields' argument must be a valid JSON object.")
        if not isinstance(parsed_custom_fields, dict):
            raise DemistoException("The 'custom_fields' argument must be a valid JSON object.")
        # Standard documented fields are authoritative: skip any custom_fields key that
        # collides with a standard field already set in update_data (no silent override).
        for key, value in parsed_custom_fields.items():
            if key in update_data:
                continue
            update_data[key] = value

    if not update_data:
        raise DemistoException(
            "No fields to update were provided. Provide at least one of: status, resolve_reason, "
            "resolve_comment, user_severity, assigned_user, notes, custom_fields."
        )

    client.update_case(case_id, request_data={"request_data": {"update_data": update_data}})

    return CommandResults(readable_output=f"Case {case_id} updated successfully")


def case_artifact_list_command(client: Client, args: Dict[str, Any]) -> List[CommandResults]:
    """
    API Docs: https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Retrieve-Case-Artifacts-by-Case-Id
    Retrieves artifacts for a specific case.
    Args:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - List[CommandResults]: A list of CommandResults objects.
    """
    case_id = args.get("case_id", "")
    artifacts = client.get_case_artifacts(case_id)
    if isinstance(artifacts, list) and len(artifacts) > 0:
        artifacts = artifacts[0]

    network_artifacts = artifacts.get("network_artifacts", {}).get("DATA", [])
    file_artifacts = artifacts.get("file_artifacts", {}).get("DATA", [])

    command_results = []

    if network_artifacts:
        command_results.append(
            CommandResults(
                readable_output=tableToMarkdown(
                    name=f"Network Artifacts for Case {case_id}",
                    t=network_artifacts,
                    headerTransform=string_to_table_header,
                    removeNull=True,
                ),
                outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.CaseNetworkArtifact",
                outputs=network_artifacts,
                raw_response=network_artifacts,
            )
        )

    if file_artifacts:
        command_results.append(
            CommandResults(
                readable_output=tableToMarkdown(
                    name=f"File Artifacts for Case {case_id}",
                    t=file_artifacts,
                    headerTransform=string_to_table_header,
                    removeNull=True,
                ),
                outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.CaseFileArtifact",
                outputs=file_artifacts,
                raw_response=file_artifacts,
            )
        )

    if not command_results:
        command_results.append(CommandResults(readable_output=f"No artifacts found for case {case_id}"))

    return command_results


def list_issues_command(client: Client, args: Dict) -> CommandResults:
    """
    Returns a list of issues.

    Parameters:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - CommandResults: A CommandResults object containing the issues.
    """
    # Issues with an 'INFO' severity level are filtered out and will not be displayed in the UI
    filters = []
    if issue_ids := argToList(args.get("issue_id")):
        try:
            converted_ids = [int(i) for i in issue_ids]
            filters.append({"field": "id", "operator": "in", "value": converted_ids})
        except (ValueError, TypeError):
            raise DemistoException("Invalid Issue ID provided. Please ensure all IDs are numbers.")
    filter_mappings = {
        "external_id": "external_id",
        "detection_method": "detection.method",
        "domain": "issue_domain",
        "severity": "severity",
    }
    for arg_name, api_field in filter_mappings.items():
        if values := argToList(args.get(arg_name)):
            filters.append({"field": api_field, "operator": "in", "value": values})
    if insert_time := args.get("insert_time"):
        timestamp = arg_to_timestamp(insert_time, arg_name="insert_time")
        filters.append({"field": "_insert_time", "operator": "gte", "value": timestamp})
    if status := argToList(args.get("status")):
        mapped_statuses = [ISSUE_STATUSES_MAP.get(s) for s in status if s in ISSUE_STATUSES_MAP]
        filters.append({"field": "status.progress", "operator": "in", "value": mapped_statuses})

    limit = arg_to_number(args.get("limit")) or 50
    page_size = arg_to_number(args.get("page_size")) or limit
    page = arg_to_number(args.get("page")) or 0

    request_data: Dict[str, Any] = {
        "request_data": {
            "search_from": page * page_size,
            "search_to": (page + 1) * page_size,
        }
    }

    if filters:
        request_data["request_data"]["filters"] = filters

    if sort_field := args.get("sort_field"):
        sort_order = args.get("sort_order", "asc").lower()
        if sort_field == "issue_id":  # converting issue_id to id as the api expects
            sort_field = "id"
        request_data["request_data"]["sort"] = {"field": sort_field, "keyword": sort_order}

    request_data["request_data"]["include_fields"] = ["custom_fields", "normalized_fields"]

    issues = client.list_issues(request_data)
    hr_issues = [
        {
            "ID": issue.get("id"),
            "Name": issue.get("name"),
            "Type": issue.get("type"),
            "Severity": issue.get("severity"),
            "Status": issue.get("status.progress"),
            "Description": issue.get("description"),
        }
        for issue in issues
    ]

    readable_output = tableToMarkdown(
        name="Issues",
        t=hr_issues,
        headers=["ID", "Name", "Type", "Severity", "Status", "Description"],
        removeNull=True,
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.Issue",
        outputs_key_field="id",
        outputs=issues,
        raw_response=issues,
    )


def create_issue_command(client: Client, args: Dict) -> CommandResults:
    """
    Creates a new issue.

    Parameters:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - CommandResults: A CommandResults object containing the created issue.
    """
    # Issues with an 'INFO' severity level are filtered out and will not be displayed in the UI
    issue_data = {
        # Required
        "name": args.get("name"),
        "description": args.get("description"),
        "observation_time": arg_to_timestamp(args.get("observation_time"), arg_name="observation_time"),
        "issue_domain": args.get("domain"),
        "category": args.get("category"),
        "severity": args["severity"].upper(),
        # Optional
        "asset_ids": argToList(args.get("asset_id")),
        "mitre_tactic": argToList(args.get("mitre_tactic")),
        "mitre_technique": argToList(args.get("mitre_technique")),
        "type": args.get("type"),
        "extended_description": args.get("extended_description"),
        "impact": args.get("impact"),
        "tags": args.get("tags"),
        "is_excluded": argToBoolean(args.get("is_excluded")) if args.get("is_excluded") is not None else None,
        "is_starred": argToBoolean(args.get("is_starred")) if args.get("is_starred") is not None else None,
        "assigned_to": args.get("assigned_to"),
        "assigned_to_pretty": args.get("assigned_to_pretty"),
    }

    for field in ["normalized_fields_json", "custom_fields_json"]:
        field_json = args.get(field)
        try:
            issue_data[field] = json.loads(field_json) if field_json else {}
        except (ValueError, TypeError):
            raise DemistoException(f"Invalid JSON format in field: {field}")

    result = client.create_issue({"request_data": {"issue": issue_data}})

    readable_output = tableToMarkdown(name="Created Issue", t=result, headerTransform=string_to_table_header, removeNull=True)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix=f"{INTEGRATION_CONTEXT_BRAND}.Issue",
        outputs_key_field="external_id",
        outputs=result,
        raw_response=result,
    )


def update_issue_command(client: Client, args: Dict) -> CommandResults:
    """
    Updates an existing issue.

    Parameters:
    - client (Client): The client to use for the request.
    - args (dict): The command arguments.

    Returns:
    - CommandResults: A CommandResults object.
    """
    update_data = assign_params(
        severity=args["severity"].upper() if args.get("severity") else None,
    )
    if status := ISSUE_STATUSES_MAP.get(args.get("status", "")):
        update_data["status"] = status
    if resolution_reason := ISSUE_REASON_MAP.get(args.get("resolve_reason", "")):
        update_data["status_resolution_reason"] = resolution_reason
    if resolution_comment := args.get("resolve_comment"):
        update_data["status_resolution_comment"] = resolution_comment

    issue_id = args.get("issue_id", "")
    if not str(issue_id).isdigit():
        raise DemistoException(f"'{issue_id}' is not a valid numeric Issue ID.")

    request_data = {"request_data": {"update_data": update_data}}
    client.update_issue(issue_id, request_data)
    return CommandResults(readable_output=f"Issue with ID {issue_id} updated successfully")


def main():  # pragma: no cover
    """
    Executes an integration command
    """
    command = demisto.command()
    params = demisto.params()
    LOG(f"Command being called is {command}")
    # using two different credentials object as they both fields need to be encrypted
    first_fetch_time = params.get("fetch_time", "3 days")
    base_url = urljoin(params.get("url"), "/public_api/v1")
    proxy = params.get("proxy")
    verify_cert = not params.get("insecure", False)
    statuses = params.get("status")
    alert_sources = argToList(params.get("alert_sources"))
    starred = True if params.get("starred") else None
    starred_incidents_fetch_window = params.get("starred_incidents_fetch_window", "3 days")
    exclude_artifacts = argToBoolean(params.get("exclude_fields", True))
    excluded_alert_fields = argToList(params.get("excluded_alert_fields"))
    excluded_alert_fields, remove_nulls_from_alerts = handle_excluded_data_from_alerts_param(excluded_alert_fields)
    xdr_delay = arg_to_number(params.get("xdr_delay")) or 1
    try:
        timeout = int(params.get("timeout", 120))
    except ValueError as e:
        demisto.debug(f"Failed casting timeout parameter to int, falling back to 120 - {e}")
        timeout = 120
    try:
        max_fetch = int(params.get("max_fetch", 10))
    except ValueError as e:
        demisto.debug(f"Failed casting max fetch parameter to int, falling back to 10 - {e}")
        max_fetch = 10

    client = Client(base_url=base_url, proxy=proxy, verify=verify_cert, timeout=timeout, params=params)

    args = demisto.args()
    args["integration_context_brand"] = INTEGRATION_CONTEXT_BRAND
    args["integration_name"] = INTEGRATION_NAME
    try:
        if command == "test-module":
            client.test_module(first_fetch_time)
            demisto.results("ok")

        elif command == "fetch-incidents":
            integration_instance = demisto.integrationInstance()
            last_run = demisto.getLastRun().get("next_run", {})
            demisto.debug(f"Before starting a new cycle of fetch incidents\n{last_run=}\n{integration_instance=}")
            next_run, incidents = fetch_incidents(
                client=client,
                first_fetch_time=first_fetch_time,
                integration_instance=integration_instance,
                exclude_artifacts=exclude_artifacts,
                last_run=last_run,
                max_fetch=max_fetch,
                statuses=statuses,
                starred=starred,
                starred_incidents_fetch_window=starred_incidents_fetch_window,
                excluded_alert_fields=excluded_alert_fields,
                remove_nulls_from_alerts=remove_nulls_from_alerts,
                alert_sources=alert_sources,
            )
            demisto.debug(f"Finished a fetch incidents cycle, {next_run=}.Fetched {len(incidents)} incidents.")
            # demisto.debug(f"{incidents=}") # uncomment to debug, otherwise spams the log

            last_run_obj = demisto.getLastRun()
            last_run_obj["next_run"] = next_run
            demisto.debug(f"full next run: {last_run_obj=}")
            demisto.setLastRun(last_run_obj)
            demisto.incidents(incidents)

        elif command == "xdr-get-incidents":
            # This command is Deprecated
            return_outputs(*get_incidents_command(client, args))

        elif command == "xdr-asset-list":
            return_results(get_asset_list_command(client, args))

        elif command == "xdr-asset-schema-get":
            return_results(get_asset_schema_command(client, args))

        elif command == "xdr-asset-schema-field-options-get":
            return_results(get_asset_schema_field_options_command(client, args))

        elif command == "xdr-asset-group-create":
            return_results(create_asset_group_command(client, args))

        elif command == "xdr-asset-group-delete":
            return_results(delete_asset_group_command(client, args))

        elif command == "xdr-asset-group-list":
            return_results(list_asset_groups_command(client, args))

        elif command == "xdr-asset-group-update":
            return_results(update_asset_group_command(client, args))

        elif command == "xdr-get-incident-extra-data":
            return_outputs(*get_incident_extra_data_command(client, args))

        elif command == "xdr-update-incident":
            # This command is Deprecated
            return_outputs(*update_incident_command(client, args))

        elif command == "xdr-get-endpoints":
            return_results(get_endpoints_command(client, args))

        elif command == "xdr-endpoint-alias-change":
            return_results(endpoint_alias_change_command(client, **args))

        elif command == "xdr-insert-parsed-alert":
            return_outputs(*insert_parsed_alert_command(client, args))

        elif command == "xdr-insert-cef-alerts":
            return_outputs(*insert_cef_alerts_command(client, args))

        elif command == "xdr-isolate-endpoint":
            return_results(isolate_endpoint_command(client, args))

        elif command == "xdr-endpoint-isolate":
            polling_args = {**args, "endpoint_id_list": args.get("endpoint_id")}
            return_results(
                run_polling_command(
                    client=client,
                    args=polling_args,
                    cmd="xdr-endpoint-isolate",
                    command_function=isolate_endpoint_command,
                    command_decision_field="action_id",
                    results_function=get_endpoints_command,
                    polling_field="is_isolated",
                    polling_value=["AGENT_ISOLATED"],
                    stop_polling=True,
                )
            )

        elif command == "xdr-unisolate-endpoint":
            return_results(unisolate_endpoint_command(client, args))

        elif command == "xdr-endpoint-unisolate":
            polling_args = {**args, "endpoint_id_list": args.get("endpoint_id")}
            return_results(
                run_polling_command(
                    client=client,
                    args=polling_args,
                    cmd="xdr-endpoint-unisolate",
                    command_function=unisolate_endpoint_command,
                    command_decision_field="action_id",
                    results_function=get_endpoints_command,
                    polling_field="is_isolated",
                    polling_value=[
                        "AGENT_UNISOLATED",
                        "CANCELLED",
                        "ֿPENDING_ABORT",
                        "ABORTED",
                        "EXPIRED",
                        "COMPLETED_PARTIAL",
                        "COMPLETED_SUCCESSFULLY",
                        "FAILED",
                        "TIMEOUT",
                    ],
                    stop_polling=True,
                )
            )

        elif command == "xdr-get-distribution-url":
            return_results(get_distribution_url_command(client, args))

        elif command == "xdr-get-create-distribution-status":
            return_outputs(*get_distribution_status_command(client, args))

        elif command == "xdr-get-distribution-versions":
            return_outputs(*get_distribution_versions_command(client, args))

        elif command == "xdr-create-distribution":
            return_outputs(*create_distribution_command(client, args))

        elif command == "xdr-get-audit-management-logs":
            return_outputs(*get_audit_management_logs_command(client, args))

        elif command == "xdr-get-audit-agent-reports":
            return_outputs(*get_audit_agent_reports_command(client, args))

        elif command == "xdr-quarantine-files":
            return_results(quarantine_files_command(client, args))

        elif command == "xdr-file-quarantine":
            return_results(
                run_polling_command(
                    client=client,
                    args=args,
                    cmd="xdr-file-quarantine",
                    command_function=quarantine_files_command,
                    command_decision_field="action_id",
                    results_function=action_status_get_command,
                    polling_field="status",
                    polling_value=["PENDING", "IN_PROGRESS", "PENDING_ABORT"],
                )
            )

        elif command == "core-quarantine-files":
            polling_args = {**args, "endpoint_id": argToList(args.get("endpoint_id_list"))[0]}
            return_results(
                run_polling_command(
                    client=client,
                    args=polling_args,
                    cmd="core-quarantine-files",
                    command_function=quarantine_files_command,
                    command_decision_field="action_id",
                    results_function=action_status_get_command,
                    polling_field="status",
                    polling_value=["PENDING", "IN_PROGRESS", "PENDING_ABORT"],
                )
            )

        elif command == "xdr-get-quarantine-status":
            return_results(get_quarantine_status_command(client, args))

        elif command == "xdr-restore-file":
            return_results(restore_file_command(client, args))

        elif command == "xdr-file-restore":
            return_results(
                run_polling_command(
                    client=client,
                    args=args,
                    cmd="xdr-file-restore",
                    command_function=restore_file_command,
                    command_decision_field="action_id",
                    results_function=action_status_get_command,
                    polling_field="status",
                    polling_value=["PENDING", "IN_PROGRESS", "PENDING_ABORT"],
                )
            )

        elif command == "xdr-endpoint-scan":
            return_results(endpoint_scan_command(client, args))

        elif command == "xdr-endpoint-scan-execute":
            return_results(
                run_polling_command(
                    client=client,
                    args=args,
                    cmd="xdr-endpoint-scan-execute",
                    command_function=endpoint_scan_command,
                    command_decision_field="action_id",
                    results_function=action_status_get_command,
                    polling_field="status",
                    polling_value=["PENDING", "IN_PROGRESS", "PENDING_ABORT"],
                )
            )

        elif command == "xdr-endpoint-scan-abort":
            return_results(endpoint_scan_abort_command(client, args))

        elif command == "get-mapping-fields":
            return_results(get_mapping_fields_command())

        elif command == "get-remote-data":
            return_results(get_remote_data_command(client, args, excluded_alert_fields, remove_nulls_from_alerts))

        elif command == "update-remote-system":
            return_results(update_remote_system_command(client, args))

        elif command == "xdr-delete-endpoints":
            return_outputs(*delete_endpoints_command(client, args))

        elif command == "xdr-get-policy":
            return_outputs(*get_policy_command(client, args))

        elif command == "xdr-get-endpoint-device-control-violations":
            return_outputs(*get_endpoint_device_control_violations_command(client, args))

        elif command == "xdr-retrieve-files":
            return_results(retrieve_files_command(client, args))

        elif command == "xdr-file-retrieve":
            polling = run_polling_command(
                client=client,
                args=args,
                cmd="xdr-file-retrieve",
                command_function=retrieve_files_command,
                command_decision_field="action_id",
                results_function=action_status_get_command,
                polling_field="status",
                polling_value=["PENDING", "IN_PROGRESS", "PENDING_ABORT"],
            )
            raw = polling.raw_response
            # raw is the response returned by the get-action-status
            if polling.scheduled_command:
                return_results(polling)
                return
            status = raw[0].get("status")  # type: ignore
            if status == "COMPLETED_SUCCESSFULLY":
                file_details_results(client, args, True)
            else:  # status is not in polling value and operation was not COMPLETED_SUCCESSFULLY
                polling.outputs_prefix = (
                    f'{args.get("integration_context_brand", "CoreApiModule")}.RetrievedFiles(val.action_id == obj.action_id)'
                )
                return_results(polling)

        elif command == "xdr-retrieve-file-details":
            file_details_results(client, args, False)

        elif command == "xdr-get-scripts":
            return_outputs(*get_scripts_command(client, args))

        elif command == "xdr-get-script-metadata":
            return_outputs(*get_script_metadata_command(client, args))

        elif command == "xdr-get-script-code":
            return_outputs(*get_script_code_command(client, args))

        elif command == "xdr-action-status-get":
            return_results(action_status_get_command(client, args))

        elif command == "get-modified-remote-data":
            last_run_mirroring: Dict[Any, Any] = get_last_mirror_run() or {}
            demisto.debug(f"before get-modified-remote-data, last run={last_run_mirroring}")

            modified_incidents, next_mirroring_time = get_modified_remote_data_command(
                client=client,
                args=demisto.args(),
                mirroring_last_update=last_run_mirroring.get("mirroring_last_update", ""),
                xdr_delay=xdr_delay,
            )
            last_run_mirroring["mirroring_last_update"] = next_mirroring_time
            set_last_mirror_run(last_run_mirroring)
            demisto.debug(f"after get-modified-remote-data, last run={last_run_mirroring}")
            demisto.debug(f"IDs of modified remote incidents {modified_incidents.modified_incident_ids=}")
            return_results(modified_incidents)

        elif command == "xdr-script-run":  # used with polling = true always
            return_results(script_run_polling_command(args, client))

        elif command == "xdr-run-script":
            return_results(run_script_command(client, args))

        elif command == "xdr-run-snippet-code-script":
            return_results(run_snippet_code_script_command(client, args))

        elif command == "xdr-snippet-code-script-execute":
            return_results(
                run_polling_command(
                    client=client,
                    args=args,
                    cmd="xdr-snippet-code-script-execute",
                    command_function=run_snippet_code_script_command,
                    command_decision_field="action_id",
                    results_function=action_status_get_command,
                    polling_field="status",
                    polling_value=["PENDING", "IN_PROGRESS", "PENDING_ABORT"],
                )
            )

        elif command == "xdr-get-script-execution-status":
            return_results(get_script_execution_status_command(client, args))

        elif command == "xdr-get-script-execution-results":
            return_results(get_script_execution_results_command(client, args))

        elif command == "xdr-get-script-execution-result-files":
            return_results(get_script_execution_result_files_command(client, args))

        elif command == "xdr-get-cloud-original-alerts":
            return_results(get_original_alerts_command(client, args))

        elif command == "xdr-get-alerts":
            # This command is Deprecated, use xdr-issue-list instead.
            return_results(get_alerts_by_filter_command(client, args))

        elif command == "xdr-run-script-execute-commands":
            return_results(run_script_execute_commands_command(client, args))

        elif command == "xdr-script-commands-execute":
            return_results(
                run_polling_command(
                    client=client,
                    args=args,
                    cmd="xdr-script-commands-execute",
                    command_function=run_script_execute_commands_command,
                    command_decision_field="action_id",
                    results_function=action_status_get_command,
                    polling_field="status",
                    polling_value=["PENDING", "IN_PROGRESS", "PENDING_ABORT"],
                )
            )

        elif command == "xdr-run-script-delete-file":
            return_results(run_script_delete_file_command(client, args))

        elif command == "xdr-file-delete-script-execute":
            return_results(
                run_polling_command(
                    client=client,
                    args=args,
                    cmd="xdr-file-delete-script-execute",
                    command_function=run_script_delete_file_command,
                    command_decision_field="action_id",
                    results_function=action_status_get_command,
                    polling_field="status",
                    polling_value=["PENDING", "IN_PROGRESS", "PENDING_ABORT"],
                )
            )

        elif command == "xdr-run-script-file-exists":
            return_results(run_script_file_exists_command(client, args))

        elif command == "xdr-file-exist-script-execute":
            return_results(
                run_polling_command(
                    client=client,
                    args=args,
                    cmd="xdr-file-exist-script-execute",
                    command_function=run_script_file_exists_command,
                    command_decision_field="action_id",
                    results_function=action_status_get_command,
                    polling_field="status",
                    polling_value=["PENDING", "IN_PROGRESS", "PENDING_ABORT"],
                )
            )

        elif command == "xdr-run-script-kill-process":
            return_results((client, args))

        elif command == "xdr-kill-process-script-execute":
            return_results(
                run_polling_command(
                    client=client,
                    args=args,
                    cmd="xdr-kill-process-script-execute",
                    command_function=run_script_kill_process_command,
                    command_decision_field="action_id",
                    results_function=action_status_get_command,
                    polling_field="status",
                    polling_value=["PENDING", "IN_PROGRESS", "PENDING_ABORT"],
                )
            )

        elif command == "endpoint":
            return_results(endpoint_command(client, args))

        elif command == "xdr-get-endpoints-by-status":
            return_results(get_endpoints_by_status_command(client, args))

        elif command == "xdr-blocklist-files":
            return_results(blocklist_files_command(client, args))

        elif command == "xdr-blacklist-files":
            args["prefix"] = "blacklist"
            return_results(blocklist_files_command(client, args))

        elif command == "xdr-allowlist-files":
            return_results(allowlist_files_command(client, args))

        elif command == "xdr-whitelist-files":
            args["prefix"] = "whitelist"
            return_results(allowlist_files_command(client, args))

        elif command == "xdr-remove-blocklist-files":
            return_results(remove_blocklist_files_command(client, args))

        elif command == "xdr-remove-allowlist-files":
            return_results(remove_allowlist_files_command(client, args))

        elif command == "xdr-get-contributing-event":
            return_results(get_contributing_event_command(client, args))

        elif command == "xdr-replace-featured-field":
            return_results(replace_featured_field_command(client, args))

        elif command == "xdr-endpoint-tag-add":
            return_results(add_tag_to_endpoints_command(client, args))

        elif command == "xdr-endpoint-tag-remove":
            return_results(remove_tag_from_endpoints_command(client, args))

        elif command == "xdr-get-tenant-info":
            return_results(get_tenant_info_command(client))

        elif command == "xdr-list-users":
            return_results(list_users_command(client, args))

        elif command == "xdr-list-risky-users":
            return_results(list_risky_users_or_host_command(client, "user", args))

        elif command == "xdr-list-risky-hosts":
            return_results(list_risky_users_or_host_command(client, "host", args))

        elif command == "xdr-list-user-groups":
            return_results(list_user_groups_command(client, args))

        elif command == "xdr-list-roles":
            return_results(list_roles_command(client, args))

        elif command in ("xdr-set-user-role", "xdr-remove-user-role"):
            return_results(change_user_role_command(client, args))

        elif command == "xdr-update-alert":
            # This command is Deprecated, use xdr-issue-update instead.
            return_results(update_alerts_in_xdr_command(client, args))

        elif command == "xdr-bioc-list":
            return_results(bioc_list_command(client, args))

        elif command == "xdr-bioc-create":
            return_results(bioc_create_command(client, args))

        elif command == "xdr-bioc-update":
            return_results(bioc_update_command(client, args))

        elif command == "xdr-bioc-delete":
            return_results(bioc_delete_command(client, args))

        elif command == "xdr-correlation-rule-list":
            return_results(correlation_rule_list_command(client, args))

        elif command == "xdr-correlation-rule-create":
            return_results(correlation_rule_create_command(client, args))

        elif command == "xdr-correlation-rule-update":
            return_results(correlation_rule_update_command(client, args))

        elif command == "xdr-correlation-rule-delete":
            return_results(correlation_rule_delete_command(client, args))

        elif command == "xdr-api-key-list":
            return_results(api_key_list_command(client, args))

        elif command == "xdr-api-key-delete":
            return_results(api_key_delete_command(client, args))

        elif command == "xdr-vulnerability-details-get":
            return_results(get_vulnerability_details_command(client, args))

        elif command == "xdr-healthcheck-run":
            return_results(healthcheck_run_command(client))

        elif command == "xdr-endpoint-triage-preset-list":
            return_results(endpoint_triage_preset_list_command(client))

        elif command == "xdr-endpoint-triage":
            return_results(endpoint_triage_command(client, args))
        elif command == "xdr-automation-script-create":
            return_results(automation_script_create_command(client, args))

        elif command == "xdr-automation-script-get":
            return_results(automation_script_get_command(client, args))

        elif command == "xdr-automation-script-delete":
            return_results(automation_script_delete_command(client, args))

        elif command == "xdr-automation-playbook-create":
            return_results(automation_playbook_create_command(client, args))

        elif command == "xdr-automation-playbook-get":
            return_results(automation_playbook_get_command(client, args))

        elif command == "xdr-automation-playbook-delete":
            return_results(automation_playbook_delete_command(client, args))

        elif command == "xdr-case-list":
            return_results(case_list_command(client, args))

        elif command == "xdr-case-update":
            return_results(case_update_command(client, args))

        elif command == "xdr-case-artifact-list":
            return_results(case_artifact_list_command(client, args))

        elif command == "xdr-issue-list":
            return_results(list_issues_command(client, args))

        elif command == "xdr-issue-create":
            return_results(create_issue_command(client, args))

        elif command == "xdr-issue-update":
            return_results(update_issue_command(client, args))

    except Exception as err:
        return_error(str(err))


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
