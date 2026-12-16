import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from typing import Any
import json
import time
import dateparser  # type: ignore
from datetime import UTC


def _taegis_rate_limit_params_from_dict(params):
    """Parse integration params for API rate-limit retry behavior."""
    if not isinstance(params, dict):
        return True, 3, 5
    en = params.get("api_rate_limit_retry_enabled", True)
    if isinstance(en, str):
        en = str(en).lower() in ("true", "1", "yes")
    try:
        mr = max(0, min(10, int(params.get("api_rate_limit_max_retries", 3))))
    except (ValueError, TypeError):
        mr = 3
    try:
        bd = max(1, min(60, int(params.get("api_rate_limit_base_delay_seconds", 5))))
    except (ValueError, TypeError):
        bd = 5
    return bool(en), mr, bd


def _taegis_credentials_from_params(params):
    """Read the Client ID and Client Secret from the type 9 credentials parameter.

    Both values are stripped: a stray space or newline pasted into either field is invisible
    in the instance settings but breaks HTTP Basic auth, surfacing only as an opaque 401.

    Returns a (client_id, client_secret, missing) tuple, where missing is a human-readable
    label of whichever values are absent, or an empty string when both are present.
    """
    credentials = params.get("credentials") if isinstance(params, dict) else None
    if not isinstance(credentials, dict):
        credentials = {}
    client_id = (credentials.get("identifier") or "").strip()
    client_secret = (credentials.get("password") or "").strip()
    missing = " and ".join(
        label
        for label, value in (("Client ID", client_id), ("Client Secret", client_secret))
        if not value
    )
    return client_id, client_secret, missing


def _taegis_status_code_from_exc(exc):
    res = getattr(exc, "res", None)
    if res is not None:
        sc = getattr(res, "status_code", None) or getattr(res, "status", None)
        if sc is not None:
            try:
                return int(sc)
            except (ValueError, TypeError):
                pass
    return None


def _taegis_is_rate_limit_error(exc):
    if _taegis_status_code_from_exc(exc) == 429:
        return True
    msg = str(exc).lower()
    if (
        " 429" in msg
        or "429 " in msg
        or "status code 429" in msg
        or "status=429" in msg
    ):
        return True
    return "rate limit" in msg or "rate_limit" in msg or "too many requests" in msg


def _taegis_rate_limit_sleep_seconds(exc, base_delay, attempt_index):
    """Seconds to wait before retry attempt_index (0 = first retry after first failure)."""
    res = getattr(exc, "res", None)
    if res is not None and hasattr(res, "headers"):
        ra = res.headers.get("Retry-After") or res.headers.get("retry-after")
        if ra:
            try:
                return max(1, min(120, int(str(ra).strip().split(".")[0])))
            except (ValueError, TypeError):
                pass
    return max(1, min(60, base_delay * (2**attempt_index)))


""" CONSTANTS """


AUTH_ENDPOINT = "/auth/api/v2/auth/token"
GRAPHQL_ENDPOINT = "/graphql"

ALERT_STATUSES = {
    "FALSE_POSITIVE",
    "NOT_ACTIONABLE",
    "OPEN",
    "TRUE_POSITIVE_BENIGN",
    "TRUE_POSITIVE_MALICIOUS",
    "OTHER",
    "SUPPRESSED",
}
ASSET_SEARCH_FIELDS = (
    "endpoint_type",
    "host_id",
    "hostname",
    "investigation_id",
    "ip_address",
    "mac_address",
    "os_family",
    "os_version",
    "sensor_version",
    "username",
)
COMMENT_TYPES = {
    "investigation",
}
INVESTIGATION_STATUSES = {
    "OPEN",
    "ACTIVE",
    "AWAITING_ACTION",
    "SUSPENDED",
    "CLOSED_AUTHORIZED_ACTIVITY",
    "CLOSED_CONFIRMED_SECURITY_INCIDENT",
    "CLOSED_FALSE_POSITIVE_ALERT",
    "CLOSED_INCONCLUSIVE",
    "CLOSED_INFORMATIONAL",
    "CLOSED_NOT_VULNERABLE",
    "CLOSED_THREAT_MITIGATED",
}
INVESTIGATION_TYPES = {
    "SECURITY_INVESTIGATION",
    "INCIDENT_RESPONSE",
    "THREAT_HUNT",
    "MANAGED_XDR_THREAT_HUNT",
    "CTU_THREAT_HUNT",
    "MANAGED_XDR_ELITE_THREAT_HUNT",
    "SECUREWORKS_INCIDENT_RESPONSE",
}
# closeReason is not in UpdateInvestigationV2Input; use closeInvestigation mutation for close + reason
INVESTIGATION_UPDATE_FIELDS = {
    "keyFindings",
    "priority",
    "status",
    "assigneeId",
    "title",
    "type",
    "serviceDeskId",
    "serviceDeskType",
    "tags",
}
SHARELINK_TYPES = {
    "alertId",
    "connectorId",
    "connectionId",
    "endpointDetails",
    "eventId",
    "investigationId",
    "queryId",
    "playbookTemplateId",
    "playbookInstanceId",
    "playbookExecutionId",
}

DEFAULT_FIRST_FETCH_INTERVAL = "1 day"

# Mirroring direction mapping - matches XSOAR mirroring options
MIRROR_DIRECTION = {
    "None": None,
    "Incoming": "In",
    "Outgoing": "Out",
    "Incoming And Outgoing": "Both",
}


""" CLIENT """


class Client(BaseClient):
    """
    Secureworks Taegis XDR Client class for implementing API logic with Taegis
    """

    _auth_header = {"access_token": "None"}

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        base_url: str,
        proxy: bool = False,
        verify: bool = True,
        tenant_id: str = "",
        rate_limit_retry_enabled: bool = True,
        rate_limit_max_retries: int = 3,
        rate_limit_base_delay: int = 5,
    ) -> None:
        super().__init__(base_url=base_url, verify=verify, proxy=proxy)
        self.base_url = base_url
        self._client_id = client_id
        self._client_secret = client_secret
        self.verify = verify
        self.tenant_id = tenant_id
        self._rate_limit_retry_enabled = bool(rate_limit_retry_enabled)
        self._rate_limit_max_retries = max(0, min(10, int(rate_limit_max_retries)))
        self._rate_limit_base_delay = max(1, min(60, int(rate_limit_base_delay)))

    def _http_request_with_rate_limit_retry(self, *args, **kwargs):
        """Call _http_request; on HTTP 429 retry with Retry-After or exponential backoff."""
        if not self._rate_limit_retry_enabled or self._rate_limit_max_retries <= 0:
            return self._http_request(*args, **kwargs)
        max_attempts = 1 + self._rate_limit_max_retries
        last_exc = None
        for attempt in range(max_attempts):
            try:
                return self._http_request(*args, **kwargs)
            except Exception as e:
                last_exc = e
                if attempt >= max_attempts - 1:
                    break
                if not _taegis_is_rate_limit_error(e):
                    raise
                wait_s = _taegis_rate_limit_sleep_seconds(
                    e, self._rate_limit_base_delay, attempt
                )
                demisto.debug(
                    f"TaegisXDRv3: API rate limit (attempt {attempt + 1}/{max_attempts}), sleeping {wait_s}s before retry"
                )
                time.sleep(wait_s)  # pylint: disable=E9003
        raise DemistoException(
            "Taegis XDR API rate limit (HTTP 429) after "
            f"{max_attempts} attempt(s). Wait several minutes or close fewer incidents at once. "
            "Adjust **Retry on Taegis API rate limit**, **Max retries**, or **Base delay** in integration settings "
            f"(Collect, advanced). Original error: {last_exc}"
        )

    def auth(self) -> None:
        """Authenticate to the Taegis API using client_id and client_secret

        See the documentation for obtaining the client ID and secret: https://docs.taegis.secureworks.com/apis/api_authenticate/
        """
        response = self._http_request_with_rate_limit_retry(
            "POST",
            AUTH_ENDPOINT,
            headers={"Content-Type": "application/json"},
            json_data={"grant_type": "client_credentials"},
            auth=(self._client_id, self._client_secret),
        )

        token = response.get("access_token", None)
        self._auth_header = {
            "Authorization": f"Bearer {token}",
            "x-tenant-context": self.tenant_id,
        }

    def graphql_run(self, query: str, variables: dict[str, Any] = None):
        """Perform a GraphQL query

        :type query: ``str``
        :param query: The GraphQL query

        :type variables: ``Dict[str, Any]``
        :param variables: The variables to utilize with the query
        """
        json_data: dict[str, Any] = {"query": query}

        if variables:
            json_data["variables"] = variables

        response = self._http_request_with_rate_limit_retry(
            method="POST",
            url_suffix=GRAPHQL_ENDPOINT,
            json_data=json_data,
            headers=self._auth_header,
        )
        return response

    def test(self) -> dict[str, Any]:
        """
        Get the current API/asset version for testing auth and connectivity
        """
        response = self._http_request_with_rate_limit_retry(
            method="GET",
            url_suffix="/assets/version",
            headers=self._auth_header,
        )
        return response


""" COMMANDS """


def add_evidence_to_investigation_command(client: Client, xdr_base_url: str, args=None):
    """
    Add events or alert evidence to an investigation
    """

    if not args.get("id"):
        raise ValueError("Cannot add evidence to investigation, id cannot be empty")
    if (
        not args.get("alerts")
        and not args.get("events")
        and not args.get("alert_query")
    ):
        raise ValueError(
            "Cannot add evidence to investigation. alerts, events, or alert_query must be defined"
        )

    variables: dict = {
        "input": {
            "investigationId": args.get("id"),
            "alerts": argToList(args.get("alerts")),
            "events": argToList(args.get("events")),
            "alertsSearchQuery": args.get("alert_query", ""),
        }
    }

    fields: str = args.get("fields") or "investigationId"

    query = f"""
    mutation addEvidenceToInvestigation($input: AddEvidenceToInvestigationInput!) {{
      addEvidenceToInvestigation(input: $input) {{
        {fields}
      }}
    }}
    """

    result = client.graphql_run(query=query, variables=variables)
    try:
        investigation = result["data"]["addEvidenceToInvestigation"]
        investigation["url"] = generate_id_url(
            xdr_base_url, "investigations", investigation["investigationId"]
        )
    except (KeyError, TypeError):
        raise ValueError(
            f"Failed to create investigation: {result['errors'][0]['message']}"
        )

    results = CommandResults(
        outputs_prefix="TaegisXDR.InvestigationEvidenceUpdate",
        outputs_key_field="investigationId",
        outputs=investigation,
        readable_output=tableToMarkdown(
            "Taegis Investigation Evidence",
            investigation,
            removeNull=True,
            url_keys=("url"),
        ),
        raw_response=result,
    )

    return results


def create_comment_command(client: Client, xdr_base_url: str, args=None):
    if not args.get("comment"):
        raise ValueError("Cannot create comment, comment cannot be empty")

    if not args.get("id"):
        raise ValueError("Cannot create comment, id cannot be empty")

    fields: str = args.get("fields") or "id"

    query = f"""
    mutation addCommentToInvestigation($input: AddCommentToInvestigationInput!) {{
        addCommentToInvestigation(input: $input) {{
            {fields}
        }}
    }}
    """

    variables = {
        "input": {
            "comment": args.get("comment"),
            "investigationId": args.get("id"),
        }
    }

    result = client.graphql_run(query=query, variables=variables)

    try:
        comment = result["data"]["addCommentToInvestigation"]
    except (KeyError, TypeError):
        raise ValueError(f"Failed to create comment: {result['errors'][0]['message']}")

    results = CommandResults(
        outputs_prefix="TaegisXDR.CommentCreate",
        outputs_key_field="id",
        outputs=comment,
        readable_output=tableToMarkdown(
            "Taegis Comment",
            comment,
            removeNull=True,
        ),
        raw_response=result,
    )

    return results


def create_investigation_command(client: Client, xdr_base_url: str, args=None):
    fields: str = args.get("fields") or "id shortId"
    query = f"""
    mutation ($input: CreateInvestigationInput!) {{
    createInvestigationV2(input: $input) {{
            {fields}
        }}
    }}
    """

    variables = {
        "input": {
            "title": args.get("title"),
            "priority": arg_to_number(args.get("priority", 3)),
            "status": args.get("status", "OPEN"),
            "alerts": argToList(args.get("alerts")),
            "keyFindings": args.get("key_findings", ""),
            "type": args.get("type", "SECURITY_INVESTIGATION"),
            "assigneeId": args.get("assignee_id", "@secureworks"),
            "tags": argToList(args.get("tags")),
        }
    }

    if not _is_valid_assignee_id(variables["input"]["assigneeId"]):
        raise ValueError(
            "assigneeId MUST be '@secureworks', '@customer', 'auth0|...', or a tenant user UUID"
        )
    if variables["input"]["priority"] and not 0 < variables["input"]["priority"] < 5:
        raise ValueError("Priority must be between 1-4")
    if variables["input"]["status"] not in INVESTIGATION_STATUSES:
        raise ValueError(
            f"The provided status, {variables['input']['status']}, is not valid for updating an investigation. "
            f"Supported Status Values: {INVESTIGATION_STATUSES}"
        )
    if variables["input"]["type"] not in INVESTIGATION_TYPES:
        raise ValueError(
            f"The provided type, {variables['input']['type']}, is not valid for updating an investigation. "
            f"Supported Type Values: {INVESTIGATION_TYPES}"
        )
    if not variables["input"]["title"]:
        raise ValueError("Title must be defined")

    result = client.graphql_run(query=query, variables=variables)

    try:
        investigation = result["data"]["createInvestigationV2"]
        investigation["url"] = generate_id_url(
            xdr_base_url, "investigations", investigation["id"]
        )
    except (KeyError, TypeError):
        raise ValueError(
            f"Failed to create investigation: {result['errors'][0]['message']}"
        )

    results = CommandResults(
        outputs_prefix="TaegisXDR.Investigation",
        outputs_key_field="id",
        outputs=investigation,
        readable_output=tableToMarkdown(
            "Taegis Investigation",
            investigation,
            removeNull=True,
            url_keys=("url"),
        ),
        raw_response=result,
    )

    return results


def create_sharelink_command(client: Client, xdr_base_url: str, args=None):
    """
    Create a ShareLink to an investigation or alert
    """

    if not args.get("id"):
        raise ValueError("Cannot create ShareLink, id cannot be empty")
    if not args.get("type"):
        raise ValueError("Cannot create ShareLink, type cannot be empty")
    if args["type"] not in SHARELINK_TYPES:
        raise ValueError(
            f"The provided ShareLink type, {args['type']}, is not valid for creating a ShareLink. "
            f"Supported Type Values: {SHARELINK_TYPES}"
        )

    variables: dict = {
        "sharelink": {
            "linkRef": args["id"],
            "linkType": args["type"],
        }
    }

    if args.get("tenant_id"):
        variables["tenant_id"] = args["tenant_id"]

    fields: str = args.get("fields") or "id createdTime"

    query = f"""
    mutation ($sharelink: ShareLinkCreateInput!) {{
        createShareLink (input: $sharelink) {{
            {fields}
        }}
    }}
    """

    result = client.graphql_run(query=query, variables=variables)
    try:
        link_result = result["data"]["createShareLink"]
    except (KeyError, TypeError):
        raise ValueError(
            f"Failed to create ShareLink: {result['errors'][0]['message']}"
        )

    link_result.update(
        {"url": generate_id_url(xdr_base_url, "share", link_result["id"])}
    )

    results = CommandResults(
        outputs_prefix="TaegisXDR.ShareLink",
        outputs_key_field="id",
        outputs=link_result,
        readable_output=tableToMarkdown(
            "Taegis ShareLink",
            link_result,
            url_keys=("url"),
        ),
        raw_response=result,
    )

    return results


def execute_playbook_command(client: Client, xdr_base_url: str, args=None):
    playbook_id = args.get("id")
    if not playbook_id:
        raise ValueError("Cannot execute playbook, missing playbook_id")

    fields: str = args.get("fields") or "id"
    query = f"""
    mutation executePlaybookInstance(
        $playbookInstanceId: ID!
        $parameters: JSONObject
    ) {{
        executePlaybookInstance(
            playbookInstanceId: $playbookInstanceId
            parameters: $parameters
        ) {{
            {fields}
        }}
    }}
    """

    playbook_inputs = args.get("inputs", {})

    variables = {
        "playbookInstanceId": playbook_id,
        "parameters": playbook_inputs,
    }

    result = client.graphql_run(query=query, variables=variables)

    if not result.get("data"):
        raise ValueError(
            f"Failed to execute playbook: {result['errors'][0]['message']}"
        )

    execution = result["data"]["executePlaybookInstance"]
    execution["url"] = generate_id_url(
        xdr_base_url, "automations/playbook-executions", execution["id"]
    )

    results = CommandResults(
        outputs_prefix="TaegisXDR.Execution",
        outputs_key_field="id",
        outputs=execution,
        readable_output=tableToMarkdown(
            "Taegis Playbook Execution",
            execution,
            removeNull=True,
            url_keys=("url"),
        ),
        raw_response=result,
    )

    return results


def fetch_alerts_command(client: Client, xdr_base_url: str, args=None):
    """
    Fetch a specific alert or a list of alerts based on a CQL Taegis query
    """
    variables: dict = {
        "cql_query": args.get(
            "cql_query", "from alert severity >= 0.4 and status='OPEN'"
        ),
        "limit": arg_to_number(args.get("limit", 10)),
        "offset": arg_to_number(args.get("offset", 0)),
        "ids": args.get("ids", []),  # ["alert://id1", "alert://id2"]
    }
    fields: str = args.get("fields") or """
        status
        reason
        alerts {
            total_results
            list {
                id
                tenant_id
                status
                suppressed
                suppression_rules {
                  id
                  version
                }
                resolution_reason
                attack_technique_ids
                entities{
                  entities
                  relationships{
                    from_entity
                    relationship
                    to_entity
                  }
                }
                metadata {
                  engine {
                    name
                  }
                  creator {
                    detector {
                      version
                      detector_id
                    }
                    rule {
                      rule_id
                      version
                    }
                  }
                  title
                  description
                  confidence
                  severity
                  created_at {
                    seconds
                  }
                }
                investigation_ids {
                  id
                }
                event_ids {
                  id
                  event_data
                }
                sensor_types
            }
        }
    """

    if args.get("ids"):
        field = "alertsServiceRetrieveAlertsById"
        query = f"""
        query alertsServiceRetrieveAlertsById($ids: [String!]) {{
            alertsServiceRetrieveAlertsById(
                in: {{
                    iDs: $ids
                }}
            ) {{
                {fields}
            }}
        }}
        """

        variables["ids"] = argToList(variables["ids"])
    else:
        field = "alertsServiceSearch"
        query = f"""
        query alertsServiceSearch($cql_query: String, $limit: Int, $offset: Int) {{
            alertsServiceSearch(
                in: {{
                    cql_query:$cql_query,
                    offset:$offset,
                    limit:$limit
                }}
            ) {{
                {fields}
            }}
        }}
        """

    result = client.graphql_run(query=query, variables=variables)
    alerts = result["data"][field]["alerts"]["list"]

    for alert in alerts:
        alert.update({"url": generate_id_url(xdr_base_url, "alerts", alert["id"])})

    results = CommandResults(
        outputs_prefix="TaegisXDR.Alerts",
        outputs_key_field="id",
        outputs=alerts,
        readable_output=tableToMarkdown(
            "Taegis Alerts",
            alerts,
            removeNull=True,
            url_keys=("url"),
        ),
        raw_response=result,
    )

    return results


def fetch_assets_command(client: Client, xdr_base_url: str, args=None):
    page = arg_to_number(args.get("page")) or 0
    page_size = arg_to_number(args.get("page_size")) or 10

    variables: dict[str, Any] = {
        "input": {},
        "pagination_input": {
            "limit": page_size,
            "offset": page_size * page,
        },
    }

    # Loop over allowed search fields and add valid search options to the query variables
    for field in ASSET_SEARCH_FIELDS:
        if args.get(field):
            variables["input"][field] = args.get(field).strip()

    fields: str = args.get("fields") or """
        id
        ingestTime
        createdAt
        updatedAt
        deletedAt
        biosSerial
        firstDiskSerial
        systemVolumeSerial
        sensorVersion
        endpointPlatform
        architecture
        osFamily
        osVersion
        osDistributor
        osRelease
        systemType
        osCodename
        kernelRelease
        kernelVersion
        hostnames {
            id
            hostname
        },
        tags {
            key
            tag
        }
        endpointType
        hostId
        sensorId
        """
    query = f"""
    query searchAssetsV2($input: SearchAssetsInput!, $pagination_input: SearchAssetsPaginationInput!) {{
         searchAssetsV2(input: $input, paginationInput:$pagination_input) {{
           assets {{
              {fields}
            }}
          }}
        }}
    """

    result = client.graphql_run(query=query, variables=variables)
    try:
        assets = result["data"]["searchAssetsV2"]["assets"]
    except (KeyError, TypeError):
        raise ValueError(f"Failed to fetch assets: {result['errors'][0]['message']}")

    results = CommandResults(
        outputs_prefix="TaegisXDR.Assets",
        outputs_key_field="id",
        outputs=assets,
        readable_output=tableToMarkdown(
            "Taegis Assets",
            assets,
            removeNull=True,
        ),
        raw_response=result,
    )

    return results


def fetch_comment_command(client: Client, xdr_base_url: str, args=None):
    comment_id = args.get("id")
    if not comment_id:
        raise ValueError("Cannot fetch comment, missing comment_id")

    fields: str = args.get("fields") or """
        author_user {
            id
            family_name
            given_name
            email_normalized
        }
        id
        comment
        modified_at
        deleted_at
        created_at
        parent_id
        parent_type
        """

    query = f"""
    query comment ($comment_id: ID!) {{
        comment(comment_id: $comment_id) {{
            {fields}
        }}
    }}
    """

    variables = {"comment_id": comment_id}

    result = client.graphql_run(query=query, variables=variables)

    try:
        comment = result["data"]["comment"]
    except (KeyError, TypeError):
        raise ValueError("Could not locate comment by provided ID")

    results = CommandResults(
        outputs_prefix="TaegisXDR.Comment",
        outputs_key_field="id",
        outputs=comment,
        readable_output=tableToMarkdown(
            "Taegis Comment",
            comment,
            removeNull=True,
        ),
        raw_response=result,
    )

    return results


def fetch_comments_command(client: Client, xdr_base_url: str, args=None):
    if not args.get("id"):
        raise ValueError("Cannot fetch comments, missing id")

    fields: str = args.get("fields") or """
        author {
            id
            family_name
            given_name
            email_normalized
        }
        authorId
        id
        comment
        createdAt
        updatedAt
        """

    query = f"""
    query commentsV2 ($arguments: CommentsV2Arguments!) {{
        commentsV2(arguments: $arguments) {{
            comments {{
                {fields}
            }}
        }}
    }}
    """

    variables = {
        "arguments": {
            "investigationId": args.get("id"),
            "page": arg_to_number(args.get("page", 0)),
            "perPage": arg_to_number(args.get("page_size", 10)),
            "orderBy": args.get("order_direction", "DESCENDING"),
        }
    }

    result = client.graphql_run(query=query, variables=variables)

    try:
        comments = result["data"]["commentsV2"]["comments"]
    except (KeyError, TypeError):
        comments = []

    # Use markdown format for readable output (same as Taegis XDR Case Comments field)
    formatted_md = format_comments_for_mirroring(comments)
    readable_output = formatted_md if formatted_md else "No comments found."

    results = CommandResults(
        outputs_prefix="TaegisXDR.Comments",
        outputs_key_field="id",
        outputs=comments,
        readable_output=readable_output,
        raw_response=result,
    )

    return results


def fetch_endpoint_command(client: Client, xdr_base_url: str, args=None):
    if not args.get("id"):
        raise ValueError("Cannot fetch endpoint information, missing id")

    variables: dict[str, Any] = {"id": args.get("id")}

    fields: str = args.get("fields") or """
        hostId
        hostName
        actualIsolationStatus
        allowedDomain
        desiredIsolationStatus
        firstConnectTime
        moduleHealth {
            enabled
            lastRunningTime
            moduleDisplayName
        }
        lastConnectAddress
        lastConnectTime
        sensorVersion
        """

    query = f"""
    query assetEndpointInfo($id: ID!) {{
      assetEndpointInfo(id: $id) {{
        {fields}
      }}
    }}
    """

    result = client.graphql_run(query=query, variables=variables)
    try:
        endpoint = result["data"]["assetEndpointInfo"]
    except (KeyError, TypeError):
        raise ValueError(
            f"Failed to fetch endpoint information: {result['errors'][0]['message']}"
        )

    results = CommandResults(
        outputs_prefix="TaegisXDR.Endpoint",
        outputs_key_field="hostId",
        outputs=endpoint,
        readable_output=tableToMarkdown(
            "Taegis Endpoint",
            endpoint,
            removeNull=True,
        ),
        raw_response=result,
    )

    return results


def fetch_incidents(
    client: Client,
    xdr_base_url: str,
    fetch_type: str = "investigations",
    max_fetch: int = 15,
    include_assets: bool = True,
    first_fetch_interval: str = DEFAULT_FIRST_FETCH_INTERVAL,
    params: dict = None,
):
    """
    Fetch Taegis Investigations or Alerts for the use with "Fetch Incidents"
    """
    if not 0 < int(max_fetch) < 201:
        raise ValueError("Max Fetch must be between 1 and 200")

    if fetch_type not in ["alerts", "investigations"]:
        raise ValueError(
            "Incident Type is invalid. Supported types: ['alerts', 'investigations']"
        )

    last_run = demisto.getLastRun()
    demisto.debug(f"Last Fetch Incident Run: {last_run}")
    now = datetime.now()
    start_time = str(dateparser.parse(first_fetch_interval))  # type: ignore  # Default start if first ever run
    known_mirror_ids_list = []
    if last_run:
        if isinstance(last_run, dict) and "start_time" in last_run:
            start_time = str(last_run.get("start_time"))
            known_mirror_ids_list = list(last_run.get("known_mirror_ids") or [])
        elif isinstance(last_run, str):
            start_time = last_run
    known_mirror_ids = set(known_mirror_ids_list)
    # For investigations: normalize start_time to ISO for updated_at query (so reassigned cases are re-fetched)
    start_time_iso = None
    if fetch_type == "investigations":
        try:
            _parsed = dateparser.parse(str(start_time), settings={"TIMEZONE": "UTC"})  # type: ignore
            start_time_iso = (
                _parsed.strftime("%Y-%m-%dT%H:%M:%SZ") if _parsed else start_time
            )
        except Exception:
            start_time_iso = start_time

    if fetch_type == "alerts":
        query = """
          query alertsServiceSearch($cql_query: String, $limit: Int) {
            alertsServiceSearch(
              in: {
                cql_query:$cql_query,
                limit:$limit
              }
            ) {
                  status
              reason
              alerts {
                list {
                  id
                  status
                  tenant_id
                  suppressed
                  resolution_reason
                  attack_technique_ids
                  entities{
                    entities
                    relationships{
                      from_entity
                      relationship
                      to_entity
                    }
                  }
                  metadata {
                    engine {
                      name
                    }
                    creator {
                      detector {
                        version
                        detector_id
                        detector_name
                      }
                      rule {
                        rule_id
                        version
                      }
                    }
                    title
                    description
                    confidence
                    severity
                    created_at {
                      seconds
                    }
                    began_at {
                      seconds
                    }
                    ended_at {
                      seconds
                    }
                  }
                  event_ids {
                      id
                      event_data
                  }
                  investigation_ids {
                    id
                  }
                  sensor_types
                }
                total_results
              }
            }
          }
        """

        variables = {
            "limit": arg_to_number(max_fetch),
            # We only support Medium, High, Critical
            "cql_query": f"from alert where severity >=0.4 AND earliest = '{start_time}'",
        }
    elif fetch_type == "investigations":
        asset_query = ""
        if include_assets:
            demisto.debug("include_assets=True, fetching assets with investigation")
            # Assets to be deprecated in the future
            asset_query = "assets {id hostnames {id hostname} tags {tag}} assetsEvidence {id assetId}"

        query = f"""
        query investigationsSearch(
            $page: Int,
            $perPage: Int,
            $orderByField: OrderFieldInput,
            $orderDirection: OrderDirectionInput,
            $query: String
        ) {{
          investigationsSearch(
            page: $page,
            perPage: $perPage,
            orderByField: $orderByField,
            orderDirection: $orderDirection,
            query: $query
          ) {{
            totalCount
            investigations {{
                id
                shortId
                tenant_id
                description
                key_findings
                assignee {{
                    id
                    name
                    email
                    family_name
                    given_name
                    user_id
                    email_normalized
                    email_verified
                    status
                    roles
                    tenants {{ id name }}
                }}
                assignee_user {{
                    id
                    family_name
                    given_name
                    email
                }}
                assignee_id
                alerts2 {{
                    id
                    suppressed
                    status
                    priority {{
                        value
                    }}
                    entities {{
                        entities
                    }}
                    metadata {{
                        title
                        description
                        created_at {{
                            seconds
                        }}
                        severity
                        confidence
                    }}
                }}
                alerts {{ id }}
                genesis_alerts {{ id }}
                genesis_alerts2 {{ id }}
                created_by
                created_by_scwx
                created_by_partner
                created_by_user {{ id }}
                contributors
                contributed_users {{ id }}
                service_desk_id
                service_desk_type
                latest_activity
                priority
                status
                type
                investigationType
                created_at
                updated_at
                archived_at
                first_notified_at
                first_notified_at_scwx
                notified_at
                deleted_at
                rn
                tags
                auth_credentials
                search_queries {{ id }}
                transition_state {{
                    handed_off
                    acknowledge_time
                    resolved_at_least_once
                    handoff_time
                    initial_handoff_time
                    resolution_time
                    initial_resolution_time
                    acknowledged
                    initial_acknowledge_time
                    acknowledged_at_least_once
                    resolved
                    handed_off_at_least_once
                }}
                events_count
                genesis_events_count
                genesis_alerts_count
                alerts_count
                assets_count
                files_count
                genesis_events {{ id }}
                events {{ id }}
                activity_logs {{
                    id
                    target
                    comment
                    tenant_id
                    investigation_id
                    description
                    user_id
                    created_at
                    type
                    updated_at
                }}
                processing_status {{
                    events
                    alerts
                    assets
                }}
                access_vectors {{
                    id
                    name
                    investigation_id
                    created_at
                    updated_at
                    mitre_info {{
                        data_sources
                        tactics
                        technique
                        description
                        platform
                        technique_id
                        system_requirements
                        defence_bypassed
                        contributors
                        url
                        version
                        type
                    }}
                }}
                comments_count {{
                    parent_id
                    unread
                    parent_type
                    total
                }}
                alertsEvidence {{ id alertId }}
                {asset_query}
            }}
          }}
        }}
        """

        # Build CQL query: WHERE-style (matches Taegis investigationsSearch). Include tenant_id when configured, exclude deleted.
        tenant_id_fetch = (params or {}).get("tenant_id", "") or ""
        query_parts = []
        if tenant_id_fetch:
            query_parts.append(f"tenant_id = '{tenant_id_fetch}'")
        query_parts.append("deleted_at is null")
        query_parts.append("status in ('Open', 'Active', 'Awaiting Action')")
        query_parts.append(f"updated_at >= '{start_time_iso or start_time}'")
        investigations_query = "WHERE " + " AND ".join(query_parts)
        variables = {
            "orderByField": "updated_at",
            "orderDirection": "asc",
            "page": 0,
            "perPage": arg_to_number(max_fetch),
            "query": investigations_query,
        }
    else:
        query = ""
        variables = {}
        demisto.debug(f"No condition was met -> {query=} {variables=}")

    result = client.graphql_run(query=query, variables=variables)
    if result.get("errors") and result["errors"]:
        raise DemistoException(
            f"Error when fetching incidents: {result['errors'][0]['message']}"
        )

    try:
        results = (
            result["data"]["investigationsSearch"]["investigations"]
            if fetch_type == "investigations"
            else result["data"]["alertsServiceSearch"]["alerts"]["list"]
        )
    except (TypeError, KeyError):
        results = []

    incidents = []
    max_updated_at_iso = None  # For investigations: track max updated_at in batch (including skipped) for last_run
    created_mirror_ids_this_run = (
        []
    )  # For investigations: ids we create incidents for this run (avoid duplicates next run)
    for incident in results:
        # For investigations: track updated_at for last_run (so reassigned cases are re-fetched next run)
        if fetch_type == "investigations":
            _ut = incident.get("updated_at")
            if _ut:
                _ut_str = str(_ut).strip()
                if _ut_str and (
                    max_updated_at_iso is None or _ut_str > max_updated_at_iso
                ):
                    max_updated_at_iso = _ut_str
        # createdAfter really means createdAtOrAfter so skip the duplicate (alerts / legacy)
        created_date = (
            incident["created_at"]
            if fetch_type == "investigations"
            else datetime.fromtimestamp(
                int(incident["metadata"]["created_at"]["seconds"])
            ).strftime("%Y-%m-%d %H:%M:%S.%f")
        )
        if start_time == created_date:
            continue

        # Skip archived, if necessary
        if fetch_type == "investigations" and incident["archived_at"]:
            demisto.debug(
                f"Skipping Archived Investigation: {incident['description']} ({incident['id']})"
            )
            continue

        # Exclusion list by assignee email or name (only investigations): skip when assignee matches list
        if fetch_type == "investigations":
            exclude_param = (params or {}).get(
                "fetch_investigations_exclude_assignee_emails"
            ) or ""
            exclude_param = str(exclude_param).strip()
            if exclude_param:
                exclusion_list = {
                    e.strip().lower() for e in exclude_param.split(",") if e.strip()
                }
                assignee_user = incident.get("assignee_user") or {}
                assignee = incident.get("assignee") or {}
                assignee_subject = (
                    incident.get("assignee_subject")
                    or incident.get("assigneeSubject")
                    or {}
                )
                assignee_id_raw = (
                    incident.get("assignee_id")
                    or assignee.get("id")
                    or assignee_user.get("id")
                    or ""
                )
                assignee_id_str = (
                    str(assignee_id_raw).strip() if assignee_id_raw else ""
                )
                assignee_email = (
                    assignee_user.get("email") or assignee.get("email") or ""
                )
                assignee_email = (
                    str(assignee_email).strip().lower() if assignee_email else ""
                )
                assignee_name = (assignee.get("name") or "").strip() or ""
                subject_name = (
                    assignee_subject.get("name")
                    or assignee_subject.get("displayName")
                    or assignee_subject.get("display_name")
                    or ""
                ).strip()
                given = (assignee_user.get("given_name") or "").strip()
                family = (assignee_user.get("family_name") or "").strip()
                full_name = (
                    " ".join([given, family]).strip()
                    if (given or family)
                    else assignee_name
                )
                # Build set of assignee identifiers to match (email, names, assignee_id)
                assignee_identifiers = set()
                if assignee_email:
                    assignee_identifiers.add(assignee_email)
                if assignee_name:
                    assignee_identifiers.add(assignee_name.lower())
                if subject_name:
                    assignee_identifiers.add(subject_name.lower())
                if given:
                    assignee_identifiers.add(given.lower())
                if family:
                    assignee_identifiers.add(family.lower())
                if full_name:
                    assignee_identifiers.add(full_name.lower())
                if assignee_id_str:
                    assignee_identifiers.add(assignee_id_str.lower())
                if assignee_identifiers & exclusion_list:
                    demisto.debug(
                        f"Skipping Investigation (assignee in exclusion list): [{incident['id']}] "
                        f"assignee_id={assignee_id_str or 'N/A'} assignee_email={assignee_email or 'N/A'} "
                        f"assignee_name={assignee_name or subject_name or full_name or 'N/A'}"
                    )
                    continue
                demisto.debug(
                    f"Exclusion list active; investigation [{incident['id']}] "
                    f"assignee_id={assignee_id_str or 'N/A'} assignee_email={assignee_email or 'N/A'} "
                    f"assignee_name={assignee_name or subject_name or full_name or 'N/A'} "
                    f"(not in list, will create incident)"
                )

        # For investigations: skip if we already created an XSOAR incident for this id (avoid duplicate on each fetch)
        if fetch_type == "investigations" and incident.get("id") in known_mirror_ids:
            demisto.debug(
                f"Skipping Investigation (already have XSOAR incident): [{incident['id']}]"
            )
            continue

        incident_name: str = (
            incident["description"]
            if fetch_type == "investigations"
            else incident["metadata"]["title"]
        )
        demisto.debug(f"Found New Incident: [{incident['id']}] {incident_name}")

        # Use sharelink URL as Incident Link for investigations (friendly to external users); fallback to Taegis url field
        incident_url = generate_id_url(xdr_base_url, fetch_type, incident["id"])
        if fetch_type == "investigations":
            try:
                sharelink_args = {"id": incident["id"], "type": "investigationId"}
                sharelink_result = create_sharelink_command(
                    client, xdr_base_url, sharelink_args
                )
                if sharelink_result.outputs and sharelink_result.outputs.get("url"):
                    incident_url = sharelink_result.outputs.get("url", incident_url)
                    demisto.debug(
                        f"fetch_incidents: Using sharelink for investigation {incident['id']}"
                    )
            except Exception as e:
                demisto.debug(
                    f"fetch_incidents: Could not create sharelink for {incident['id']}, using default url: {e}"
                )
        incident.update({"url": incident_url})

        # Get mirroring once if enabled (used for both rawJSON and incident_data)
        mirroring = None
        if params and params.get("mirror_direction", "None") not in ("", "None"):
            mirroring = get_mirroring()
            if mirroring.get("mirror_direction") is None:
                mirroring = None

        # Build payload for rawJSON: include mirror fields and taegisxdr_type for classifier (no regex on url).
        # XSOAR passes parsed rawJSON to the mapper, not the root incident dict, so mirror_* must be inside rawJSON.
        raw_payload = dict(incident)
        # Remove API "entities" so it doesn't map to labels.entities; we use taegisxdrcaseentities only.
        raw_payload.pop("entities", None)
        # Remove assignee_user so it doesn't become incident.labels.assignee_user (email/domain would be parsed into Indicators).
        raw_payload.pop("assignee_user", None)
        entities_grid_fetch = []
        alerts_grid_fetch = []
        if fetch_type == "investigations":
            raw_payload["taegisxdr_type"] = "case"
            # Include Taegis entities for new incidents (Entity Context Associated Entities)
            try:
                entities_data = fetch_entity_context_associated_entities(
                    client, incident["id"], page_size=100
                )
                if entities_data:
                    entities_grid_fetch = transform_entities_to_grid(entities_data)
                    raw_payload["taegisxdrcaseentities"] = entities_grid_fetch
            except Exception as e:
                demisto.debug(
                    f"fetch_incidents: Could not fetch entities for investigation {incident.get('id')}: {e}"
                )
            # Include investigation alerts (detections) for new incidents
            try:
                alerts_grid_fetch = fetch_investigation_alerts_for_grid(
                    client, xdr_base_url, incident["id"], page_size=200
                )
                if alerts_grid_fetch:
                    raw_payload["taegisxdrcasedetections"] = alerts_grid_fetch
            except Exception as e:
                demisto.debug(
                    f"fetch_incidents: Could not fetch alerts for investigation {incident.get('id')}: {e}"
                )
        if mirroring:
            raw_payload["mirror_instance"] = mirroring["mirror_instance"]
            raw_payload["mirror_direction"] = mirroring["mirror_direction"]
            raw_payload["mirror_tags"] = mirroring.get("mirror_tags", [])

        # Build incident data
        incident_data = {
            "name": incident_name,
            "occurred": created_date,
            "dbotMirrorId": incident["id"],
            "rawJSON": json.dumps(raw_payload),
        }
        # Set taegisxdrcaseentities on the incident so the grid is populated at creation (mapper may run later)
        if entities_grid_fetch:
            incident_data["taegisxdrcaseentities"] = entities_grid_fetch
        # Set taegisxdrcasedetections on the incident at creation
        if alerts_grid_fetch:
            incident_data["taegisxdrcasedetections"] = alerts_grid_fetch
        if mirroring:
            incident_data.update(mirroring)
            incident_data["dbotMirrorDirection"] = mirroring["mirror_direction"]
            incident_data["dbotMirrorInstance"] = mirroring["mirror_instance"]
            incident_data["dbotMirrorTags"] = mirroring.get("mirror_tags", [])
            demisto.debug(
                f"Setting mirroring for incident {incident['id']}: direction={mirroring.get('mirror_direction')}, "
                f"instance={mirroring.get('mirror_instance')}, tags={mirroring.get('mirror_tags')}"
            )
        if fetch_type == "investigations":
            assignee = incident.get("assignee") or {}
            assignee_id = (
                incident.get("assignee_id")
                or incident.get("assigneeId")
                or (assignee.get("id") if isinstance(assignee, dict) else None)
            )
            incident_data["taegisxdrassignee"] = assignee_id or ""
            # Stamp archive-on-close from the integration parameter so the close-form checkbox
            # reflects the administrator's default. Survives pack upgrades because integration
            # instance configuration is preserved by XSOAR across upgrades (unlike field defaultValue).
            # Use CustomFields dict (not top-level key) so XSOAR reliably stores both True and False -
            # XSOAR silently drops top-level falsy boolean values at incident creation.
            _archive_default = (params or {}).get("archive_on_close_default", False)
            _archive_bool = str(_archive_default).lower() in ("true", "1", "yes")
            incident_data.setdefault("CustomFields", {})[
                "taegisxdrcasearchiveonclose"
            ] = _archive_bool
        incidents.append(incident_data)
        if fetch_type == "investigations" and incident.get("id"):
            created_mirror_ids_this_run.append(incident["id"])

    if fetch_type == "investigations" and len(incidents) > 0:
        try:
            tenant_users = _fetch_all_tenant_users(client, page_size=100)
            options = ["@customer", "@secureworks"]
            label_to_id = {"@customer": "@customer", "@secureworks": "@secureworks"}
            for u in tenant_users:
                uid = u.get("id")
                if not uid:
                    continue
                label = _friendly_owner_label(u)
                options.append(label)
                label_to_id[label] = uid
            for k, v in list(label_to_id.items()):
                if " (" in str(k):
                    name_only = str(k).split(" (")[0].strip()
                    if name_only and name_only not in label_to_id:
                        label_to_id[name_only] = v
            id_to_label = {v: k for k, v in label_to_id.items()}
            options_data = json.dumps({"options": options, "label_to_id": label_to_id})
            import base64

            options_data_encoded = "taegis_users:" + base64.b64encode(
                options_data.encode("utf-8")
            ).decode("ascii")
            for inc in incidents:
                inc["taegisxdrassigneeoptionsdata"] = options_data_encoded
                inc.setdefault("CustomFields", {})[
                    "taegisxdrassigneeoptionsdata"
                ] = options_data_encoded
                current_id = inc.get("taegisxdrassignee") or ""
                friendly = id_to_label.get(current_id, current_id) if current_id else ""
                if friendly == current_id and current_id:
                    try:
                        raw = json.loads(inc.get("rawJSON") or "{}")
                        assignee = raw.get("assignee") or {}
                        if isinstance(assignee, dict):
                            name = (assignee.get("name") or "").strip()
                            if name:
                                friendly = name
                            # Do not use assignee.email here: storing an email in taegisxdrassignee/rawJSON
                            # would be parsed into Indicators.
                    except (ValueError, TypeError):
                        pass
                # Store name-only for display: strip " (email)" so the field/rawJSON never contains email
                # (avoids indicator extraction).
                display_friendly = friendly
                if friendly and " (" in str(friendly):
                    display_friendly = str(friendly).split(" (")[0].strip() or friendly
                inc["taegisxdrassignee"] = display_friendly if current_id else ""
                if display_friendly and current_id:
                    try:
                        raw = json.loads(inc.get("rawJSON") or "{}")
                        if isinstance(raw, dict):
                            raw["taegisxdrassignee"] = display_friendly
                            inc["rawJSON"] = json.dumps(raw)
                    except (ValueError, TypeError):
                        pass
                # Stored as taegis_users:<base64> so Context Data is not parsed into Indicators (emails/domains).
            demisto.debug(
                f"fetch_incidents: Attached assignee options ({len(options)} options) to {len(incidents)} new incident(s)"
            )
        except Exception as e:
            demisto.debug(
                f"fetch_incidents: Could not fetch tenant users for assignee options: {e}"
            )

    demisto.debug(f"Located {len(incidents)} Incidents")

    if fetch_type == "investigations":
        # Use max updated_at from batch (including skipped) so reassigned cases are re-fetched next run
        if results:
            last_run_value = max_updated_at_iso or start_time_iso or str(start_time)
        else:
            last_run_value = start_time
        # Persist investigation ids we've created incidents for (avoid duplicate incident per fetch)
        known_mirror_ids_list = known_mirror_ids_list + created_mirror_ids_this_run
        if len(known_mirror_ids_list) > 5000:
            known_mirror_ids_list = known_mirror_ids_list[-5000:]
        demisto.setLastRun(
            {"start_time": last_run_value, "known_mirror_ids": known_mirror_ids_list}
        )
        demisto.debug(
            f"Setting New Last Run Time: {last_run_value}, known_mirror_ids count: {len(known_mirror_ids_list)}"
        )
    else:
        last_run = str(now) if not incidents else incidents[-1]["occurred"]
        demisto.debug(f"Setting New Last Run Time: {last_run}")
        demisto.setLastRun({"start_time": last_run})

    return incidents


def fetch_investigation_alerts_command(client: Client, xdr_base_url: str, args=None):
    investigation_id = args.get("id")
    page = arg_to_number(args.get("page", 0))
    page_size = arg_to_number(args.get("page_size", 10))
    if not investigation_id:
        raise ValueError("Cannot fetch investigation, missing investigation_id")

    fields: str = args.get("fields") or """
        alerts {
            id
        }
        alerts2 {
            id
        }
        totalCount
        """

    query = f"""
    query investigationAlerts($investigation_id: ID!, $page: Int, $perPage: Int) {{
        investigationAlerts(investigation_id: $investigation_id, page: $page, perPage: $perPage) {{
            {fields}
        }}
    }}
    """

    variables = {
        "page": page,
        "perPage": page_size,
        "investigation_id": investigation_id,
    }
    result = client.graphql_run(query=query, variables=variables)

    try:
        alerts = result["data"]["investigationAlerts"]["alerts"]
    except (KeyError, TypeError):
        alerts = []

    for alert in alerts:
        alert.update({"url": generate_id_url(xdr_base_url, "alerts", alert["id"])})

    results = CommandResults(
        outputs_prefix="TaegisXDR.InvestigationAlerts",
        outputs_key_field="id",
        outputs=alerts,
        readable_output=tableToMarkdown(
            "Taegis Investigation Alerts",
            alerts,
            removeNull=True,
            url_keys=("url"),
        ),
        raw_response=result,
    )

    return results


def _taegis_severity_to_label(severity_num):
    """Map Taegis severity score (0-1) to human-readable label per Taegis glossary."""
    if severity_num is None:
        return "-"
    try:
        s = float(severity_num)
    except (TypeError, ValueError):
        return "-"
    if s < 0.2:
        return "Info"
    if s < 0.4:
        return "Low"
    if s < 0.6:
        return "Medium"
    if s < 0.8:
        return "High"
    return "Critical"


def _taegis_threat_score_from_severity(severity_num):
    """Compute Threat Score (0-10) from severity (0-1); return string with one decimal (1.0, 0.1, 7.4) for grid display."""
    if severity_num is None:
        return ""
    try:
        s = float(severity_num)
    except (TypeError, ValueError):
        return ""
    score = round(s * 10, 1)
    return format(score, ".1f")


def fetch_investigation_alerts_for_grid(
    client: Client, xdr_base_url: str, investigation_id: str, page_size: int = 200
):
    """
    Fetch investigation alerts and return a grid-friendly list for the Detections section.
    Calls investigationAlerts to get IDs, then alertsServiceRetrieveAlertsById for details.
    """
    query_ids = """
    query investigationAlerts($investigation_id: ID!, $page: Int, $perPage: Int) {
        investigationAlerts(investigation_id: $investigation_id, page: $page, perPage: $perPage) {
            alerts { id }
            totalCount
        }
    }
    """
    result = client.graphql_run(
        query=query_ids,
        variables={
            "investigation_id": investigation_id,
            "page": 0,
            "perPage": page_size,
        },
    )
    try:
        alerts_list = (
            result.get("data", {}).get("investigationAlerts", {}).get("alerts") or []
        )
    except (TypeError, AttributeError):
        alerts_list = []
    if not alerts_list:
        return []
    alert_ids = [a.get("id") for a in alerts_list if a.get("id")]
    if not alert_ids:
        return []
    # Retrieve full alert details for table columns. Do not query creator { title severity } - Creator type
    # may not have those fields in this API.
    fields_alerts = """
        status
        reason
        alerts {
            total_results
            list {
                id
                status
                resolution_reason
                sensor_types
                metadata {
                    title
                    severity
                    created_at {
                        seconds
                    }
                    engine {
                        name
                    }
                    creator {
                        detector {
                            detector_name
                        }
                    }
                }
            }
        }
    """
    query_retrieve = f"""
    query alertsServiceRetrieveAlertsById($ids: [String!]) {{
        alertsServiceRetrieveAlertsById(in: {{ iDs: $ids }}) {{
            {fields_alerts}
        }}
    }}
    """
    result2 = client.graphql_run(query=query_retrieve, variables={"ids": alert_ids})
    try:
        alert_list = (
            result2.get("data", {})
            .get("alertsServiceRetrieveAlertsById", {})
            .get("alerts", {})
            .get("list")
            or []
        )
    except (TypeError, AttributeError):
        alert_list = []
    grid_rows = []
    for alert in alert_list:
        aid = alert.get("id") or ""
        meta = alert.get("metadata") if isinstance(alert.get("metadata"), dict) else {}
        title = (
            (meta.get("title") or "").strip()
            if isinstance(meta.get("title"), str)
            else "-"
        )
        title = title or "-"
        severity_raw = meta.get("severity")
        try:
            severity_num = float(severity_raw) if severity_raw is not None else None
        except (TypeError, ValueError):
            severity_num = None
        severity = _taegis_severity_to_label(severity_num)
        threat_score = _taegis_threat_score_from_severity(severity_num)
        status = (alert.get("status") or "").strip() or "-"
        sensor_types_raw = alert.get("sensor_types")
        if isinstance(sensor_types_raw, list) and sensor_types_raw:
            sensor_type = (
                str(sensor_types_raw[0]) if sensor_types_raw[0] is not None else "-"
            )
        elif isinstance(sensor_types_raw, str) and sensor_types_raw:
            sensor_type = sensor_types_raw.strip() or "-"
        else:
            sensor_type = "-"
        creator_raw = meta.get("creator")
        creator = creator_raw if isinstance(creator_raw, dict) else {}
        detector_raw = creator.get("detector")
        detector_obj = detector_raw if isinstance(detector_raw, dict) else {}
        detector_name = (
            (detector_obj.get("detector_name") or "").strip()
            if isinstance(detector_obj.get("detector_name"), str)
            else None
        )
        if not detector_name:
            engine_raw = meta.get("engine")
            engine = engine_raw if isinstance(engine_raw, dict) else {}
            detector_name = (
                (engine.get("name") or "").strip()
                if isinstance(engine.get("name"), str)
                else "-"
            )
        detector_name = detector_name or "-"
        created_at_seconds = None
        created_at_obj = (
            meta.get("created_at") if isinstance(meta.get("created_at"), dict) else {}
        )
        if created_at_obj and "seconds" in created_at_obj:
            try:
                created_at_seconds = int(created_at_obj["seconds"])
            except (TypeError, ValueError):
                pass
        if created_at_seconds is not None:
            from datetime import datetime

            created_at_dt = datetime.fromtimestamp(created_at_seconds, tz=UTC)
            created_at = created_at_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        else:
            created_at = "-"
        url = generate_id_url(xdr_base_url, "alerts", aid) if aid else ""
        grid_rows.append(
            {
                "created_at": created_at,
                "title": title,
                "severity": severity,
                "threat_score": threat_score,
                "detector_name": detector_name,
                "sensor_type": sensor_type,
                "status": status,
                "url": url,
            }
        )
    return grid_rows


def fetch_investigation_command(client: Client, xdr_base_url: str, args=None):
    fields: str = ""
    variables: Dict[str, Any] = {}
    if args.get("id"):
        # Current InvestigationV2 query with fragments (see TaegisXDR_queries/query_InvestigationV2.txt)
        query = """
        fragment basic_federated_TDRUser on TDRUser {
          id
          masked
          given_name
          family_name
          email
          status
          __typename
        }
        fragment basic_federated_Subject on Subject {
          id
          name
          displayName
          identity {
            ... on TDRUser {
              ...basic_federated_TDRUser
              __typename
            }
            ... on Client {
              id
              name
              clientID
              tenantID
              environment
              __typename
            }
            __typename
          }
          __typename
        }
        query InvestigationV2($arguments: InvestigationV2Arguments!) {
          investigationV2(arguments: $arguments) {
            id
            shortId
            title
            keyFindings
            status
            closeReason
            tags
            priority
            type
            tenantId
            tenant {
              id
              name
              subscriptions {
                granted {
                  serviceName
                  __typename
                }
                __typename
              }
              __typename
            }
            ruleId
            serviceDeskId
            serviceDeskType
            createdAt
            updatedAt
            archivedAt
            processingStatus {
              assets
              events
              alerts
              __typename
            }
            commentsCount {
              total
              unread
              __typename
            }
            assigneeId
            assigneeSubject {
              id
              name
              displayName
              identity {
                ... on TDRUser {
                  ...basic_federated_TDRUser
                  tenant_status
                  phone_number
                  phone_extension
                  secondary_phone_number
                  secondary_phone_extension
                  __typename
                }
                ... on Client {
                  id
                  name
                  clientID
                  tenantID
                  environment
                  __typename
                }
                __typename
              }
              __typename
            }
            isCreatedByPartner
            createdById
            createdBySubject {
              ...basic_federated_Subject
              __typename
            }
            updatedById
            updatedBySubject {
              ...basic_federated_Subject
              __typename
            }
            contributorIds
            contributorSubjects {
              ...basic_federated_Subject
              __typename
            }
            riskScore
            alertsEvidenceCount
            __typename
          }
        }
        """

        variables = {"arguments": {"id": args.get("id")}}
        result = client.graphql_run(query=query, variables=variables)
    else:
        # assignee {} to be deprecated in the future
        fields = args.get("fields") or """
            id
            tenant_id
            description
            key_findings
            alerts2 {
                id
                suppressed
                status
                priority {
                    value
                }
                metadata {
                    title
                    description
                    created_at {
                        seconds
                    }
                    severity
                    confidence
                }
            }
            genesis_alerts2 {
                id
                suppressed
                status
                priority {
                    value
                }
                metadata {
                    title
                    description
                    created_at {
                        seconds
                    }
                    severity
                    confidence
                }
            }
            assignee {
                name
                id
                email
            }
            assignee_user {
                family_name
                given_name
                email
                id
            }
            archived_at
            created_at
            updated_at
            service_desk_id
            service_desk_type
            latest_activity
            priority
            status
            type
            processing_status {
                assets
                events
                alerts
            }
            assets {
                id
                hostnames {
                    id
                    hostname
                }
                tags {
                    tag
                }
            }
            alertsEvidence {id alertId}
            assetsEvidence {id assetId}
            tags
            """

        query = f"""
        query investigationsSearch(
            $page: Int,
            $perPage: Int,
            $orderByField: OrderFieldInput,
            $orderDirection: OrderDirectionInput,
            $query: String
        ) {{
            investigationsSearch(
                page: $page
                perPage: $perPage
                orderByField: $orderByField
                orderDirection: $orderDirection
                query: $query
            ) {{
                totalCount
                investigations {{
                    {fields}
                }}
            }}
        }}
        """
        variables = {
            "page": arg_to_number(args.get("page", 0)),
            "perPage": arg_to_number(args.get("page_size", 10)),
            "query": args.get("query", "deleted_at is null"),
            "orderByField": args.get("order_by", "created_at"),
            "orderDirection": args.get("order_direction", "desc"),
        }
        result = client.graphql_run(query=query, variables=variables)

    try:
        investigations = (
            [result["data"]["investigationV2"]]
            if args.get("id")
            else result["data"]["investigationsSearch"]["investigations"]
        )
    except (KeyError, TypeError):
        investigations = []

    # If no investigation found, no error status is returned but investigation will be null
    if len(investigations) == 1 and investigations[0] is None:
        investigations = []

    # Normalize InvestigationV2 response for downstream (get_remote_data, etc.): camelCase and assigneeSubject
    for investigation in investigations:
        if not isinstance(investigation, dict):
            continue
        if (
            investigation.get("tenantId") is not None
            and "tenant_id" not in investigation
        ):
            investigation["tenant_id"] = investigation.get("tenantId")
        if (
            investigation.get("createdAt") is not None
            and "created_at" not in investigation
        ):
            investigation["created_at"] = investigation.get("createdAt")
        if (
            investigation.get("keyFindings") is not None
            and "key_findings" not in investigation
        ):
            investigation["key_findings"] = investigation.get("keyFindings")
        if investigation.get("assigneeSubject") and not investigation.get("assignee"):
            sub = investigation.get("assigneeSubject", {})
            identity = sub.get("identity") or {}
            identity_data = identity if isinstance(identity, dict) else {}
            investigation["assignee"] = {
                "id": sub.get("id"),
                "name": sub.get("displayName") or sub.get("name"),
                "given_name": identity_data.get("given_name", ""),
                "family_name": identity_data.get("family_name", ""),
                "email": identity_data.get("email", ""),
            }
        if investigation.get("createdBySubject") and "created_by" not in investigation:
            cbs = investigation.get("createdBySubject", {})
            investigation["created_by"] = (
                cbs.get("displayName")
                or cbs.get("name")
                or investigation.get("createdById", "")
            )
        investigation.update(
            {
                "url": generate_id_url(
                    xdr_base_url, "investigations", investigation.get("id", "")
                )
            }
        )

    results = CommandResults(
        outputs_prefix="TaegisXDR.Investigations",
        outputs_key_field="id",
        outputs=investigations,
        readable_output=tableToMarkdown(
            "Taegis Investigations",
            investigations,
            removeNull=True,
            url_keys=("url"),
        ),
        raw_response=result,
    )

    return results


def fetch_playbook_execution_command(client: Client, xdr_base_url: str, args=None):
    execution_id = args.get("id")
    if not execution_id:
        raise ValueError("Cannot fetch playbook execution, missing execution id")

    fields: str = args.get("fields") or """
        id
        state
        instance {
          name
          playbook {
              name
          }
        }
        inputs
        createdAt
        updatedAt
        executionTime
        outputs
        """

    query = f"""
    query playbookExecution($playbookExecutionId: ID!) {{
      playbookExecution(playbookExecutionId: $playbookExecutionId) {{
        {fields}
      }}
    }}
    """

    variables = {"playbookExecutionId": execution_id}

    result = client.graphql_run(query=query, variables=variables)

    try:
        execution = result["data"]["playbookExecution"]
        execution["url"] = generate_id_url(
            xdr_base_url, "automations/playbook-executions", execution["id"]
        )
    except (KeyError, TypeError):
        raise ValueError(
            f"Failed to fetch playbook execution: {result['errors'][0]['message']}"
        )

    results = CommandResults(
        outputs_prefix="TaegisXDR.PlaybookExecution",
        outputs_key_field="id",
        outputs=execution,
        readable_output=tableToMarkdown(
            "Taegis Playbook Execution",
            execution,
            removeNull=True,
            url_keys=("url"),
        ),
        raw_response=result,
    )

    return results


def _is_valid_assignee_id(value: str) -> bool:
    """True if value is @secureworks, @customer, auth0|..., or a UUID (tenant user id)."""
    if not value or not isinstance(value, str):
        return False
    s = value.strip()
    if s in ("@secureworks", "@customer"):
        return True
    if s.startswith("auth0|"):
        return True
    if len(s) == 36 and s.count("-") == 4:
        parts = s.split("-")
        if (
            len(parts) == 5
            and all(len(p) in (8, 4, 4, 4, 12) for p in parts)
            and all(all(c in "0123456789abcdefABCDEF" for c in part) for part in parts)
        ):
            return True
    return False


def _friendly_owner_label(user: dict) -> str:
    """Build human-friendly label for a user: 'Given Family (email)' or email or id."""
    given = (user.get("given_name") or "").strip()
    family = (user.get("family_name") or "").strip()
    email = (user.get("email") or "").strip()
    name = " ".join([given, family]).strip()
    if name and email:
        return f"{name} ({email})"
    if name:
        return name
    return email or (user.get("id") or user.get("user_id") or "Unknown")


def _fetch_all_tenant_users(client: Client, page_size: int = 100) -> list:
    """Fetch active tenant users via tdrUsersSearch (paginated). Returns list of user dicts with id, given_name,
    family_name, email. Excludes deactivated users."""
    users: list = []
    page = 0
    fields = "id given_name family_name email status"
    while True:
        variables: dict[str, Any] = {
            "filters": {
                "status": "",
                "perPage": page_size,
                "pageOffset": page_size * page,
            },
        }
        query = f"""
        query ($filters: TDRUsersSearchInput) {{
            tdrUsersSearch (filters: $filters) {{
                results {{ {fields} }}
            }}
        }}
        """
        result = client.graphql_run(query=query, variables=variables)
        try:
            batch = result["data"]["tdrUsersSearch"]["results"]
        except (KeyError, TypeError):
            break
        if not batch:
            break
        for u in batch:
            if not isinstance(u, dict):
                continue
            status = (u.get("status") or "").strip().lower()
            if status == "deactivated":
                continue
            users.append(u)
        if len(batch) < page_size:
            break
        page += 1
    return users


def _fetch_tenant_user_by_id(client: Client, user_id: str):
    """Fetch a single tenant user by ID (UUID or auth0|...). Returns dict with id, given_name, family_name,
    email or None on error."""
    if not user_id or not str(user_id).strip():
        return None
    user_id = str(user_id).strip()
    fields = "id given_name family_name email"
    try:
        query = f"""
        query ($ids: [String!]) {{
            tdrusersByIDs (userIDs: $ids) {{
                {fields}
            }}
        }}
        """
        result = client.graphql_run(query=query, variables={"ids": [user_id]})
        raw = (result.get("data") or {}).get("tdrusersByIDs")
        if isinstance(raw, list) and len(raw) > 0 and isinstance(raw[0], dict):
            return raw[0]
        if isinstance(raw, dict) and raw.get("id"):
            return raw
        return None
    except Exception as e:
        demisto.debug(f"_fetch_tenant_user_by_id: Failed to fetch user {user_id}: {e}")
        return None


def fetch_users_command(client: Client, xdr_base_url: str, args=None):
    page = arg_to_number(args.get("page")) or 0
    page_size = arg_to_number(args.get("page_size")) or 10

    variables: dict[str, Any] = {
        "filters": {
            "status": args.get("status", ""),
            "perPage": page_size,
            "pageOffset": page_size * page,
        }
    }
    fields: str = args.get("fields") or "user_id email family_name given_name status"
    if args.get("id"):
        if not args["id"].startswith("auth0"):
            raise ValueError("id MUST be in 'auth0|12345' format")

        query = f"""
        query ($ids: [String!]) {{
            tdrusersByIDs (userIDs: $ids) {{
                {fields}
            }}
        }}
        """
        variables = {"ids": [args["id"]]}
    else:
        query = f"""
        query ($filters: TDRUsersSearchInput) {{
            tdrUsersSearch (filters: $filters) {{
                results {{
                    {fields}
                }}
            }}
        }}
        """

    if args.get("email"):
        variables["filters"]["emails"] = args["email"]

    result = client.graphql_run(query=query, variables=variables)

    try:
        if args.get("id"):
            user = result["data"]["tdrusersByIDs"]
        else:
            user = result["data"]["tdrUsersSearch"]["results"]
    except (KeyError, TypeError):
        raise ValueError(
            f"Failed to fetch user information: {result['errors'][0]['message']}"
        )

    results = CommandResults(
        outputs_prefix="TaegisXDR.Users",
        outputs_key_field="user_id",
        outputs=user,
        readable_output=tableToMarkdown(
            "Taegis Users",
            user,
            removeNull=True,
        ),
        raw_response=result,
    )

    return results


def isolate_asset_command(client: Client, xdr_base_url: str, args=None):
    if not args.get("id"):
        raise ValueError("Cannot isolate asset, missing id")
    if not args.get("reason"):
        raise ValueError("Cannot isolate asset, missing reason")

    variables: dict[str, Any] = {"id": args.get("id"), "reason": args.get("reason")}

    fields: str = args.get("fields") or "id"

    query = f"""
    mutation isolateAsset ($id: ID!, $reason: String!) {{
      isolateAsset (id: $id, reason: $reason) {{
        {fields}
      }}
    }}
    """

    result = client.graphql_run(query=query, variables=variables)

    try:
        isolation = result["data"]["isolateAsset"]
    except (KeyError, TypeError):
        raise ValueError(f"Failed to isolate asset: {result['errors'][0]['message']}")

    results = CommandResults(
        outputs_prefix="TaegisXDR.AssetIsolation",
        outputs_key_field="id",
        outputs=isolation,
        readable_output=tableToMarkdown(
            "Taegis Asset Isolation",
            isolation,
            removeNull=True,
        ),
        raw_response=result,
    )

    return results


def update_alert_status_command(client: Client, xdr_base_url: str, args=None):
    if not args.get("ids"):
        raise ValueError("Alert IDs must be defined")
    if not args.get("status"):
        raise ValueError("Alert status must be defined")

    if args.get("status").upper() not in ALERT_STATUSES:
        raise ValueError(
            f"The provided status, {args['status']}, is not valid for updating an alert. "
            f"Supported Status Values: {ALERT_STATUSES}"
        )

    variables = {
        "alert_ids": argToList(args.get("ids")),
        "reason": args.get("reason", ""),
        "resolution_status": args.get("status"),
    }

    fields: str = args.get("fields") or "resolution_status reason"

    query = f"""
    mutation alertsServiceUpdateResolutionInfo($alert_ids: [String!], $reason: String, $resolution_status: ResolutionStatus) {{
      alertsServiceUpdateResolutionInfo(
        in: {{
          alert_ids: $alert_ids,
            reason: $reason,
            resolution_status: $resolution_status
        }}
      ) {{
        {fields}
      }}
    }}
    """
    result = client.graphql_run(query=query, variables=variables)

    try:
        update_result = result["data"]["alertsServiceUpdateResolutionInfo"]
    except (KeyError, TypeError):
        raise ValueError(
            f"Failed to locate/update alert: {result['errors'][0]['message']}"
        )

    results = CommandResults(
        outputs_prefix="TaegisXDR.AlertStatusUpdate",
        outputs_key_field="status",
        outputs=update_result,
        readable_output=tableToMarkdown(
            "Taegis Alert Update",
            update_result,
            removeNull=True,
        ),
        raw_response=result,
    )

    return results


def update_comment_command(client: Client, xdr_base_url: str, args=None):
    if not args.get("id"):
        raise ValueError("Cannot update comment, comment id cannot be empty")

    if not args.get("comment"):
        raise ValueError("Cannot update comment, comment cannot be empty")

    fields: str = args.get("fields") or "id"

    query = f"""
    mutation updateInvestigationComment($input: UpdateInvestigationCommentInput!) {{
        updateInvestigationComment(input: $input) {{
            {fields}
        }}
    }}
    """
    variables = {
        "input": {
            "commentId": args.get("id"),
            "comment": args.get("comment"),
        }
    }

    result = client.graphql_run(query=query, variables=variables)

    try:
        comment = result["data"]["updateInvestigationComment"]
    except (KeyError, TypeError):
        raise ValueError(
            f"Failed to locate/update comment: {result['errors'][0]['message']}"
        )

    results = CommandResults(
        outputs_prefix="TaegisXDR.CommentUpdate",
        outputs_key_field="id",
        outputs=comment,
        readable_output=tableToMarkdown(
            "Taegis Comment",
            comment,
            removeNull=True,
        ),
        raw_response=result,
    )

    return results


MUTATION_CLOSE_INVESTIGATION = """
mutation CloseInvestigation($input: CloseInvestigationInput!) {
  closeInvestigation(input: $input) {
    id
    updatedAt
    updatedById
    status
    closeReason
    __typename
  }
}
"""


def close_investigation_command(client: Client, xdr_base_url: str, args=None):
    """
    Close a Taegis investigation using the closeInvestigation mutation.
    Input: id (required), reason (required), status (required, e.g. CLOSED_INCONCLUSIVE),
    alerts_resolution_status (required by Taegis; e.g. TRUE_POSITIVE_BENIGN, OTHER). Defaults to OTHER if not provided.
    """
    if not args.get("id"):
        raise ValueError("Cannot close investigation without id defined")
    if not args.get("status") or str(args.get("status", "")).strip() == "":
        raise ValueError(
            "Cannot close investigation without status (e.g. CLOSED_INCONCLUSIVE)"
        )
    if args.get("status") not in INVESTIGATION_STATUSES:
        raise ValueError(f"status must be one of: {INVESTIGATION_STATUSES}")
    reason = args.get("reason")
    if reason is None or str(reason).strip() == "":
        reason = "Closed from Cortex XSOAR"
    else:
        reason = str(reason).strip()
    alerts_resolution = (
        args.get("alerts_resolution_status")
        or args.get("taegisxdrdetectionstatus")
        or args.get("alertstatus")
    )
    if not alerts_resolution or str(alerts_resolution).strip() == "":
        alerts_resolution = "OTHER"
    else:
        alerts_resolution = str(alerts_resolution).strip()
    variables = {
        "input": {
            "id": args.get("id"),
            "reason": reason,
            "status": args.get("status"),
            "alertsResolutionStatus": alerts_resolution,
        }
    }
    result = client.graphql_run(query=MUTATION_CLOSE_INVESTIGATION, variables=variables)
    try:
        investigation = result["data"]["closeInvestigation"]
        investigation["url"] = generate_id_url(
            xdr_base_url, "investigations", investigation["id"]
        )
    except (KeyError, TypeError):
        raise ValueError(
            f"Failed to close investigation: {result.get('errors', [{}])[0].get('message', 'Unknown error')}"
        )
    return CommandResults(
        outputs_prefix="TaegisXDR.InvestigationClose",
        outputs_key_field="id",
        outputs=investigation,
        readable_output=tableToMarkdown(
            "Taegis Investigation Closed",
            investigation,
            removeNull=True,
            url_keys=("url",),
        ),
        raw_response=result,
    )


def update_investigation_command(client: Client, xdr_base_url: str, args=None):
    if not args.get("id"):
        raise ValueError("Cannot fetch investigation without id defined")

    # yml exposes this as key_findings (snake_case); keyFindings is the Taegis GraphQL field name,
    # also used internally by taegis_push_assignee_status_command / update_remote_system_command.
    if "key_findings" in args and "keyFindings" not in args:
        args["keyFindings"] = args["key_findings"]

    fields: str = args.get("fields") or "id shortId"

    query = f"""
    mutation updateInvestigationV2($input: UpdateInvestigationV2Input!) {{
        updateInvestigationV2(input: $input) {{
            {fields}
        }}
    }}
    """

    variables = {"input": {"id": args.get("id")}}

    for field in INVESTIGATION_UPDATE_FIELDS:
        # Allow keyFindings when present in args even if empty (so clearing details in XSOAR clears Taegis Key Findings)
        if field != "keyFindings" and not args.get(field):
            continue
        if field == "keyFindings" and field not in args:
            continue

        if field == "assigneeId" and not _is_valid_assignee_id(args["assigneeId"]):
            raise ValueError(
                "assigneeId MUST be '@secureworks', '@customer', 'auth0|...', or a tenant user UUID"
            )
        if field == "priority":
            # CLI and playbook args arrive as strings ("3"); Taegis GraphQL priority is Int.
            priority = arg_to_number(args["priority"])
            if priority is None or not 0 < priority < 5:
                raise ValueError("Priority must be between 1-4")
            variables["input"]["priority"] = priority
            continue
        if field == "status" and args.get("status") not in INVESTIGATION_STATUSES:
            raise ValueError(
                f"The provided status, {args['status']}, is not valid for updating an investigation. "
                f"Supported Status Values: {INVESTIGATION_STATUSES}"
            )
        if field == "type" and args.get("type") not in INVESTIGATION_TYPES:
            raise ValueError(
                f"The provided type, {args['type']}, is not valid for updating an investigation. "
                f"Supported Type Values: {INVESTIGATION_TYPES}"
            )

        if field == "tags":
            variables["input"]["tags"] = argToList(args["tags"])
        else:
            variables["input"][field] = args.get(field)

    if len(variables["input"]) < 2:
        raise ValueError(
            f"No valid investigation fields provided. Supported Update Fields: {INVESTIGATION_UPDATE_FIELDS}"
        )

    result = client.graphql_run(query=query, variables=variables)

    try:
        investigation = result["data"]["updateInvestigationV2"]
        investigation["url"] = generate_id_url(
            xdr_base_url, "investigations", investigation["id"]
        )
    except (KeyError, TypeError):
        raise ValueError(
            f"Failed to locate/update investigation: {result['errors'][0]['message']}"
        )

    results = CommandResults(
        outputs_prefix="TaegisXDR.InvestigationUpdate",
        outputs_key_field="id",
        outputs=investigation,
        readable_output=tableToMarkdown(
            "Taegis Investigation",
            investigation,
            removeNull=True,
            url_keys=("url"),
        ),
        raw_response=result,
    )

    return results


def archive_investigation_command(client: Client, xdr_base_url: str, args=None):
    investigation_id = args.get("id")
    if not investigation_id:
        raise ValueError("Cannot archive investigation, missing investigation id")

    fields: str = args.get("fields") or "id"

    query = f"""
    mutation ($investigation_id: ID!) {{
      archiveInvestigation(investigation_id: $investigation_id) {{
        {fields}
      }}
    }}
    """

    variables = {"investigation_id": investigation_id}
    result = client.graphql_run(query=query, variables=variables)
    try:
        investigation = result["data"]["archiveInvestigation"]
        status = "Successfully Archived Investigation"
    except (KeyError, TypeError):
        raise ValueError(f"Could not locate investigation with id: {investigation_id}")

    archive_results = {
        "id": investigation_id,
        "result": investigation,
        "status": status,
        "url": generate_id_url(xdr_base_url, "investigations", investigation_id),
    }

    results = CommandResults(
        outputs_prefix="TaegisXDR.ArchivedInvestigation",
        outputs_key_field="id",
        outputs=archive_results,
        readable_output=tableToMarkdown(
            "Taegis Investigation Archiving",
            archive_results,
            removeNull=True,
            url_keys=("url"),
        ),
        raw_response=result,
    )

    return results


def unarchive_investigation_command(client: Client, xdr_base_url: str, args=None):
    investigation_id = args.get("id")
    if not investigation_id:
        raise ValueError("Cannot unarchive investigation, missing investigation id")

    fields: str = args.get("fields") or "id"

    query = f"""
    mutation ($investigation_id: ID!) {{
      unArchiveInvestigation(investigation_id: $investigation_id) {{
        {fields}
      }}
    }}
    """

    variables = {"investigation_id": investigation_id}
    result = client.graphql_run(query=query, variables=variables)
    try:
        investigation = result["data"]["unArchiveInvestigation"]
        status = "Successfully Unarchived Investigation"
    except (KeyError, TypeError):
        if result["errors"][0].get("message"):
            investigation = {}
            status = "Investigation is not currently archived"
        else:
            raise ValueError(
                f"Could not locate investigation with id: {investigation_id}"
            )

    archive_results = {
        "id": investigation_id,
        "result": investigation,
        "status": status,
        "url": generate_id_url(xdr_base_url, "investigations", investigation_id),
    }

    results = CommandResults(
        outputs_prefix="TaegisXDR.UnarchivedInvestigation",
        outputs_key_field="id",
        outputs=archive_results,
        readable_output=tableToMarkdown(
            "Taegis Investigation Unarchiving",
            archive_results,
            removeNull=True,
            url_keys=("url"),
        ),
        raw_response=result,
    )

    return results


QUERY_ENTITY_CONTEXT_ASSOCIATED_ENTITIES = """
query EntityContextAssociatedEntities(
  $entryPoint: EntityContextEntryPoint!
  $page: EntityContextPageInput
  $filters: EntityContextAssociatedEntitiesFilters!
) {
  entityContextAssociatedEntities(
    entryPoint: $entryPoint
    page: $page
    filters: $filters
  ) {
    count
    entities {
      firstSeen
      id
      displayName
      identifiers
      identities
      lastSeen
      properties {
        cardinality
        dataType
        name
        values
        __typename
      }
      enrichments {
        threatContext {
          file { reputation_stats { vt_malicious apivoid_detections vt_suspicious __typename } __typename }
          ip { reputation_stats { vt_malicious vt_suspicious apivoid_detections __typename } __typename }
          domain { reputation_stats { apivoid_detections vt_malicious vt_suspicious __typename } __typename }
          __typename
        }
        asset {
          hostnames { hostname hostId createdAt id updatedAt __typename }
          __typename
        }
        __typename
      }
      tenant
      type
      __typename
    }
    pageInfo {
      endRange
      hasNext
      startRange
      __typename
    }
    __typename
  }
}
"""


def fetch_entity_context_associated_entities(
    client: Client, investigation_id: str, page_size: int = 100
):
    """
    Fetch entities associated with an investigation via entityContextAssociatedEntities.
    Uses the Entity Context API (entryPoint type INVESTIGATION). Paginates until all entities are retrieved.
    Returns a list of entity objects (each with id, displayName, type, identifiers, etc.).
    """
    all_entities: list = []
    start_range = 0
    while True:
        variables = {
            "entryPoint": {"ids": [investigation_id], "type": "INVESTIGATION"},
            "page": {"startRange": start_range, "endRange": start_range + page_size},
            "filters": {"filter": {}, "sortBy": "lastSeen", "sortOrder": "DESC"},
        }
        result = client.graphql_run(
            query=QUERY_ENTITY_CONTEXT_ASSOCIATED_ENTITIES, variables=variables
        )
        if result.get("errors") and result["errors"]:
            raise ValueError(
                result["errors"][0].get(
                    "message", "entityContextAssociatedEntities failed"
                )
            )
        data = result.get("data", {}).get("entityContextAssociatedEntities") or {}
        entities = data.get("entities") or []
        all_entities.extend(entities)
        page_info = data.get("pageInfo") or {}
        if not page_info.get("hasNext"):
            break
        start_range = (page_info.get("endRange") or start_range) + 1
    return all_entities


def get_remote_data_command(
    client: Client, xdr_base_url: str, args: dict = None, params: dict = None
):
    """
    getRemoteData command for XSOAR mirroring
    Fetches the latest investigation data from Taegis and returns it in XSOAR mirroring format

    This command is automatically called by XSOAR when mirroring is enabled.
    Uses GetRemoteDataArgs from CommonServerPython for structured argument parsing.

    Args:
        client: Taegis XDR client
        xdr_base_url: XDR base URL for investigation/alert links
        args: Command arguments (if None, will get from demisto.args())
        params: Integration parameters (if None, will get from demisto.params())

    Returns:
        List[Dict]: First element is the investigation data, subsequent elements are entries (comments, etc.)
    """
    demisto.debug("getRemoteData command called for mirroring")
    demisto.debug(
        f"getRemoteData - integration instance: {demisto.integrationInstance()}"
    )

    # Get args and params if not provided (XSOAR may call without passing them)
    if args is None:
        try:
            args = demisto.args()
            demisto.debug(f"getRemoteData: Got args from demisto.args(): {args}")
        except Exception as e:
            demisto.debug(f"getRemoteData: demisto.args() failed: {str(e)}")
            args = {}

    if params is None:
        try:
            params = demisto.params()
            demisto.debug("getRemoteData: Got params from demisto.params()")
        except Exception as e:
            demisto.debug(f"getRemoteData: demisto.params() failed: {str(e)}")
            params = {}

    # Ensure args is a dict (it might be None or empty)
    if not args or not isinstance(args, dict):
        args = {}
        demisto.debug("getRemoteData: args was None or not a dict, using empty dict")

    # Parse arguments - XSOAR passes 'id' and 'lastUpdate' when calling get-remote-data automatically
    # Try GetRemoteDataArgs first, but fallback to manual parsing if it fails
    investigation_id = None
    last_update = None

    try:
        parsed_args = GetRemoteDataArgs(args)
        investigation_id = parsed_args.remote_incident_id
        last_update = parsed_args.last_update
        demisto.debug(
            f"getRemoteData: Using GetRemoteDataArgs - remote_incident_id={investigation_id}, last_update={last_update}"
        )
    except Exception as e:
        # Fallback to manual parsing if GetRemoteDataArgs fails (e.g., if 'id' is not mapped to remote_incident_id)
        demisto.debug(
            f"getRemoteData: GetRemoteDataArgs failed ({str(e)}), using manual parsing"
        )
        # XSOAR passes 'id' (not 'remote_incident_id') when calling automatically
        investigation_id = (
            args.get("id") or args.get("remoteId") or args.get("remote_incident_id")
        )
        last_update = args.get("lastUpdate") or args.get("last_update")
        demisto.debug(
            f"getRemoteData: Manual parsing - id={investigation_id}, lastUpdate={last_update}"
        )

    if not investigation_id:
        # Try to get investigation ID from incident context (dbotMirrorId)
        # Context Data stores dbotMirrorId on the incident object - check both top-level and CustomFields
        demisto.debug(
            "getRemoteData: investigation_id not in args, trying to get from incident context"
        )
        try:
            incident = demisto.incident()
            if incident and isinstance(incident, dict):
                # Check top-level first (Context Data shows incident.dbotMirrorId)
                investigation_id = incident.get("dbotMirrorId", "") or incident.get(
                    "dbotmirrorid", ""
                )
                if investigation_id:
                    demisto.debug(
                        f"getRemoteData: Got investigation ID from incident.dbotMirrorId: {investigation_id}"
                    )
                if not investigation_id:
                    custom_fields = incident.get("CustomFields", {})
                    if isinstance(custom_fields, dict):
                        investigation_id = custom_fields.get(
                            "dbotMirrorId", ""
                        ) or custom_fields.get("dbotmirrorid", "")
                        if investigation_id:
                            demisto.debug(
                                f"getRemoteData: Got investigation ID from incident.CustomFields.dbotMirrorId: {investigation_id}"
                            )
        except Exception as e:
            import traceback

            demisto.debug(
                f"getRemoteData: Could not get incident context: {str(e)}\nTraceback: {traceback.format_exc()}"
            )

    if not investigation_id:
        # Provide more helpful error message with debug info
        error_details = f"Args keys: {list(args.keys()) if args else 'None'}, Args values: {args if args else 'None'}"
        demisto.error(f"getRemoteData: Missing investigation ID. {error_details}")
        raise ValueError(
            f"Investigation ID is required for getRemoteData. Provide 'id' parameter or ensure incident "
            f"has 'dbotMirrorId' set. {error_details}"
        )

    # Get lastUpdate timestamp if provided (XSOAR passes this to only fetch changes since last update)
    if last_update:
        demisto.debug(f"getRemoteData: lastUpdate={last_update}")

    # Get tenant_id from args, params, or incident context
    tenant_id = args.get("tenant_id", "")
    if not tenant_id:
        # Try to get from params (integration instance configuration)
        tenant_id = params.get("tenant_id", "")
    if not tenant_id:
        # Try to get from incident context if available
        try:
            incident = demisto.incident()
            if incident and isinstance(incident, dict):
                custom_fields = incident.get("CustomFields", {})
                if isinstance(custom_fields, dict):
                    tenant_id = custom_fields.get("tenantid", "")
        except Exception:
            pass

    demisto.debug(
        f"getRemoteData: investigation_id={investigation_id}, tenant_id={tenant_id}"
    )

    # Fetch investigation details
    investigation_args = {"id": investigation_id}
    if tenant_id:
        investigation_args["tenant_id"] = tenant_id

    # Fetch investigation details - ensure we get keyFindings
    investigation_result = fetch_investigation_command(
        client, xdr_base_url, investigation_args
    )
    investigation = (
        investigation_result.outputs[0] if investigation_result.outputs else {}
    )

    if not investigation:
        demisto.debug(f"getRemoteData: Investigation {investigation_id} not found")
        return f"Investigation {investigation_id} was not found."

    # Debug: Log what we got from the investigation
    demisto.debug(
        f"getRemoteData: Investigation fetched - keyFindings present: "
        f"{'keyFindings' in investigation or 'key_findings' in investigation}"
    )
    if investigation.get("keyFindings") or investigation.get("key_findings"):
        key_findings_value = investigation.get("keyFindings") or investigation.get(
            "key_findings", ""
        )
        demisto.debug(
            f"getRemoteData: keyFindings value length: {len(str(key_findings_value))}"
        )

    # Log when investigation was last updated (for debugging). We always return mirrored_data below
    # so XSOAR can update Source Status and other fields (e.g. after we pushed status from update_remote_system).
    # Previously we returned [{}] when lastUpdate >= investigation_updated_ts, but that prevented Source Status
    # from ever updating when the only change was our push to Taegis (lastUpdate could be after investigation_updated_ts).
    if last_update:
        try:
            timestamp_field = (
                params.get("mirror_timestamp_field") or "updated_at"
            ).strip() or "updated_at"
            investigation_updated = (
                investigation.get(timestamp_field)
                or investigation.get("updated_at")
                or investigation.get("updatedAt")
            )
            if investigation_updated:
                demisto.debug(
                    f"getRemoteData: Investigation {investigation_id} updated_at={investigation_updated}, "
                    f"lastUpdate={last_update}; returning current state so XSOAR can sync (e.g. Source Status)"
                )
        except Exception as e:
            demisto.debug(f"getRemoteData: Error checking timestamps: {str(e)}")

    # Fetch case entities via Entity Context Associated Entities API
    entities_data = []
    try:
        entities_data = fetch_entity_context_associated_entities(
            client, investigation_id, page_size=100
        )
    except Exception as e:
        demisto.debug(
            f"getRemoteData: Could not fetch entity context associated entities: {e}"
        )

    # Transform entities to grid format (supports new entityContextAssociatedEntities shape)
    entities_grid = transform_entities_to_grid(entities_data)

    # Fetch investigation alerts (detections) for grid display
    alerts_grid = []
    try:
        alerts_grid = fetch_investigation_alerts_for_grid(
            client, xdr_base_url, investigation_id
        )
    except Exception as e:
        demisto.debug(
            f"getRemoteData: Could not fetch investigation alerts for grid: {e}"
        )

    # Fetch comments (used to add new comments as War Room notes and for synced-IDs dedup)
    comments_result = fetch_comments_command(client, xdr_base_url, investigation_args)
    comments = comments_result.outputs if comments_result.outputs else []

    # Use sharelink as Incident Link; avoid unnecessarily updating XSOAR with a new sharelink if the incident
    # already has a sharelink (e.g. from initial fetch) that hasn't expired). Defensive: incident() may be None in mirroring.
    sharelink_url = ""
    try:
        current_incident = demisto.incident()
        if current_incident is None or not isinstance(current_incident, dict):
            pass
        else:
            # XSOAR may return incident nested under "incident" or "Incident"; use inner dict only if it
            # is a dict to avoid NoneType subscript
            data = current_incident.get("incident") or current_incident.get("Incident")
            if data is None or not isinstance(data, dict):
                data = current_incident
            current_url = ""
            if isinstance(data, dict):
                current_url = (data.get("url") or "").strip()
                if not current_url:
                    cf = data.get("CustomFields")
                    if isinstance(cf, dict):
                        current_url = (
                            cf.get("url")
                            or cf.get("incidentlink")
                            or cf.get("Incident Link")
                            or ""
                        ).strip()
            if current_url and "/share/" in str(current_url):
                sharelink_url = current_url
                demisto.debug(
                    "getRemoteData: Keeping existing sharelink URL (not expired / no unnecessary update)"
                )
    except Exception as e:
        demisto.debug(f"getRemoteData: Could not get current incident URL: {e}")
    if not sharelink_url:
        try:
            sharelink_args = {"id": investigation_id, "type": "investigationId"}
            sharelink_result = create_sharelink_command(
                client, xdr_base_url, sharelink_args
            )
            if sharelink_result.outputs:
                sharelink_url = sharelink_result.outputs.get("url", "")
        except Exception as e:
            demisto.debug(f"Could not create share link (may already exist): {str(e)}")
        if not sharelink_url:
            sharelink_url = investigation.get("url", "")

    # Build the mirrored data structure matching the mapper format
    # The mapper expects: status, priority, description, key_findings, assignee, assignee_id, tags, tenant_id,
    # created_at, url, id
    # key_findings maps to XSOAR "Taegis XDR Key Findings" (taegisxdrkeyfindings) via incoming mapper
    # Taegis XDR Assignee (taegisxdrassignee) is set below from assignee_id/friendly label; ensure assignee
    # has name for fallback.
    assignee_id = investigation.get("assignee_id") or investigation.get("assigneeId")
    assignee = investigation.get("assignee") or {}
    if not isinstance(assignee, dict):
        assignee = {}
    # When assignee_id is @customer or @secureworks, always use it for assignee/display (API may still
    # return previous user in assignee object).
    # Otherwise when assignee_id is set but assignee.name is missing, derive name from assignee_id.
    if assignee_id and str(assignee_id).strip().lower() in (
        "@customer",
        "@secureworks",
    ):
        assignee = {"name": str(assignee_id).strip(), "id": assignee_id}
    elif assignee_id and not (assignee.get("name") or assignee.get("displayName")):
        assignee = {"name": str(assignee_id).strip(), "id": assignee_id}
    inv_status = investigation.get("status", "")
    mirrored_data = {
        "id": investigation.get("id"),
        "status": inv_status,
        "taegisxdrcasestatus": inv_status,
        "priority": investigation.get("priority"),
        "description": investigation.get("title", investigation.get("description", "")),
        "key_findings": investigation.get(
            "keyFindings", investigation.get("key_findings", "")
        ),
        "tenant_id": investigation.get("tenant_id", tenant_id),
        "shortId": investigation.get("shortId", ""),
        "assignee": assignee,
        "assignee_id": assignee_id,
        "tags": investigation.get("tags", []),
        "created_at": investigation.get("created_at", ""),
        "created_by": investigation.get("created_by", ""),
        "updated_at": investigation.get("updatedAt")
        or investigation.get(
            "updated_at", ""
        ),  # Prefer updatedAt (v2 API) with fallback to updated_at
        "url": sharelink_url or investigation.get("url", ""),
        "taegisxdr_type": "case",
    }
    # Set taegisxdrassignee: Taegis assignee_id is source of truth. Resolve display name so it always matches
    # the current assignee (avoid showing stale name when assignee was changed in Taegis after XSOAR push).
    try:
        assignee_id_str = str(assignee_id).strip() if assignee_id else ""
        if assignee_id_str.lower() in ("@customer", "@secureworks"):
            mirrored_data["taegisxdrassignee"] = assignee_id_str
        else:
            display_value = ""
            current_inc = demisto.incident()
            raw = None
            if current_inc is not None and isinstance(current_inc, dict):
                data = current_inc.get("incident") or current_inc.get("Incident")
                data = data if isinstance(data, dict) else current_inc
                if isinstance(data, dict):
                    raw = data.get("taegisxdrassigneeoptionsdata")
                    if not raw:
                        cf = data.get("CustomFields")
                        if isinstance(cf, dict):
                            raw = cf.get("taegisxdrassigneeoptionsdata")
            if raw and assignee_id_str:
                try:
                    if isinstance(raw, str) and raw.strip().startswith("taegis_users:"):
                        import base64

                        s = raw.strip()[len("taegis_users:") :]
                        b = base64.b64decode(s)
                        raw = b.decode("utf-8") if isinstance(b, bytes) else b
                    data = json.loads(raw) if not isinstance(raw, dict) else raw
                    if isinstance(data, dict) and "label_to_id" in data:
                        id_to_label = {v: k for k, v in data["label_to_id"].items()}
                        friendly = id_to_label.get(assignee_id_str)
                        if friendly:
                            display_value = str(friendly).strip()
                except (ValueError, TypeError):
                    pass
            if not display_value and assignee_id_str:
                user_dict = _fetch_tenant_user_by_id(client, assignee_id_str)
                if user_dict:
                    display_value = _friendly_owner_label(user_dict)
            mirrored_data["taegisxdrassignee"] = display_value or assignee_id_str or ""
    except (ValueError, TypeError, KeyError):
        assignee_id_str_ex = str(assignee_id).strip() if assignee_id else ""
        if assignee_id_str_ex and assignee_id_str_ex.lower() not in (
            "@customer",
            "@secureworks",
        ):
            try:
                user_dict = _fetch_tenant_user_by_id(client, assignee_id_str_ex)
                if user_dict:
                    mirrored_data["taegisxdrassignee"] = _friendly_owner_label(
                        user_dict
                    )
                else:
                    mirrored_data["taegisxdrassignee"] = assignee_id_str_ex
            except Exception:
                mirrored_data["taegisxdrassignee"] = assignee_id_str_ex
        else:
            mirrored_data["taegisxdrassignee"] = assignee_id_str_ex or (
                assignee_id or ""
            )

    # Force assignee display to match assignee_id when @customer or @secureworks (handles API returning
    # "customer"/"secureworks" without @, or mapper/merge overwriting taegisxdrassignee with stale assignee name).
    aid_final = str(assignee_id).strip() if assignee_id else ""
    if aid_final:
        a_lower = aid_final.lower()
        if a_lower in ("@customer", "customer"):
            mirrored_data["assignee_id"] = "@customer"
            mirrored_data["taegisxdrassignee"] = "@customer"
            mirrored_data["assignee"] = {"name": "@customer", "id": "@customer"}
        elif a_lower in ("@secureworks", "secureworks"):
            mirrored_data["assignee_id"] = "@secureworks"
            mirrored_data["taegisxdrassignee"] = "@secureworks"
            mirrored_data["assignee"] = {"name": "@secureworks", "id": "@secureworks"}

    # Ensure assignee object matches assignee_id and resolved display name so the incoming mapper
    # does not overwrite taegisxdrassignee with stale assignee.name from the API (e.g. API returns
    # assignee_id=Sam but assignee/assigneeSubject still has Ryan).
    if assignee_id and str(assignee_id).strip().lower() not in (
        "@customer",
        "@secureworks",
    ):
        display_for_assignee = (
            mirrored_data.get("taegisxdrassignee") or str(assignee_id).strip()
        )
        mirrored_data["assignee"] = {"id": assignee_id, "name": display_for_assignee}

    # Force status/taegisxdrcasestatus from investigation so Taegis is source of truth (e.g. user changed
    # status in Taegis to ACTIVE; XSOAR must show ACTIVE).
    current_status = (
        investigation.get("status") or investigation.get("Status") or inv_status or ""
    ).strip()
    if current_status and current_status in INVESTIGATION_STATUSES:
        mirrored_data["status"] = current_status
        mirrored_data["taegisxdrcasestatus"] = current_status

    # Map priority to XSOAR severity (for severity field mapping)
    if mirrored_data.get("priority"):
        mirrored_data["severity"] = map_priority_from_taegis(mirrored_data["priority"])

    # Add entities to the context for field mapping
    if entities_grid:
        mirrored_data["taegisxdrcaseentities"] = entities_grid
    # Add investigation alerts (detections) for grid display
    if alerts_grid:
        mirrored_data["taegisxdrcasedetections"] = alerts_grid

    # Add new Taegis comments as War Room notes (first-class Notes). Dedup by lastUpdate: only add comments
    # created *after* last_update so we never duplicate even when demisto.incident() is None in mirroring.
    entries = []
    last_update_dt = None
    if last_update:
        try:
            last_update_dt = dateparser.parse(
                str(last_update), settings={"TIMEZONE": "UTC"}
            )
            if last_update_dt and getattr(last_update_dt, "tzinfo", None) is None:
                last_update_dt = last_update_dt.replace(tzinfo=UTC)
        except Exception as e:
            demisto.debug(
                f"getRemoteData: Could not parse lastUpdate for comment dedup: {e}"
            )
    comment_tag_from_taegis = params.get("comment_tag_from_taegis", "CommentFromTaegis")
    all_comment_ids = []
    for comment in comments or []:
        cid_raw = comment.get("id")
        cid = str(cid_raw).strip() if cid_raw is not None else ""
        if cid:
            all_comment_ids.append(cid)
        created_str = comment.get("createdAt") or comment.get("created_at") or ""
        comment_dt = None
        if created_str:
            try:
                comment_dt = dateparser.parse(
                    str(created_str), settings={"TIMEZONE": "UTC"}
                )
                if comment_dt and getattr(comment_dt, "tzinfo", None) is None:
                    comment_dt = comment_dt.replace(tzinfo=UTC)
            except Exception:
                pass
        # When lastUpdate is missing/unparseable, add all (initial sync). Otherwise only add comments created after last sync.
        if comment_dt is None:
            add_note = False
        elif last_update_dt is None:
            add_note = True
        else:
            add_note = comment_dt > last_update_dt
        if add_note:
            entries.append(
                {
                    "Type": 1,
                    "ContentsFormat": "markdown",
                    "Contents": _format_single_comment_for_note(comment),
                    "Tags": [comment_tag_from_taegis],
                }
            )
    mirrored_data["taegisxdrcasecommentsyncedids"] = ",".join(sorted(all_comment_ids))
    if comments and last_update_dt and len(entries) < len(comments):
        demisto.debug(
            f"getRemoteData: adding {len(entries)} new comment note(s), "
            f"skipping {len(comments) - len(entries)} (created before lastUpdate)"
        )

    # Check if investigation is closed and close_incident is enabled
    close_incident = params.get("close_incident", "true")
    investigation_status = investigation.get("status", "")

    if (
        close_incident
        and close_incident != "false"
        and investigation_status
        and investigation_status.startswith("CLOSED_")
    ):
        # Investigation is closed - add entry to close XSOAR incident unless we might be in a "recently reopened" race
        # (user reopened XSOAR, set ACTIVE; we might still see stale CLOSED_ from Taegis; skip close entry to avoid re-closing)
        REOPEN_GRACE_SECONDS = 90
        skip_close_entry = False
        try:
            current_inc = demisto.incident()
            if current_inc is not None and isinstance(current_inc, dict):
                # XSOAR may return incident nested under "incident" or "Incident"; use inner dict if present
                data = current_inc.get("incident") or current_inc.get("Incident")
                data = data if isinstance(data, dict) else current_inc
                if not isinstance(data, dict):
                    data = None
                inc_status = data.get("status") if data else None
                # XSOAR status 2 = Closed; if open (not 2), check if modified recently
                if inc_status is not None:
                    try:
                        inc_status_int = int(inc_status)
                    except (TypeError, ValueError):
                        inc_status_int = 2
                    if inc_status_int != 2 and data:
                        modified_raw = (
                            data.get("modified") or data.get("modifiedDate") or ""
                        )
                        if modified_raw:
                            from datetime import datetime

                            try:
                                mod_dt = dateparser.parse(
                                    str(modified_raw), settings={"TIMEZONE": "UTC"}
                                )
                                if mod_dt:
                                    now_utc = datetime.now(UTC)
                                    if mod_dt.tzinfo is None:
                                        mod_dt = mod_dt.replace(tzinfo=UTC)
                                    age_seconds = (now_utc - mod_dt).total_seconds()
                                    if 0 <= age_seconds <= REOPEN_GRACE_SECONDS:
                                        skip_close_entry = True
                                        demisto.debug(
                                            f"getRemoteData: Skipping close entry - incident is open and "
                                            f"modified {int(age_seconds)}s ago "
                                            f"(reopen grace period {REOPEN_GRACE_SECONDS}s)"
                                        )
                            except Exception as e:
                                demisto.debug(
                                    f"getRemoteData: Could not parse modified for grace check: {e}"
                                )
        except Exception as e:
            demisto.debug(
                f"getRemoteData: Could not get current incident for reopen grace check: {e}"
            )
        if not skip_close_entry:
            close_reason = (
                investigation_status.replace("CLOSED_", "").replace("_", " ").title()
            )
            close_notes = f"Investigation closed in Taegis XDR with status: {investigation_status}"
            taegis_close_reason = investigation.get("closeReason") or investigation.get(
                "close_reason"
            )
            if taegis_close_reason and str(taegis_close_reason).strip():
                close_notes += f"\n\nTaegis XDR close reason: {taegis_close_reason}"
            entries.append(
                {
                    "Type": 1,  # EntryType.NOTE
                    "Contents": {
                        "dbotIncidentClose": True,
                        "closeReason": close_reason,
                        "closeNotes": close_notes,
                    },
                    "ContentsFormat": "json",
                }
            )
            demisto.debug(
                f"getRemoteData: Investigation is closed ({investigation_status}), adding close entry to XSOAR incident"
            )
    elif investigation_status and not investigation_status.startswith("CLOSED_"):
        # Investigation is open/active - add entry to reopen XSOAR incident if it was closed (e.g. case reopened in Taegis)
        entries.append(
            {
                "Type": 1,  # EntryType.NOTE
                "Contents": {
                    "dbotIncidentReopen": True,
                },
                "ContentsFormat": "json",
            }
        )
        demisto.debug(
            f"getRemoteData: Investigation is open ({investigation_status}), adding reopen entry for XSOAR incident"
        )

    # Return mirrored object data - XSOAR will use this with the mapper to update the incident
    # XSOAR expects: [incident_data] + [entries...]
    # First element is the investigation data, subsequent elements are entries
    demisto.debug(
        f"getRemoteData returning: investigation data with "
        f"key_findings='{mirrored_data.get('key_findings', '')[:50]}...' + {len(entries)} entries"
    )
    demisto.debug(
        f"getRemoteData full mirrored_data keys: {list(mirrored_data.keys())}"
    )

    # Ensure we return a list with the investigation data as first element
    result = [mirrored_data] + entries
    return result


def get_modified_remote_data_command(
    client: Client, xdr_base_url: str, args: dict = None, params: dict = None
):
    """
    get-modified-remote-data command for XSOAR mirroring
    Queries for investigations that were modified since the last update.
    This optimizes mirroring by only calling get-remote-data on modified investigations.

    Single Taegis investigationsSearch: tenant_id (if configured) and mirror_timestamp_field >= last sync.
    No deleted_at predicate - same row set as (deleted_at is null OR deleted_at is not null) with the same
    time bound, so archived/soft-deleted investigations are included and incoming mirror can close XSOAR.

    This command is executed every 1 minute for each integration instance.
    If not implemented, XSOAR will call get-remote-data on all mirrored incidents.

    Returns:
        GetModifiedRemoteDataResponse: Response containing list of modified investigation IDs
    """
    demisto.debug("get-modified-remote-data command called")

    # Get args and params if not provided
    if args is None:
        try:
            args = demisto.args()
        except Exception:
            args = {}
    if params is None:
        try:
            params = demisto.params()
        except Exception:
            params = {}

    if not args or not isinstance(args, dict):
        args = {}

    # Parse last_update from args using GetModifiedRemoteDataArgs
    try:
        parsed_args = GetModifiedRemoteDataArgs(args)
        last_update_str = parsed_args.last_update
        demisto.debug(
            f"get-modified-remote-data: Using GetModifiedRemoteDataArgs - last_update={last_update_str}"
        )
    except Exception as e:
        # Fallback to manual parsing
        demisto.debug(
            f"get-modified-remote-data: GetModifiedRemoteDataArgs failed ({str(e)}), using manual parsing"
        )
        last_update_str = args.get("lastUpdate") or args.get("last_update")

    if not last_update_str:
        # When XSOAR calls automatically it always passes lastUpdate.
        # For manual testing, use a default (1 day ago) so the command returns useful results.
        from datetime import datetime, timedelta

        default_dt = datetime.now(UTC) - timedelta(days=1)
        last_update_str = default_dt.isoformat().replace("+00:00", "Z")
        demisto.debug(
            f"get-modified-remote-data: No lastUpdate in args (manual call?), using default: {last_update_str}"
        )

    # Parse last_update timestamp to Taegis query format
    try:
        from dateparser import parse as dateparse  # type: ignore
        from datetime import timedelta

        last_update_dt = dateparse(str(last_update_str), settings={"TIMEZONE": "UTC"})
        if not last_update_dt:
            demisto.debug(
                f"get-modified-remote-data: Could not parse last_update: {last_update_str}"
            )
            return GetModifiedRemoteDataResponse([])
        # Subtract 10s buffer so status/assignee changes in Taegis are not missed at the boundary
        last_update_dt = last_update_dt - timedelta(seconds=10)
        last_update_iso = last_update_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        demisto.debug(
            f"get-modified-remote-data: Parsed last_update to: {last_update_iso} (with 10s buffer)"
        )
    except Exception as e:
        demisto.error(f"get-modified-remote-data: Error parsing last_update: {str(e)}")
        return GetModifiedRemoteDataResponse([])

    # Get mirror_limit from params (default 100)
    mirror_limit = int(params.get("mirror_limit", "100"))

    # Timestamp field for "when was the investigation last updated" (like ServiceNow sys_updated_on)
    # investigationsSearch uses Investigation type and OrderFieldInput enum: both require snake_case (updated_at).
    # Normalize so "updatedAt" from config is sent as "updated_at" to avoid GRAPHQL_VALIDATION_FAILED.
    _raw = (
        params.get("mirror_timestamp_field") or "updated_at"
    ).strip() or "updated_at"
    timestamp_field = "updated_at" if _raw.lower() == "updatedat" else _raw

    # Get tenant_id from params
    tenant_id = params.get("tenant_id", "")

    # Query Taegis for investigations modified since last_update
    # investigationsSearch returns type Investigation which has updated_at (snake_case); OrderFieldInput
    # enum accepts updated_at only
    query = """
    query investigationsSearch(
        $page: Int,
        $perPage: Int,
        $orderByField: OrderFieldInput,
        $orderDirection: OrderDirectionInput,
        $query: String
    ) {
        investigationsSearch(
            page: $page
            perPage: $perPage
            orderByField: $orderByField
            orderDirection: $orderDirection
            query: $query
        ) {
            totalCount
            investigations {
                id
                updated_at
            }
        }
    }
    """

    # CQL: tenant + updated_at (or mirror_timestamp_field) only - includes archived rows (deleted_at set).
    query_parts = []
    if tenant_id:
        query_parts.append(f"tenant_id = '{tenant_id}'")
    query_parts.append(f"{timestamp_field} >= '{last_update_iso}'")
    query_filter = "WHERE " + " AND ".join(query_parts)
    demisto.debug(
        f"get-modified-remote-data: timestamp_field={timestamp_field}, filter: {query_filter}, perPage: {mirror_limit}"
    )

    modified_investigation_ids = []
    page = 0
    max_pages = 50
    try:
        while page < max_pages:
            variables = {
                "page": page,
                "perPage": mirror_limit,
                "orderByField": timestamp_field,
                "orderDirection": "asc",
                "query": query_filter,
            }
            result = client.graphql_run(query=query, variables=variables)
            if result.get("errors") and result["errors"]:
                error_msg = result["errors"][0].get("message", "Unknown error")
                demisto.error(f"get-modified-remote-data: GraphQL error: {error_msg}")
                if (
                    "rate limit" in error_msg.lower()
                    or "rate_limit" in error_msg.lower()
                ):
                    return_error("API rate limit")
                return_error(f"skip update: {error_msg}")
            search_result = result.get("data", {}).get("investigationsSearch", {})
            investigations = search_result.get("investigations", [])
            total_count = search_result.get("totalCount", 0)
            ids_page = [inv.get("id") for inv in investigations if inv.get("id")]
            modified_investigation_ids.extend(ids_page)
            if (
                len(investigations) < mirror_limit
                or len(modified_investigation_ids) >= total_count
            ):
                break
            page += 1
        demisto.debug(
            f"get-modified-remote-data: Found {len(modified_investigation_ids)} modified investigations"
        )
        return GetModifiedRemoteDataResponse(modified_investigation_ids)
    except Exception as e:
        error_msg = str(e)
        demisto.error(f"get-modified-remote-data: Error querying Taegis: {error_msg}")
        if "rate limit" in error_msg.lower() or "rate_limit" in error_msg.lower():
            return_error("API rate limit")
        return_error(f"skip update: {error_msg}")


def taegis_push_assignee_status_command(
    client: Client, xdr_base_url: str, args: dict = None, params: dict = None
):
    """
    Push current XSOAR incident assignee and Taegis case status to Taegis (explicit sync).
    Reads assignee and status from the current incident (CustomFields). Use this after changing
    assignee or status in XSOAR to update Taegis; next mirror refresh will reflect the update in XSOAR.
    """
    args = args or demisto.args()
    incident = demisto.incident()
    if not incident or not isinstance(incident, dict):
        raise ValueError(
            "No current incident context. Run this action from an incident."
        )
    inner = incident.get("incident") or incident.get("Incident") or incident
    if not isinstance(inner, dict):
        inner = incident
    custom = inner.get("CustomFields") or inner.get("customFields") or {}
    if not isinstance(custom, dict):
        custom = {}
    investigation_id = (
        args.get("id") or inner.get("dbotMirrorId") or custom.get("dbotMirrorId")
    )
    if not investigation_id or str(investigation_id).strip() == "":
        raise ValueError(
            "Investigation ID is required. This incident must be mirrored from Taegis (dbotMirrorId set)."
        )
    investigation_id = str(investigation_id).strip()
    tenant_id = (
        args.get("tenant_id") or inner.get("tenant_id") or custom.get("tenantid") or ""
    )
    if tenant_id:
        tenant_id = str(tenant_id).strip()
    # Prefer form/args over incident so layout button form can drive the update (display fields stay read-only and never dirty)
    assignee_from_args = args.get("assignee_id") or args.get("assignee")
    assignee_raw = (
        assignee_from_args
        if assignee_from_args and str(assignee_from_args).strip()
        else (
            inner.get("taegisxdrassignee")
            or custom.get("taegisxdrassignee")
            or inner.get("assignee")
        )
    )
    assignee = str(assignee_raw).strip() if assignee_raw else None
    status_from_args = args.get("status")
    status_raw = (
        (
            status_from_args
            if status_from_args
            and str(status_from_args).strip() in INVESTIGATION_STATUSES
            else None
        )
        or inner.get("taegisxdrcaseclosereason")
        or custom.get("taegisxdrcaseclosereason")
        or inner.get("taegisxdrcasestatus")
        or custom.get("taegisxdrcasestatus")
        or inner.get("status")
    )
    status = (
        str(status_raw).strip()
        if status_raw and str(status_raw).strip() in INVESTIGATION_STATUSES
        else None
    )
    if not assignee and not status:
        raise ValueError(
            "Enter Assignee and/or Status in the form, or set Taegis XDR Assignee and/or Taegis XDR Case "
            "Status on the incident, then run this action."
        )
    label_to_id = None
    options_raw = inner.get("taegisxdrassigneeoptionsdata") or custom.get(
        "taegisxdrassigneeoptionsdata"
    )
    if (
        options_raw
        and isinstance(options_raw, str)
        and options_raw.strip().startswith("taegis_users:")
    ):
        import base64
        import json

        try:
            b = base64.b64decode(options_raw.strip()[len("taegis_users:") :])
            data = json.loads(b.decode("utf-8") if isinstance(b, bytes) else b)
            if isinstance(data, dict) and data.get("label_to_id"):
                label_to_id = data["label_to_id"]
        except Exception:
            pass
    if not label_to_id and assignee:
        try:
            tenant_users = _fetch_all_tenant_users(client, page_size=100)
            label_to_id = {"@customer": "@customer", "@secureworks": "@secureworks"}
            for u in tenant_users:
                uid = u.get("id")
                if uid:
                    label_to_id[_friendly_owner_label(u)] = uid
        except Exception as e:
            demisto.debug(
                f"taegis-push-assignee-status: Could not build label_to_id: {e}"
            )

    def _resolve_assignee(val):
        if not val:
            return val
        if label_to_id and val in label_to_id:
            return label_to_id[val]
        s = str(val).strip().lower()
        if s == "customer":
            return "@customer"
        if s == "secureworks":
            return "@secureworks"
        return val

    assignee_id = _resolve_assignee(assignee) if assignee else None
    update_args = {"id": investigation_id}
    if tenant_id:
        update_args["tenant_id"] = tenant_id
    if assignee_id:
        if not _is_valid_assignee_id(assignee_id):
            raise ValueError(
                "assigneeId MUST be '@secureworks', '@customer', 'auth0|...', or a tenant user UUID"
            )
        update_args["assigneeId"] = assignee_id
    if status:
        update_args["status"] = status
    if (
        len(update_args) <= 2
        and "assigneeId" not in update_args
        and "status" not in update_args
    ):
        raise ValueError(
            "No valid assignee or status to push. Set Taegis XDR Assignee and/or Taegis XDR Case Status."
        )
    update_investigation_command(client, xdr_base_url, update_args)
    parts = []
    if assignee_id:
        parts.append(f"Assignee = {assignee_id}")
    if status:
        parts.append(f"Status = {status}")
    readable = (
        "Request change confirmed. Assignee and status updated in Taegis: "
        + "; ".join(parts)
        + ". Refresh the incident to see the update reflected in Cortex XSOAR."
    )
    return CommandResults(
        readable_output=readable,
        outputs_prefix="TaegisXDR.PushAssigneeStatus",
        outputs_key_field="id",
        outputs={
            "id": investigation_id,
            "assigneeId": assignee_id,
            "status": status,
            "message": readable,
        },
    )


def update_remote_system_command(
    client: Client, xdr_base_url: str, args: dict = None, params: dict = None
):
    """
    updateRemoteSystem command for XSOAR mirroring
    Updates Taegis investigation based on changes made in XSOAR

    This command is automatically called by XSOAR when mirroring is enabled and changes are made in XSOAR.
    Uses UpdateRemoteSystemArgs from CommonServerPython for structured argument parsing.

    Returns:
        str: The remote investigation ID
    """
    demisto.debug("updateRemoteSystem command called for mirroring")
    demisto.debug(
        f"updateRemoteSystem - integration instance: {demisto.integrationInstance()}"
    )

    if not args:
        args = {}
    if not params:
        params = {}

    # Use UpdateRemoteSystemArgs for structured argument parsing (from CommonServerPython)
    try:
        parsed_args = UpdateRemoteSystemArgs(args)
        investigation_id = parsed_args.remote_incident_id
        incident_data = parsed_args.data
        entries = parsed_args.entries
        incident_changed = parsed_args.incident_changed
        delta = parsed_args.delta
        inc_status = parsed_args.inc_status  # Incident status (2 = Closed in XSOAR)
        demisto.debug(
            f"updateRemoteSystem: Using UpdateRemoteSystemArgs - remote_incident_id={investigation_id}, "
            f"incident_changed={incident_changed}, inc_status={inc_status}, "
            f"delta_keys={list(delta.keys()) if delta else []}"
        )
    except (AttributeError, NameError):
        # Fallback to manual parsing if UpdateRemoteSystemArgs is not available
        investigation_id = args.get("remoteId") or args.get("remote_incident_id")
        incident_data = args.get("data", {})
        entries = args.get("entries", [])
        incident_changed = args.get("incident_changed", True)
        delta = args.get("delta", {})
        inc_status = args.get("inc_status")  # Try to get from args directly
        demisto.debug(
            f"updateRemoteSystem: Using manual parsing - remoteId={investigation_id}, inc_status={inc_status}"
        )

    # Parse incident_data if it's a string (JSON)
    if isinstance(incident_data, str):
        import json

        try:
            incident_data = json.loads(incident_data)
            demisto.debug(f"updateRemoteSystem: parsed JSON data={incident_data}")
        except json.JSONDecodeError as e:
            demisto.debug(f"updateRemoteSystem: Failed to parse JSON data: {str(e)}")
            incident_data = {}

    demisto.debug(
        f"updateRemoteSystem: incident_data type={type(incident_data)}, "
        f"keys={list(incident_data.keys()) if isinstance(incident_data, dict) else 'not a dict'}"
    )
    demisto.debug(f"updateRemoteSystem: delta={delta}")

    # If investigation_id not in args, try to get from incident data
    if not investigation_id and isinstance(incident_data, dict):
        investigation_id = incident_data.get("dbotMirrorId")

    if not investigation_id:
        raise ValueError(
            "Investigation ID is required for updateRemoteSystem. Provide 'remoteId' or 'remote_incident_id' in args."
        )

    # Get tenant_id from various possible locations
    tenant_id = args.get("tenant_id", "")
    if not tenant_id and isinstance(incident_data, dict):
        custom_fields = incident_data.get("CustomFields", {})
        if isinstance(custom_fields, dict):
            tenant_id = custom_fields.get("tenantid", "")
        if not tenant_id:
            tenant_id = incident_data.get("tenant_id", "")

    # Track what needs to be updated
    update_args = {"id": investigation_id}
    if tenant_id:
        update_args["tenant_id"] = tenant_id

    updates_made = []

    # Helper to get current severity from a dict (delta or incident_data).
    # We use the built-in severity field for commonality (incoming mapper maps Taegis priority -> severity).
    # Also accept "Severity", "priority" (outgoing mapper), and CustomFields["External Severity"] for backward compatibility.
    def get_severity_from_dict(d: dict):
        if not isinstance(d, dict):
            return None
        v = d.get("severity") or d.get("Severity") or d.get("priority")
        if v is not None and v != "":
            return v
        cf = d.get("CustomFields") or {}
        if isinstance(cf, dict):
            return (
                cf.get("severity") or cf.get("Severity") or cf.get("External Severity")
            )
        return None

    # Helper to get current Key Findings from a dict (delta or incident_data).
    # XSOAR uses custom field taegisxdrkeyfindings (Taegis XDR Key Findings, markdown). Fallback to
    # details/key_findings for backward compat.
    def get_details_from_dict(d: dict):
        if not isinstance(d, dict):
            return None
        v = (
            d.get("taegisxdrkeyfindings")
            or d.get("details")
            or d.get("Details")
            or d.get("keyFindings")
            or d.get("key_findings")
        )
        if v is not None:
            return v if isinstance(v, str) else str(v)
        cf = d.get("CustomFields") or {}
        if isinstance(cf, dict):
            v = (
                cf.get("taegisxdrkeyfindings")
                or cf.get("details")
                or cf.get("Details")
                or cf.get("key_findings")
            )
            if v is not None:
                return v if isinstance(v, str) else str(v)
        return None

    # Helper to get alert/detection resolution status from incident (XSOAR field taegisxdrdetectionstatus ->
    # Taegis alertsResolutionStatus).
    def get_alert_resolution_status_from_dict(d: dict):
        if not isinstance(d, dict):
            return None
        v = (
            d.get("taegisxdrdetectionstatus")
            or d.get("alertsResolutionStatus")
            or d.get("alertstatus")
            or d.get("alert_status")
        )
        if v is not None and str(v).strip() != "":
            return str(v).strip()
        cf = d.get("CustomFields") or {}
        if isinstance(cf, dict):
            v = (
                cf.get("taegisxdrdetectionstatus")
                or cf.get("alertsResolutionStatus")
                or cf.get("alertstatus")
            )
            if v is not None and str(v).strip() != "":
                return str(v).strip()
        return None

    # Helper to get close notes/reason from incident (when XSOAR is source of close - we send to Taegis
    # as closeReason).
    # Accept closenotes, close_notes, closeNotes, close_reason, closeReason (payload may use different keys).
    # Defensive: never raises; returns None on any error so caller can fall back to delta/incident_data/args.
    def get_close_notes_from_dict(d):
        if d is None or not isinstance(d, dict):
            return None
        try:
            v = (
                d.get("close_notes")
                or d.get("closeNotes")
                or d.get("closenotes")
                or d.get("CloseNotes")
                or d.get("Close Notes")
                or d.get("close_reason")
                or d.get("closeReason")
            )
            if v is not None and str(v).strip() != "":
                return str(v).strip()
            cf = d.get("CustomFields")
            if cf is not None and isinstance(cf, dict):
                v = (
                    cf.get("close_notes")
                    or cf.get("closeNotes")
                    or cf.get("closenotes")
                    or cf.get("CloseNotes")
                    or cf.get("Close Notes")
                    or cf.get("close_reason")
                    or cf.get("closeReason")
                )
                if v is not None and str(v).strip() != "":
                    return str(v).strip()
        except Exception:
            pass
        return None

    # Helper to get Service Desk ID and Type from incident (XSOAR is source of truth; we push to Taegis
    # so Taegis users see XSOAR values).
    # No custom fields required: we use XSOAR incident id for serviceDeskId and default serviceDeskType to "Cortex XSOAR".
    # Only reads top-level keys (e.g. from delta); caller falls back to incident_data["id"] and "Cortex XSOAR".
    def get_service_desk_from_dict(d: dict):
        if not isinstance(d, dict):
            return None, None
        sid = d.get("serviceDeskId") or d.get("investigationId")
        stype = d.get("serviceDeskType")
        if sid is not None and sid != "":
            sid = str(sid).strip()
        else:
            sid = None
        if stype is not None and stype != "":
            stype = str(stype).strip()
        else:
            stype = None
        return sid, stype

    # Helper to get assignee from incident/delta (outgoing mapper may map taegisxdrassignee -> assignee;
    # Taegis API expects assigneeId).
    def get_assignee_from_dict(d: dict):
        if not isinstance(d, dict):
            return None
        v = d.get("assignee") or d.get("assigneeId")
        if v is not None and str(v).strip() != "":
            return str(v).strip()
        cf = d.get("CustomFields") or {}
        if isinstance(cf, dict):
            v = cf.get("taegisxdrassignee") or cf.get("assignee")
            if v is not None and str(v).strip() != "":
                return str(v).strip()
        return None

    # Helper to decode taegisxdrassigneeoptionsdata (may be "taegis_users:" + base64 to avoid indicator extraction).
    def _decode_options_data(raw):
        if not raw or not isinstance(raw, str) or not raw.strip():
            return raw
        s = raw.strip()
        if s.startswith("taegis_users:"):
            import base64

            try:
                b = base64.b64decode(s[len("taegis_users:") :])
                return b.decode("utf-8") if isinstance(b, bytes) else b
            except Exception:
                return None
        return raw

    # Helper to get label_to_id from incident (taegisxdrassigneeoptionsdata). Resolves friendly label -> Taegis user id.
    def get_label_to_id_from_incident(d: dict):
        import json

        if not isinstance(d, dict):
            return None
        raw = d.get("taegisxdrassigneeoptionsdata")
        if not raw and isinstance(d.get("CustomFields"), dict):
            raw = d["CustomFields"].get("taegisxdrassigneeoptionsdata")
        if not raw:
            return None
        raw = _decode_options_data(raw)
        if raw is None:
            return None
        try:
            data = json.loads(raw) if not isinstance(raw, dict) else raw
            if isinstance(data, dict) and "label_to_id" in data:
                return data["label_to_id"]
        except (ValueError, TypeError):
            pass
        return None

    # Helper to get Taegis case status from incident/delta. Uses taegisxdrcaseclosereason (Close panel),
    # then taegisxdrcasestatus, then status.
    # Checks both top-level and CustomFields so close-form data is picked up even when delta does not
    # include the close reason field.
    def get_taegis_status_from_dict(d: dict):
        if not isinstance(d, dict):
            return None
        v = (
            d.get("taegisxdrcaseclosereason")
            or d.get("taegisxdrcasestatus")
            or d.get("status")
        )
        if v is not None and str(v).strip() != "" and v in INVESTIGATION_STATUSES:
            return str(v).strip()
        cf = d.get("CustomFields") or {}
        if isinstance(cf, dict):
            v = (
                cf.get("taegisxdrcaseclosereason")
                or cf.get("taegisxdrcasestatus")
                or cf.get("status")
            )
            if v is not None and str(v).strip() != "" and v in INVESTIGATION_STATUSES:
                return str(v).strip()
        return None

    # Resolve friendly label -> Taegis assigneeId using incident's case owner options (label_to_id).
    # incident_data may not include CustomFields; demisto.incident() may be None in mirror context; fall
    # back to fetching tenant users.
    label_to_id = get_label_to_id_from_incident(incident_data)
    if not label_to_id:
        try:
            current_inc = demisto.incident()
            if current_inc is not None and isinstance(current_inc, dict):
                label_to_id = get_label_to_id_from_incident(current_inc)
                if not label_to_id:
                    inner = current_inc.get("incident") or current_inc.get("Incident")
                    if inner is not None and isinstance(inner, dict):
                        label_to_id = get_label_to_id_from_incident(inner)
        except Exception as e:
            demisto.debug(
                f"updateRemoteSystem: Could not get label_to_id from demisto.incident(): {e}"
            )
    if not label_to_id:
        try:
            tenant_users = _fetch_all_tenant_users(client, page_size=100)
            label_to_id = {"@customer": "@customer", "@secureworks": "@secureworks"}
            for u in tenant_users:
                uid = u.get("id")
                if uid:
                    label_to_id[_friendly_owner_label(u)] = uid
            if len(label_to_id) > 2:
                demisto.debug(
                    f"updateRemoteSystem: Built label_to_id from tenant users "
                    f"({len(label_to_id)} entries) for assignee resolution"
                )
        except Exception as e:
            demisto.debug(
                f"updateRemoteSystem: Could not build label_to_id from tenant users: {e}"
            )

    def resolve_assignee_to_id(label_or_id):
        if not label_or_id:
            return label_or_id
        if label_to_id and label_or_id in label_to_id:
            return label_to_id[label_or_id]
        # Normalize friendly "customer"/"secureworks" (no @) to API form "@customer"/"@secureworks"
        s = str(label_or_id).strip().lower()
        if s == "customer":
            return "@customer"
        if s == "secureworks":
            return "@secureworks"
        return label_or_id

    # Helper: fetch current assignee from Taegis so we can avoid overwriting when XSOAR has stale data
    # (e.g. after user changed assignee in Taegis).
    def get_taegis_current_assignee_id():
        out = None
        try:
            inv_args = {"id": investigation_id}
            if tenant_id:
                inv_args["tenant_id"] = tenant_id
            inv_result = fetch_investigation_command(client, xdr_base_url, inv_args)
            if inv_result and inv_result.outputs and len(inv_result.outputs) > 0:
                inv = inv_result.outputs[0]
                out = (
                    inv.get("assignee_id")
                    or inv.get("assigneeId")
                    or (inv.get("assignee") or {}).get("id")
                )
                if out is not None:
                    out = str(out).strip()
        except Exception as e:
            demisto.debug(
                f"updateRemoteSystem: Could not fetch current investigation for assignee check: {e}"
            )
        return out

    # Use delta if available (from UpdateRemoteSystemArgs) - it contains only changed fields
    # Otherwise, check incident_data for changes
    if delta:
        demisto.debug(
            f"updateRemoteSystem: Processing delta fields: {list(delta.keys())}"
        )
        # Assignee and status are NOT pushed here; use the "Update assignee & status in Taegis" action
        # (taegis-push-assignee-status) to push from XSOAR to Taegis.
        # Check delta for severity changes (then fall back to incident_data so we always push current severity)
        current_severity = get_severity_from_dict(delta) or get_severity_from_dict(
            incident_data
        )
        if current_severity is not None:
            priority = map_priority_to_taegis(current_severity)
            update_args["priority"] = priority
            updates_made.append(
                f"Priority: {priority} (from severity {current_severity})"
            )
            demisto.debug(
                f"updateRemoteSystem: Mapped severity {current_severity} to priority {priority}"
            )

        # Key Findings: only push when user explicitly changed details in XSOAR (delta contains details/key_findings),
        # unless details_master_xsoar is set (XSOAR is master - always push).
        details_master_xsoar = params.get("details_master_xsoar", False)
        if isinstance(details_master_xsoar, str):
            details_master_xsoar = details_master_xsoar.lower() in ("true", "1", "yes")
        current_details = get_details_from_dict(delta) if delta else None
        if current_details is None and details_master_xsoar:
            current_details = get_details_from_dict(incident_data)
        if current_details is not None:
            update_args["keyFindings"] = current_details
            updates_made.append("Key Findings updated")
            demisto.debug(
                f"updateRemoteSystem: Pushing Key Findings to Taegis (length={len(str(current_details))})"
            )
    else:
        # Fallback: when delta is not available (e.g. XSOAR called us after getRemoteData with pre-merge incident_data),
        # do not push status to Taegis so we don't overwrite Taegis with stale XSOAR status (e.g. user set ACTIVE in Taegis,
        # getRemoteData returns ACTIVE but incident_data still has AWAITING_ACTION; we must not push AWAITING_ACTION).
        # Status is only pushed when delta is present (explicit user change) or from close-form/inc_is_closed logic below.
        # Check for severity/priority changes (use helper for severity/Severity/priority and CustomFields)
        current_severity = get_severity_from_dict(incident_data)
        demisto.debug(f"updateRemoteSystem: current_severity={current_severity}")
        if current_severity is not None:
            priority = map_priority_to_taegis(current_severity)
            update_args["priority"] = priority
            updates_made.append(
                f"Priority: {priority} (from severity {current_severity})"
            )
            demisto.debug(
                f"updateRemoteSystem: Mapped severity {current_severity} to priority {priority}"
            )

        # Assignee is NOT pushed here; use the "Update assignee & status in Taegis" action to push from XSOAR to Taegis.
        # When delta is not available: only push Key Findings if details_master_xsoar is set (XSOAR is master).
        # Otherwise skip so we don't overwrite Taegis (bidirectional-friendly).
        details_master_xsoar_fallback = params.get("details_master_xsoar", False)
        if isinstance(details_master_xsoar_fallback, str):
            details_master_xsoar_fallback = details_master_xsoar_fallback.lower() in (
                "true",
                "1",
                "yes",
            )
        if details_master_xsoar_fallback:
            current_details_fb = get_details_from_dict(incident_data)
            if current_details_fb is not None:
                update_args["keyFindings"] = current_details_fb
                updates_made.append("Key Findings updated")
                demisto.debug(
                    f"updateRemoteSystem: Pushing Key Findings to Taegis (details_master_xsoar) "
                    f"(length={len(str(current_details_fb))})"
                )

    demisto.debug(f"updateRemoteSystem: incident_changed={incident_changed}")

    # When XSOAR incident is closed (inc_status 2), get Taegis close status from delta or incident_data first (XSOAR
    # passes these into updateRemoteSystem with close-form fields). Fall back to demisto.incident() only if needed
    # (demisto.incident() can be None or raise in the integration sandbox, which prevented Taegis from being closed).
    inc_is_closed = inc_status in (2, "2") if inc_status is not None else False
    if (
        not update_args.get("status")
        or (
            isinstance(update_args.get("status"), str)
            and not update_args["status"].startswith("CLOSED_")
        )
    ) and inc_is_closed:
        close_reason_status = None
        if delta:
            close_reason_status = get_taegis_status_from_dict(delta)
        if (
            not close_reason_status
            or not str(close_reason_status).startswith("CLOSED_")
        ) and incident_data:
            close_reason_status = get_taegis_status_from_dict(incident_data)
        if not close_reason_status or not str(close_reason_status).startswith(
            "CLOSED_"
        ):
            try:
                current_incident = demisto.incident()
                if current_incident is not None and isinstance(current_incident, dict):
                    data = current_incident.get("incident") or current_incident.get(
                        "Incident"
                    )
                    data = data if isinstance(data, dict) else current_incident
                    close_reason_status = (
                        get_taegis_status_from_dict(data)
                        if isinstance(data, dict)
                        else None
                    )
            except Exception as e:
                demisto.debug(
                    f"updateRemoteSystem: Could not get current incident for close reason: {e}"
                )
        if close_reason_status and str(close_reason_status).strip().startswith(
            "CLOSED_"
        ):
            update_args["status"] = close_reason_status.strip()
            updates_made.append(
                f"Status: {close_reason_status} (from delta/incident_data/current incident)"
            )
            demisto.debug(
                f"updateRemoteSystem: Got Taegis close status for closeInvestigation: {close_reason_status}"
            )

    # Assignee and status are only pushed via the "Update assignee & status in Taegis" action;
    # update_args["status"] here is only from close form below.
    # When XSOAR incident is open (inc_status 1), payload may still have stale taegisxdrcaseclosereason (CLOSED_*).
    # Do not push closed status when incident is open - push ACTIVE so Taegis reopens and we avoid re-closing.
    status_to_push = update_args.get("status")
    if (
        not inc_is_closed
        and status_to_push
        and isinstance(status_to_push, str)
        and status_to_push.startswith("CLOSED_")
    ):
        update_args["status"] = "ACTIVE"
        status_to_push = "ACTIVE"
        updates_made.append(
            "Status: ACTIVE (incident is open; ignoring stale closed status)"
        )
        demisto.debug(
            "updateRemoteSystem: XSOAR incident is open (inc_status=1); pushing ACTIVE instead of stale CLOSED_*"
        )

    # Push Service Desk fields from XSOAR to Taegis (XSOAR is source of truth; Taegis users see XSOAR values).
    # Computed here (before close/archive) so the values are available when we need to update before archiving.
    # Prefer delta for latest, then incident_data; default serviceDeskType to "Cortex XSOAR" when pushing.
    service_desk_id_delta, service_desk_type_delta = (
        get_service_desk_from_dict(delta) if delta else (None, None)
    )
    service_desk_id_inc, service_desk_type_inc = (
        get_service_desk_from_dict(incident_data) if incident_data else (None, None)
    )
    service_desk_id = (
        service_desk_id_delta
        if service_desk_id_delta is not None
        else service_desk_id_inc
    )
    service_desk_type = (
        service_desk_type_delta
        if service_desk_type_delta is not None
        else service_desk_type_inc
    )
    if service_desk_type is None or service_desk_type == "":
        service_desk_type = "Cortex XSOAR"
    if (service_desk_id is None or service_desk_id == "") and isinstance(
        incident_data, dict
    ):
        xsoar_incident_id = incident_data.get("id")
        if xsoar_incident_id is not None and str(xsoar_incident_id).strip() != "":
            service_desk_id = str(xsoar_incident_id).strip()
    if service_desk_id is not None and service_desk_id != "":
        update_args["serviceDeskId"] = service_desk_id
        updates_made.append(f"Service Desk ID: {service_desk_id}")
    if service_desk_type:
        update_args["serviceDeskType"] = service_desk_type
        updates_made.append(f"Service Desk Type: {service_desk_type}")

    # Only close Taegis when XSOAR incident is actually closed (inc_status 2). When user reopens (inc_status 1),
    # payload can still contain taegisxdrcaseclosereason; we must not call closeInvestigation.
    close_out = params.get("close_out", "true")
    taegis_close_requested = (
        inc_is_closed
        and status_to_push is not None
        and isinstance(status_to_push, str)
        and status_to_push.startswith("CLOSED_")
    )

    if close_out and close_out != "false" and taegis_close_requested:
        # User set taegisxdrcasestatus to a closed value - close the Taegis investigation via closeInvestigation mutation
        current_status = status_to_push
        if current_status not in [
            "CLOSED_AUTHORIZED_ACTIVITY",
            "CLOSED_CONFIRMED_SECURITY_INCIDENT",
            "CLOSED_FALSE_POSITIVE_ALERT",
            "CLOSED_INCONCLUSIVE",
            "CLOSED_INFORMATIONAL",
            "CLOSED_NOT_VULNERABLE",
            "CLOSED_THREAT_MITIGATED",
        ]:
            current_status = "CLOSED_INCONCLUSIVE"
        # Resolve close notes: try current incident first (net-new incidents often have close notes only
        # there after close form).
        # XSOAR context can be root.incident.closeNotes or root.incident.CustomFields.closenotes - try
        # both top-level and nested "incident".
        xsoar_close_notes = None
        try:
            current_inc = demisto.incident()
            if current_inc is not None and isinstance(current_inc, dict):
                xsoar_close_notes = get_close_notes_from_dict(current_inc)
                if not xsoar_close_notes:
                    inner = current_inc.get("incident") or current_inc.get("Incident")
                    if inner is not None and isinstance(inner, dict):
                        xsoar_close_notes = get_close_notes_from_dict(inner)
        except Exception:
            pass
        if xsoar_close_notes is None and delta:
            xsoar_close_notes = get_close_notes_from_dict(delta)
        if xsoar_close_notes is None and incident_data:
            xsoar_close_notes = get_close_notes_from_dict(incident_data)
        if not xsoar_close_notes and args:
            xsoar_close_notes = (
                args.get("closenotes")
                or args.get("closeNotes")
                or args.get("close_notes")
            )
            if xsoar_close_notes is not None and str(xsoar_close_notes).strip() != "":
                xsoar_close_notes = str(xsoar_close_notes).strip()
            else:
                xsoar_close_notes = None
        close_reason = (
            xsoar_close_notes if xsoar_close_notes else "Closed from Cortex XSOAR"
        )
        if not xsoar_close_notes:
            demisto.debug(
                "updateRemoteSystem: No close notes found in current incident, delta, incident_data, "
                "or args; using default close reason."
            )
        demisto.debug(
            f"updateRemoteSystem: close_reason for Taegis (len={len(close_reason)}): {close_reason[:80]}..."
            if len(close_reason) > 80
            else f"updateRemoteSystem: close_reason for Taegis: {close_reason}"
        )
        alerts_resolution = (
            get_alert_resolution_status_from_dict(delta) if delta else None
        )
        if alerts_resolution is None and incident_data:
            alerts_resolution = get_alert_resolution_status_from_dict(incident_data)
        if not alerts_resolution or str(alerts_resolution).strip() == "":
            alerts_resolution = "OTHER"
        else:
            alerts_resolution = str(alerts_resolution).strip()
        try:
            close_args = {
                "id": investigation_id,
                "reason": close_reason,
                "status": current_status,
                "alerts_resolution_status": alerts_resolution,
            }
            if tenant_id:
                close_args["tenant_id"] = tenant_id
            close_investigation_command(client, xdr_base_url, close_args)
            updates_made.append(
                f"Investigation closed via closeInvestigation (status={current_status})"
            )
            demisto.debug(
                f"updateRemoteSystem: Taegis case status set to closed - called closeInvestigation "
                f"with status={current_status}, reason length={len(close_reason)}"
            )
            update_args.pop("status", None)
            update_args.pop("closeReason", None)
            # Apply all pending field updates (priority, serviceDeskId, etc.) before archive.
            # Archived Taegis cases are immutable; updateInvestigationV2 after archive will fail.
            # The investigation is now closed but not yet archived, so updates are still accepted.
            _pre_archive_fields = set(update_args.keys()) - {"id", "tenant_id"}
            if _pre_archive_fields:
                try:
                    demisto.debug(
                        f"updateRemoteSystem: Applying pending updates before archive: {_pre_archive_fields}"
                    )
                    update_investigation_command(client, xdr_base_url, update_args)
                    updates_made.append(
                        f"Investigation updated before archive ({', '.join(sorted(_pre_archive_fields))})"
                    )
                    for _k in list(_pre_archive_fields):
                        update_args.pop(_k, None)
                except Exception as _ue:
                    demisto.debug(
                        f"updateRemoteSystem: Pre-archive update failed (non-fatal): {_ue}"
                    )
            # Archive the Taegis case if the user checked "Taegis XDR Archive on Close" on the close form,
            # or if the integration-level default is enabled.
            _archive_val = None
            for _src in [delta, incident_data]:
                if _src and _archive_val is None:
                    _cf = _src.get("CustomFields") or _src.get("customFields") or {}
                    _v = _cf.get("taegisxdrcasearchiveonclose")
                    if _v is None:
                        _v = _src.get("taegisxdrcasearchiveonclose")
                    if _v is not None:
                        _archive_val = _v
            if _archive_val is None:
                try:
                    _cur_inc = demisto.incident()
                    if _cur_inc and isinstance(_cur_inc, dict):
                        _cf = (
                            _cur_inc.get("CustomFields")
                            or _cur_inc.get("customFields")
                            or {}
                        )
                        _archive_val = _cf.get("taegisxdrcasearchiveonclose")
                except Exception:
                    pass
            # Do NOT fall back to the archive_on_close_default integration parameter here.
            # archive_on_close_default is used only at incident creation (fetch_incidents) to stamp
            # the initial checkbox value. At close time, if the field is absent from all sources
            # (XSOAR silently drops false boolean close-form values), the safe default is to not archive.
            _do_archive = (
                str(_archive_val).lower() in ("true", "1", "yes")
                if _archive_val is not None
                else False
            )
            demisto.debug(
                f"updateRemoteSystem: archive_on_close check: _archive_val={_archive_val!r}, _do_archive={_do_archive}"
            )
            if _do_archive:
                try:
                    archive_investigation_command(
                        client, xdr_base_url, {"id": investigation_id}
                    )
                    updates_made.append("Investigation archived")
                    demisto.debug(
                        f"updateRemoteSystem: Taegis case archived after close (investigation_id={investigation_id})"
                    )
                except Exception as _ae:
                    demisto.debug(
                        f"updateRemoteSystem: Failed to archive Taegis case after close: {_ae}"
                    )
        except Exception as e:
            demisto.debug(
                f"updateRemoteSystem: closeInvestigation failed ({e}), falling back to "
                f"updateInvestigationV2 for close (status only; closeReason not supported on update)"
            )
            update_args["status"] = current_status
            updates_made.append(f"Status: {current_status} (fallback)")

    # Check for new comments (XSOAR -> Taegis)
    # XSOAR passes entries in the args when new comments are added
    # Use comment tags to prevent loops - only sync comments that don't have the "from Taegis" tag
    # comment_tag = params.get("comment_tag", "comments")
    comment_tag_from_taegis = params.get("comment_tag_from_taegis", "CommentFromTaegis")

    war_room_entries = entries if entries else []
    if war_room_entries:
        for entry in war_room_entries:
            # Only sync user-created notes (not system entries). Accept both Type/type, Contents/contents,
            # Tags/tags (XSOAR may pass lowercase).
            if not isinstance(entry, dict):
                continue
            entry_type = entry.get("Type") or entry.get("type")
            contents = entry.get("Contents") or entry.get("contents") or ""
            entry_tags = entry.get("Tags") or entry.get("tags") or []

            # Skip entries that came from Taegis (to prevent loops)
            if comment_tag_from_taegis in entry_tags:
                demisto.debug(
                    f"updateRemoteSystem: Skipping entry with tag '{comment_tag_from_taegis}' (from Taegis)"
                )
                continue

            # Type 1 = Note, Type 4 = Error (skip), Type 8 = Entry (skip)
            if entry_type == 1 and contents:
                # Skip if it's a system-generated entry or already synced
                contents_str = str(contents)
                # Skip JSON entries (like close entries) and system messages.
                # NOTE: loop prevention for Taegis-origin comments is the CommentFromTaegis
                # tag guard above (and inbound lastUpdate dedup) - do NOT also filter on a
                # "**" prefix here: that silently drops legitimate user comments that start
                # with markdown bold (e.g. "**URGENT**") and author-attributed outbound notes.
                if (
                    contents_str
                    and not contents_str.startswith("{")  # Skip JSON entries
                    and not contents_str.startswith("Incident")
                    and len(contents_str.strip()) >= 1
                ):  # Taegis disallows empty; allows single character
                    try:
                        comment_args = {
                            "id": investigation_id,
                            "comment": contents_str[:5000],  # Limit comment length
                        }
                        if tenant_id:
                            comment_args["tenant_id"] = tenant_id
                        create_comment_command(client, xdr_base_url, comment_args)
                        updates_made.append("Comment added to Taegis")
                    except Exception as e:
                        demisto.debug(f"Could not add comment to Taegis: {str(e)}")

    # Reopen + archived-case guard: runs AFTER all update_args fields are accumulated.
    # Fetches the live Taegis case to determine if it is archived or still CLOSED_* - both indicate
    # that the XSOAR user is reopening the incident and the case must transition back to active.
    #
    # Archived cases (allow_reopen_archived=true):
    #   unarchive first, then push ACTIVE + any queued field updates
    # Archived cases (allow_reopen_archived=false, default):
    #   clear all pending updates; getRemoteData will keep re-closing the XSOAR incident
    #   until the admin manually unarchives the case in Taegis XDR
    # Non-archived CLOSED_* cases:
    #   push ACTIVE to complete the reopen
    # All reopen paths (both archived and non-archived):
    #   if the current Taegis assignee is '@secureworks', transfer ownership to '@customer'
    #   so the case is unambiguously back in the customer's hands
    if not inc_is_closed:
        _allow_reopen_archived = params.get("allow_reopen_archived", False)
        if isinstance(_allow_reopen_archived, str):
            _allow_reopen_archived = _allow_reopen_archived.lower() in (
                "true",
                "1",
                "yes",
            )
        try:
            _inv_check_result = fetch_investigation_command(
                client, xdr_base_url, {"id": investigation_id}
            )
            _inv_check = (
                _inv_check_result.outputs[0]
                if _inv_check_result and _inv_check_result.outputs
                else {}
            )
            _inv_archived_at = _inv_check.get("archivedAt") or _inv_check.get(
                "archived_at"
            )
            _is_archived = bool(
                _inv_archived_at
                and str(_inv_archived_at).strip() not in ("", "None", "null")
            )
            _inv_current_status = str(_inv_check.get("status") or "")
            _is_closed_in_taegis = _inv_current_status.startswith("CLOSED_")
            _current_assignee_id = (
                str(_inv_check.get("assigneeId") or _inv_check.get("assignee_id") or "")
                .strip()
                .lower()
            )
        except Exception as _check_err:
            demisto.debug(
                f"updateRemoteSystem: Could not check archived/status for reopen: {_check_err}"
            )
            _is_archived = False
            _is_closed_in_taegis = False
            _current_assignee_id = ""
        if _is_archived:
            if _allow_reopen_archived:
                try:
                    unarchive_investigation_command(
                        client, xdr_base_url, {"id": investigation_id}
                    )
                    updates_made.append("Investigation unarchived for reopen")
                    demisto.debug(
                        "updateRemoteSystem: Investigation unarchived (allow_reopen_archived=true)"
                    )
                    update_args["status"] = "ACTIVE"
                    updates_made.append("Status: ACTIVE (reopen after unarchive)")
                    if _current_assignee_id == "@secureworks":
                        update_args["assigneeId"] = "@customer"
                        updates_made.append(
                            "Assignee: @customer (transferring from @secureworks on reopen)"
                        )
                        demisto.debug(
                            "updateRemoteSystem: Assigning @customer on reopen (was @secureworks)"
                        )
                except Exception as _unarchive_err:
                    demisto.debug(
                        f"updateRemoteSystem: Failed to unarchive investigation before reopen: {_unarchive_err}"
                    )
            else:
                # Block ALL updates: pop every field except id/tenant_id from update_args so the
                # update_investigation_command call is skipped entirely for this sync cycle.
                _fields_to_clear = [
                    k for k in list(update_args.keys()) if k not in ("id", "tenant_id")
                ]
                for _k in _fields_to_clear:
                    update_args.pop(_k, None)
                updates_made.append(
                    "All updates blocked: Taegis case is archived (allow_reopen_archived=false)"
                )
                demisto.debug(
                    "updateRemoteSystem: All updates blocked for archived case; "
                    "'Allow reopen of archived cases' is disabled in integration settings"
                )
        elif _is_closed_in_taegis:
            # Non-archived case still showing CLOSED_* in Taegis: the XSOAR user reopened the incident.
            # Push ACTIVE to reopen the case; also transfer ownership from @secureworks to @customer
            # so it is unambiguously back in the customer's hands.
            update_args["status"] = "ACTIVE"
            updates_made.append("Status: ACTIVE (reopening closed investigation)")
            demisto.debug(
                f"updateRemoteSystem: Pushing ACTIVE for reopen (Taegis status was {_inv_current_status!r})"
            )
            if _current_assignee_id == "@secureworks":
                update_args["assigneeId"] = "@customer"
                updates_made.append(
                    "Assignee: @customer (transferring from @secureworks on reopen)"
                )
                demisto.debug(
                    "updateRemoteSystem: Assigning @customer on reopen (was @secureworks)"
                )

    # Update investigation if there are changes
    # Check if there are any fields to update beyond just 'id' (and optionally 'tenant_id')
    fields_to_update = set(update_args.keys()) - {"id", "tenant_id"}
    demisto.debug(
        f"updateRemoteSystem: update_args={update_args}, len={len(update_args)}, "
        f"fields_to_update={fields_to_update}, updates_made={updates_made}"
    )

    if fields_to_update:  # There are fields to update beyond id and tenant_id
        demisto.debug(
            f"updateRemoteSystem: Calling update_investigation_command with args: {update_args}"
        )
        try:
            update_result = update_investigation_command(
                client, xdr_base_url, update_args
            )
            if update_result.outputs:
                updates_made.append("Investigation updated successfully")
                demisto.debug(
                    f"updateRemoteSystem: Investigation updated successfully. Result: {update_result.outputs}"
                )
            else:
                demisto.debug(
                    "updateRemoteSystem: update_investigation_command returned no outputs"
                )
        except Exception as e:
            demisto.error(f"Failed to update investigation: {str(e)}")
            import traceback

            demisto.error(f"Traceback: {traceback.format_exc()}")
            raise
    else:
        demisto.debug(
            "updateRemoteSystem: No updates to apply (only id and tenant_id in update_args)"
        )

    # Return the investigation ID for XSOAR mirroring
    # XSOAR expects the remote ID to be returned
    return investigation_id


def get_mapping_fields_command():
    """
    get-mapping-fields command for XSOAR mirroring
    Returns the list of fields available for mapping from Taegis investigations to XSOAR incidents.
    This command is called when selecting "Select schema" in the mapper configuration.

    Returns:
        GetMappingFieldsResponse: Response containing the schema mapping
    """
    demisto.debug("get-mapping-fields command called")

    # Define the incident type scheme for Taegis cases
    # These classes are available from CommonServerPython
    incident_type_scheme = SchemeTypeMapping(type_name="Taegis XDR - Case")

    # Add all available investigation fields that can be mapped
    # These fields match what we return in get_remote_data_command (status / taegisxdrcasestatus for Taegis case status)
    investigation_fields = [
        "id",
        "status",
        "taegisxdrcasestatus",
        "priority",
        "description",
        "key_findings",
        "tenant_id",
        "shortId",
        "assignee",
        "assignee_id",
        "tags",
        "created_at",
        "created_by",
        "updated_at",
        "url",
        "severity",  # Mapped from priority
        "serviceDeskId",
        "serviceDeskType",
        "closeNotes",  # XSOAR close notes -> Taegis close reason (must be in schema for outgoing mapper to include it)
    ]

    for field in investigation_fields:
        incident_type_scheme.add_field(field)

    # Create and return the mapping response
    mapping_response = GetMappingFieldsResponse()
    mapping_response.add_scheme_type(incident_type_scheme)

    return mapping_response


def test_module(client: Client) -> str:
    """
    Returns success if authentication was successful
    """
    try:
        client.test()
        return "ok"
    except DemistoException as exception:
        raise DemistoException(exception)


""" UTILITIES """


def get_mirroring():
    """
    Get investigation mirroring configuration from integration parameters.
    Returns mirroring direction, instance, and tags (matches ServiceNow v2 pattern for XSOAR mirroring).
    """
    params = demisto.params()
    comment_tag = params.get("comment_tag", "comments")
    comment_tag_from_taegis = params.get("comment_tag_from_taegis", "CommentFromTaegis")
    return {
        "mirror_direction": MIRROR_DIRECTION.get(
            params.get("mirror_direction", "None")
        ),
        "mirror_tags": [comment_tag, comment_tag_from_taegis],
        "mirror_instance": demisto.integrationInstance(),
    }


def generate_id_url(xdr_base_url: str, endpoint: str, element_id: str):
    element_id = element_id.replace("/", "%2F")
    return f"{xdr_base_url}/{endpoint}/{element_id}"


def transform_entities_to_grid(entities_data: list) -> list:
    """
    Transform Taegis entity data to XSOAR grid format.
    Supports: (1) entityContextAssociatedEntities response (list of { type, displayName, identifiers, id });
    (2) legacy alert entities (list of { entities: [...] } or type:value strings).
    """
    import re

    if not entities_data:
        return []

    # Entity Context Associated Entities format: list of { type, displayName, identities, identifiers, id }
    # identifiers is array of key names e.g. [["ip_address"]]; identities is e.g. ["ip_address:166.199.165.65"]
    if isinstance(entities_data[0], dict) and "type" in entities_data[0]:
        grid_rows = []
        seen_keys = set()
        for entity in entities_data:
            etype = entity.get("type") or ""
            value = entity.get("displayName")
            if value is None or value == "":
                identities = entity.get("identities")
                if isinstance(identities, list) and identities:
                    value = identities[0]  # e.g. "ip_address:166.199.165.65"
                else:
                    value = entity.get("id") or ""
            key = (etype, str(value))
            if key not in seen_keys:
                seen_keys.add(key)
                # XSOAR grid column keys are "type" and "value" (lowercase) per incident field definition
                val_str = str(value)
                grid_rows.append(
                    {
                        "type": etype,
                        "value": val_str,
                        "Type": etype,
                        "Value": val_str,
                        "columnheader1": etype,
                        "columnheader2": val_str,
                    }
                )
        return grid_rows

    # Legacy: extract all entities from the nested structure (alerts entities)
    all_entities = []
    for entity_item in entities_data:
        if isinstance(entity_item, dict) and "entities" in entity_item:
            entities_list = entity_item.get("entities", [])
            if isinstance(entities_list, list):
                all_entities.extend(entities_list)
            elif isinstance(entities_list, str):
                # Handle string format like "type:value,type:value"
                # Split by comma and process each entity
                entity_strings = entities_list.split(",")
                for entity_str in entity_strings:
                    entity_str = entity_str.strip()
                    if ":" in entity_str:
                        all_entities.append(entity_str)
        elif isinstance(entity_item, str):
            # Direct string format
            if ":" in entity_item:
                all_entities.append(entity_item)

    # Deduplicate entities
    seen = set()
    unique_entities = []
    for entity in all_entities:
        if entity not in seen:
            seen.add(entity)
            unique_entities.append(entity)

    # Transform entities using regex: "type:value" -> {"Type": "type", "Value": "value"}
    grid_rows = []
    for entity in unique_entities:
        if isinstance(entity, str):
            # Match pattern: type:value
            match = re.match(r"(\w+):([^,]+)", entity.strip())
            if match:
                entity_type = match.group(1)
                entity_value = match.group(2).strip()
                grid_rows.append(
                    {
                        "type": entity_type,
                        "value": entity_value,
                        "Type": entity_type,
                        "Value": entity_value,
                        "columnheader1": entity_type,
                        "columnheader2": entity_value,
                    }
                )
        elif isinstance(entity, dict):
            # Already in dict format, use it directly
            etype = entity.get("type", entity.get("Type", ""))
            evalue = entity.get("value", entity.get("Value", ""))
            grid_rows.append(
                {
                    "type": etype,
                    "value": evalue,
                    "Type": etype,
                    "Value": evalue,
                    "columnheader1": etype,
                    "columnheader2": evalue,
                }
            )

    return grid_rows


def map_priority_to_taegis(xsoar_severity) -> int:
    """
    Map XSOAR severity to Taegis priority (1-4).
    Accepts string (Low/Medium/High/Critical) or numeric (0=Unknown, 1=Low, 2=Medium, 3=High, 4=Critical).
    """
    if xsoar_severity is None:
        return 3  # Default to High (3)
    if isinstance(xsoar_severity, int | float):
        v = int(xsoar_severity)
        if 1 <= v <= 4:
            return v
        return 3  # 0 (Unknown) or out of range -> High (3)
    priority_map = {
        "Low": 1,
        "Medium": 2,
        "High": 3,
        "Critical": 4,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }
    return priority_map.get(str(xsoar_severity).strip(), 3)  # Default to High (3)


def map_priority_from_taegis(taegis_priority: int) -> str:
    """
    Map Taegis priority to XSOAR severity
    1 -> Low, 2 -> Medium, 3 -> High, 4 -> Critical
    """
    priority_map = {
        1: "Low",
        2: "Medium",
        3: "High",
        4: "Critical",
    }
    return priority_map.get(taegis_priority, "Medium")  # Default to Medium


def _format_single_comment_for_note(comment: dict) -> str:
    """Format one Taegis comment as markdown for a War Room note (author, date, body)."""
    if not isinstance(comment, dict):
        return "(no content)"
    author = comment.get("author", {})
    if isinstance(author, dict):
        given_name = author.get("given_name", "")
        family_name = author.get("family_name", "")
        author_name = f"{given_name} {family_name}".strip()
        if not author_name:
            author_name = author.get("email_normalized", "Unknown")
    else:
        author_name = "Unknown"
    comment_text = comment.get("comment", "")
    created_at = comment.get("createdAt", comment.get("created_at", ""))
    if not comment_text:
        comment_text = "(no content)"
    return f"**{author_name}** - {created_at}\n\n{comment_text}"


def format_comments_for_mirroring(comments: list) -> str:
    """
    Format Taegis comments as markdown (legacy; used by taegis-fetch-comments readable output).
    Produces a clear markdown structure: section header, then each comment with author and date.
    """
    if not comments:
        return ""
    lines = ["### Taegis XDR Case Comments", ""]
    for comment in comments:
        if not isinstance(comment, dict):
            continue
        lines.append(_format_single_comment_for_note(comment))
        lines.append("")
        lines.append("---")
        lines.append("")
    return "\n".join(lines).strip()


""" MAIN """


def main():
    command = demisto.command()
    demisto.debug(f"Running Taegis Command: {command}")
    demisto.debug(f"Integration instance name: {demisto.integrationInstance()}")

    commands: dict[str, Any] = {
        "fetch-incidents": fetch_incidents,
        "getRemoteData": get_remote_data_command,
        "get-remote-data": get_remote_data_command,  # Alternative format
        "getModifiedRemoteData": get_modified_remote_data_command,
        "get-modified-remote-data": get_modified_remote_data_command,  # Alternative format
        "updateRemoteSystem": update_remote_system_command,
        "update-remote-system": update_remote_system_command,  # Alternative format
        "get-mapping-fields": get_mapping_fields_command,  # Required for mappable integrations
        "taegis-get-remote-data": get_remote_data_command,  # Alias for manual testing - uses same function
        "taegis-update-remote-system": update_remote_system_command,  # Alias for manual testing
        "taegis-add-evidence-to-investigation": add_evidence_to_investigation_command,
        "taegis-create-comment": create_comment_command,
        "taegis-create-investigation": create_investigation_command,
        "taegis-create-sharelink": create_sharelink_command,
        "taegis-execute-playbook": execute_playbook_command,
        "taegis-fetch-alerts": fetch_alerts_command,
        "taegis-fetch-assets": fetch_assets_command,
        "taegis-fetch-comment": fetch_comment_command,
        "taegis-fetch-comments": fetch_comments_command,
        "taegis-fetch-endpoint": fetch_endpoint_command,
        "taegis-fetch-investigation": fetch_investigation_command,
        "taegis-fetch-investigation-alerts": fetch_investigation_alerts_command,
        "taegis-fetch-playbook-execution": fetch_playbook_execution_command,
        "taegis-fetch-users": fetch_users_command,
        "taegis-isolate-asset": isolate_asset_command,
        "taegis-update-alert-status": update_alert_status_command,
        "taegis-update-comment": update_comment_command,
        "taegis-update-investigation": update_investigation_command,
        "taegis-push-assignee-status": taegis_push_assignee_status_command,
        "taegis-close-investigation": close_investigation_command,
        "taegis-archive-investigation": archive_investigation_command,
        "taegis-unarchive-investigation": unarchive_investigation_command,
        "test-module": test_module,
    }

    ARGS = demisto.args()
    PARAMS = demisto.params()
    try:
        if command not in commands:
            raise NotImplementedError(
                f'The "{command}" command has not been implemented.'
            )

        # User-defined URLs (supports any Taegis environment)
        api_base_url = (PARAMS.get("api_base_url") or "").strip().rstrip("/")
        xdr_base_url = (PARAMS.get("xdr_base_url") or "").strip().rstrip("/")
        if not api_base_url or not xdr_base_url:
            if command == "test-module":
                return_results(
                    "Please configure **API base URL** and **XDR base URL** in the instance settings "
                    "(e.g. API: https://api.ctpx.secureworks.com, XDR: https://ctpx.secureworks.com). "
                    "Region Documentation: https://docs.taegis.secureworks.com/apis/api_authenticate/"
                )
                return
            raise ValueError(
                "API base URL and XDR base URL are required. Configure them in the instance settings "
                "(e.g. API: https://api.ctpx.secureworks.com, XDR: https://ctpx.secureworks.com). "
                "Region Documentation: https://docs.taegis.secureworks.com/apis/api_authenticate/"
            )

        verify_cert = not PARAMS.get("insecure", False)
        _rl_en, _rl_mr, _rl_bd = _taegis_rate_limit_params_from_dict(PARAMS)

        client_id, client_secret, missing_credentials = _taegis_credentials_from_params(
            PARAMS
        )
        if missing_credentials:
            message = (
                f"Missing {missing_credentials}. In the instance settings, enter the Client ID as the username "
                "and the Client Secret as the password in the **Client ID** / **Client Secret** field, or select "
                "a stored credential."
            )
            if command == "test-module":
                return_results(message)
                return
            raise ValueError(message)

        client = Client(
            client_id=client_id,
            client_secret=client_secret,
            base_url=api_base_url,
            proxy=PARAMS.get("proxy", False),
            verify=verify_cert,
            tenant_id=ARGS.get("tenant_id"),
            rate_limit_retry_enabled=_rl_en,
            rate_limit_max_retries=_rl_mr,
            rate_limit_base_delay=_rl_bd,
        )
        client.auth()

        if command == "test-module":
            result = commands[command](client=client)
            return_results(result)

        elif command == "fetch-incidents":
            incidents = fetch_incidents(
                client=client,
                xdr_base_url=xdr_base_url,
                fetch_type=PARAMS.get("fetch_type"),
                max_fetch=PARAMS.get("max_fetch"),
                include_assets=PARAMS.get("include_assets"),
                first_fetch_interval=PARAMS.get(
                    "first_fetch", DEFAULT_FIRST_FETCH_INTERVAL
                ),
                params=PARAMS,  # Pass params to enable mirroring configuration
            )
            demisto.incidents(incidents)
        elif command == "taegis-get-remote-data":
            # Manual test command - return as CommandResults for visibility in War Room
            demisto.debug(
                f"taegis-get-remote-data (manual test) called with args: {ARGS}"
            )
            try:
                result = get_remote_data_command(
                    client=client, xdr_base_url=xdr_base_url, args=ARGS, params=PARAMS
                )
                demisto.debug(
                    f"taegis-get-remote-data returning: {type(result)}, "
                    f"length: {len(result) if isinstance(result, list) else 'N/A'}"
                )

                if isinstance(result, list) and len(result) > 0:
                    investigation_data = (
                        result[0] if isinstance(result[0], dict) else {}
                    )
                    # Create readable output
                    readable_lines = [
                        f"**Investigation ID:** {investigation_data.get('id', 'N/A')}"
                    ]
                    readable_lines.append(
                        f"**Status:** {investigation_data.get('status', 'N/A')}"
                    )
                    readable_lines.append(
                        f"**Priority:** {investigation_data.get('priority', 'N/A')}"
                    )
                    readable_lines.append(
                        f"**Key Findings:** {investigation_data.get('key_findings', 'N/A')[:200]}..."
                    )
                    readable_lines.append(
                        f"**Tenant ID:** {investigation_data.get('tenant_id', 'N/A')}"
                    )
                    readable_output = "\n".join(readable_lines)

                    return_results(
                        CommandResults(
                            outputs_prefix="TaegisXDR.MirroredInvestigation",
                            outputs_key_field="id",
                            outputs=investigation_data,
                            readable_output=readable_output,
                            raw_response=result,
                        )
                    )
                else:
                    return_results(f"getRemoteData returned: {result}")
            except Exception as e:
                error_msg = f"taegis-get-remote-data command failed: {str(e)}"
                demisto.error(error_msg)
                import traceback

                demisto.error(f"Traceback: {traceback.format_exc()}")
                return_error(error_msg)
        elif command in ["getModifiedRemoteData", "get-modified-remote-data"]:
            # get-modified-remote-data returns list of modified investigation IDs
            # XSOAR calls this automatically every 1 minute to optimize mirroring
            # Use demisto.args() and demisto.params() directly like ServiceNow does
            try:
                mirror_args = demisto.args()
            except Exception:
                mirror_args = {}

            try:
                mirror_params = demisto.params()
            except Exception:
                mirror_params = PARAMS

            demisto.debug("get-modified-remote-data command invoked")
            try:
                result = get_modified_remote_data_command(
                    client=client,
                    xdr_base_url=xdr_base_url,
                    args=mirror_args if mirror_args else None,
                    params=mirror_params if mirror_params else None,
                )
                return_results(result)
            except Exception as e:
                import traceback

                error_trace = traceback.format_exc()
                demisto.error(
                    f"get-modified-remote-data command failed: {str(e)}\nTraceback: {error_trace}"
                )
                return_error(f"get-modified-remote-data command failed: {str(e)}")
        elif command in ["getRemoteData", "get-remote-data"]:
            # getRemoteData returns the mirrored object data
            # XSOAR calls this automatically when mirroring is enabled
            # Use demisto.args() and demisto.params() directly like ServiceNow does
            try:
                mirror_args = demisto.args()
            except Exception as e:
                demisto.debug(
                    f"getRemoteData: demisto.args() raised exception: {str(e)}"
                )
                mirror_args = {}

            try:
                mirror_params = demisto.params()
            except Exception as e:
                demisto.debug(
                    f"getRemoteData: demisto.params() raised exception: {str(e)}"
                )
                mirror_params = PARAMS  # Fallback to PARAMS from main

            demisto.debug(f"getRemoteData command invoked with args: {mirror_args}")
            demisto.debug(
                f"getRemoteData - integration instance: {demisto.integrationInstance()}"
            )
            try:
                # Use the function directly, not through commands dict, to match ServiceNow pattern
                # Pass None to let the function get args/params itself if needed
                result = get_remote_data_command(
                    client=client,
                    xdr_base_url=xdr_base_url,
                    args=mirror_args if mirror_args else None,
                    params=mirror_params if mirror_params else None,
                )
                demisto.debug(
                    f"getRemoteData command completed successfully, returning "
                    f"{len(result) if isinstance(result, list) else 'non-list'} items"
                )
                # XSOAR expects getRemoteData to return [incident_data] + [entries...]
                if isinstance(result, list) and len(result) > 0:
                    demisto.debug(
                        f"getRemoteData first element keys: "
                        f"{list(result[0].keys()) if isinstance(result[0], dict) else 'not a dict'}"
                    )
                return_results(result)
            except Exception as e:
                import traceback

                error_trace = traceback.format_exc()
                demisto.error(
                    f"getRemoteData command failed: {str(e)}\nTraceback: {error_trace}"
                )
                return_error(f"getRemoteData command failed: {str(e)}")
        elif command in ["updateRemoteSystem", "update-remote-system"]:
            # updateRemoteSystem is called when changes are made in XSOAR
            # XSOAR calls this automatically when mirroring is enabled and incident is updated
            # Use demisto.args() and demisto.params() directly like ServiceNow does
            mirror_args = demisto.args()
            mirror_params = demisto.params()
            demisto.debug(f"updateRemoteSystem called with args: {mirror_args}")
            demisto.debug(
                f"updateRemoteSystem - integration instance: {demisto.integrationInstance()}"
            )
            try:
                # Use the function directly, not through commands dict, to match ServiceNow pattern
                result = update_remote_system_command(
                    client=client,
                    xdr_base_url=xdr_base_url,
                    args=mirror_args,
                    params=mirror_params,
                )
                demisto.debug(f"updateRemoteSystem returning: {result}")
                # XSOAR expects updateRemoteSystem to return the remote ID as a string
                return_results(result)
            except Exception as e:
                import traceback

                error_trace = traceback.format_exc()
                demisto.error(
                    f"updateRemoteSystem command failed: {str(e)}\nTraceback: {error_trace}"
                )
                return_error(f"updateRemoteSystem command failed: {str(e)}")
        elif command == "get-mapping-fields":
            # XSOAR calls this when selecting "Select schema" in mapper configuration
            demisto.debug("get-mapping-fields called")
            try:
                # Use demisto.args() and demisto.params() directly like ServiceNow does
                result = get_mapping_fields_command()
                return_results(result)
            except Exception as e:
                import traceback

                error_trace = traceback.format_exc()
                demisto.error(
                    f"get-mapping-fields command failed: {str(e)}\nTraceback: {error_trace}"
                )
                return_error(f"get-mapping-fields command failed: {str(e)}")
        elif command == "taegis-update-remote-system":
            # Manual test command - return as CommandResults for visibility in War Room
            demisto.debug(
                f"taegis-update-remote-system (manual test) called with args: {ARGS}"
            )
            try:
                result = update_remote_system_command(
                    client=client, xdr_base_url=xdr_base_url, args=ARGS, params=PARAMS
                )
                demisto.debug(f"taegis-update-remote-system returning: {result}")

                # Create readable output
                readable_output = "**Update Remote System Result:**\n"
                readable_output += f"- Investigation ID: {result}\n"
                readable_output += (
                    "- Status: Successfully updated investigation in Taegis XDR"
                )

                return_results(
                    CommandResults(
                        outputs_prefix="TaegisXDR.MirrorUpdate",
                        outputs_key_field="investigation_id",
                        outputs={"investigation_id": result, "status": "success"},
                        readable_output=readable_output,
                    )
                )
            except Exception as e:
                error_msg = f"taegis-update-remote-system command failed: {str(e)}"
                demisto.error(error_msg)
                import traceback

                demisto.error(f"Traceback: {traceback.format_exc()}")
                return_error(error_msg)
        elif command == "taegis-push-assignee-status":
            try:
                result = taegis_push_assignee_status_command(
                    client=client, xdr_base_url=xdr_base_url, args=ARGS, params=PARAMS
                )
                return_results(result)
            except Exception as e:
                import traceback

                demisto.error(
                    f"taegis-push-assignee-status failed: {str(e)}\nTraceback: {traceback.format_exc()}"
                )
                return_error(f"taegis-push-assignee-status failed: {str(e)}")
        else:
            return_results(
                commands[command](client=client, xdr_base_url=xdr_base_url, args=ARGS)
            )
    except Exception as e:
        error_string = str(e)
        demisto.error(f"Error running command: {e}")

        if "Unauthorized" in error_string or "Forbidden" in error_string:
            # Keep the original error: a 401 on a malformed secret, a 403 on an under-privileged
            # credential, and a rejected token all reach here, and they need different fixes.
            error_string = (
                f"{error_string}\n\nTaegis rejected the request. Verify the Client ID and Client Secret, "
                "and confirm the credential has the Tenant Analyst role. Some Taegis operations require "
                "privileged client credentials: "
                "https://docs.taegis.secureworks.com/apis/api_authenticate/#create-privileged-client-credentials-optional"
            )
        return_error(f"Failed to execute {command} command. Error: {error_string}")


""" ENTRY POINT """
if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
