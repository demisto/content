"""Demisto Integration for Axonius."""

import json
import re
from datetime import UTC
from urllib.parse import urlparse

import requests
from CommonServerPython import *
from dateutil import parser as date_parser

MAX_ROWS: int = 50
"""Maximum number of assets to allow user to fetch."""
SKIPS: List[str] = ["specific_data.data.image", "view"]
"""Fields to remove from each asset if found."""
FIELDS_TIME: List[str] = ["seen", "fetch", "time", "date"]
"""Fields to try and convert to date time if they have these words in them."""
AXONIUS_ID = "internal_axon_id"
V2_PAGE_SIZE_DEFAULT: int = 50
"""Default page size for v2 API pagination."""
V2_PAGE_SIZE_ALL_PAGES: int = 100
"""Page size used when fetching all pages."""
V2_PAGE_SIZE_MAX: int = 1000
"""Largest page size the integration asks the v2 API for."""
MAX_PAGES: int = 200
"""Maximum number of pages to fetch in a single paginated request (infinite-loop guard)."""
REQUEST_TIMEOUT: int = 30
"""HTTP request timeout in seconds to prevent silent hangs in Playbooks."""
ASSET_FETCH_TIMEOUT: int = 300
"""HTTP request timeout in seconds of the devices and users commands: the API waits for a query that is not cached."""
ASSET_TYPE_NAMES: dict[str, str] = {"devices": "Devices", "users": "Users"}
"""Name of each asset type in the context path and in the human readable output."""
ROOT_FIELDS: List[str] = [AXONIUS_ID, "adapters", "labels", "adapter_list_length", "unique_adapter_names"]
"""Fields of an asset that do not belong to an adapter."""
QUALIFIED_PREFIXES: tuple[str, ...] = ("specific_data.", "adapters_data.", "meta_data.")
"""Prefixes of a fully qualified field name."""
AGGREGATED_ADAPTERS: List[str] = ["agg", "aggregated", "generic", "general", "specific"]
"""Adapter names a field can use to name an aggregated field ('agg:hostname')."""
AGGREGATED_PREFIX: str = "specific_data.data."
"""Prefix of the fully qualified name of an aggregated field."""
ADAPTER_PREFIX: str = "adapters_data."
"""Prefix of the fully qualified name of an adapter-specific field."""
DEFAULT_FIELDS: dict[str, List[str]] = {
    "devices": [
        "adapters",
        "specific_data.data.name",
        "specific_data.data.hostname",
        "specific_data.data.last_seen",
        "specific_data.data.network_interfaces.ips",
        "specific_data.data.network_interfaces.mac",
        "specific_data.data.os.type",
        "labels",
    ],
    "users": [
        "adapters",
        "specific_data.data.username",
        "specific_data.data.domain",
        "specific_data.data.mail",
        "specific_data.data.is_admin",
        "specific_data.data.last_seen",
        "labels",
    ],
}
"""Fields returned for each asset type in addition to the fields the user asks for."""
VALUE_FIELDS: dict[str, str] = {
    "hostname": "specific_data.data.hostname",
    "ip": "specific_data.data.network_interfaces.ips",
    "mac": "specific_data.data.network_interfaces.mac",
    "mail": "specific_data.data.mail",
    "username": "specific_data.data.username",
}
"""Field searched by each get-by-value command."""
UNESCAPED_QUOTE = re.compile(r'(?<!\\)((?:\\\\)*)"')
"""A double quote that no backslash escapes: an even number of backslashes comes before it."""


def get_int_arg(
    key: str,
    required: Optional[bool] = False,
    default: Optional[int] = None,
) -> int:
    """Get a key from a command arg and convert it into an int."""
    args: dict = demisto.args()
    value: int = args.get(key, default)

    if value is None and required:
        raise ValueError(f"No value supplied for argument {key!r}")

    try:
        return int(value)
    except Exception:
        raise ValueError(f"Supplied value {value!r} for argument {key!r} is not an integer.")


def get_csv_arg(
    key: str,
    required: Optional[bool] = False,
    default: Optional[str] = "",
) -> List[str]:
    """Get string values from CSV."""
    args: dict = demisto.args()
    value: List[str] = argToList(arg=args.get(key, default))
    value = [x for x in value if x]

    if not value and required:
        raise ValueError(f"No value supplied for argument {key!r}")

    return value


def test_module() -> str:
    """Test the connection and the credentials with an authenticated API v2 call."""
    endpoint = "api/v2/assets/asset_types"
    _handle_api_response(response=make_api_call(endpoint=endpoint, method="GET"), endpoint=endpoint)
    return "ok"


def parse_kv(key: str, value: Any) -> Any:
    """Parse time stamp into required format."""
    if not isinstance(value, str):
        return value
    for word in FIELDS_TIME:
        if word in key:
            try:
                return date_parser.parse(value).astimezone(UTC).isoformat()
            except Exception:
                return value
    return value


def parse_key(key: str) -> str:
    """Parse fields into required format."""
    if key.startswith(AGGREGATED_PREFIX):
        key = f"aggregated_{key.removeprefix(AGGREGATED_PREFIX)}"
    if key.startswith(ADAPTER_PREFIX):
        key = key.removeprefix(ADAPTER_PREFIX)
    key = key.replace(".", "_")
    return key


def parse_asset(asset: dict) -> dict:
    """Initiate field format correction on assets."""
    return {parse_key(key=k): parse_kv(key=k, value=v) for k, v in asset.items() if k not in SKIPS}


def get_asset_type(args: dict) -> str:
    """Get the asset type of a command that has a 'type' argument."""
    return "devices" if args["type"] == "devices" else "users"


def qualify_field(field: str) -> str:
    """Get the fully qualified name of a field.

    A field can be a fully qualified name ('specific_data.data.hostname'), the name of an aggregated field
    ('hostname' or 'agg:hostname') or the name of an adapter field ('aws:aws_device_type').
    """
    field = field.strip()
    if field in ROOT_FIELDS or field.startswith(QUALIFIED_PREFIXES):
        return field

    adapter, name = field.split(":", 1) if ":" in field else ("agg", field)
    adapter = adapter.strip().lower()
    name = name.strip()
    if not name or " " in name:
        raise ValueError(
            f"{field!r} is not a field name. Use a fully qualified name ('specific_data.data.hostname'), the name "
            "of an aggregated field ('hostname') or an adapter field ('aws:aws_device_type')."
        )
    if adapter in AGGREGATED_ADAPTERS:
        return f"{AGGREGATED_PREFIX}{name}"

    if not adapter.endswith("_adapter"):
        adapter = f"{adapter}_adapter"
    return f"{ADAPTER_PREFIX}{adapter}.{name}"


def get_saved_queries(args: dict) -> CommandResults:  # noqa: F821, F405
    """Get the saved queries of an asset type via GET /api/v2/queries; one with no 'id' gets its 'uuid' as 'id'."""
    asset_type = get_asset_type(args)
    query = f'module in ["{asset_type}"]'
    saved_queries = _get_all_items(endpoint="api/v2/queries", key="queries", query_params={"query": query})
    saved_queries = [{"id": saved_query.get("uuid"), **saved_query} for saved_query in saved_queries]
    return parse_assets(
        assets=saved_queries,
        asset_type=asset_type,
        found_by=f"AQL: {query}",
        outputs_key_field="",
        extension="saved_queries",
        exclude_raw=True,
    )


def make_api_call(
    endpoint: str,
    payload: dict = None,
    method: str = "POST",
    query_params: dict = None,
    timeout: int = REQUEST_TIMEOUT,
) -> requests.Response | None:
    """Make an authenticated HTTP API call to the Axonius instance.

    Args:
        endpoint: API endpoint path, appended to the scheme (HTTPS when none), host and port of the server URL.
        payload: JSON body for POST/DELETE requests.
        method: HTTP method — GET, POST, or DELETE (default: POST).
        query_params: URL query parameters for GET requests.
        timeout: Seconds to wait for the response.

    Returns:
        The HTTP response, or None if no URL is configured.
    """
    params: dict = demisto.params()
    url: str | None = params.get("ax_url")
    key: str = params.get("credentials", {}).get("identifier")
    secret: str = params.get("credentials", {}).get("password")
    certverify: bool = not params.get("insecure", False)

    if not url:
        return None

    parsed_url = urlparse(url if "://" in url else f"https://{url}")
    url = f"{parsed_url.scheme}://{parsed_url.netloc}/{endpoint}"

    headers: dict = {
        "accept": "application/json",
        "api-key": key,
        "api-secret": secret,
        "content-type": "application/json",
    }

    try:
        if method == "GET":
            return requests.get(url, headers=headers, params=query_params, verify=certverify, timeout=timeout)
        elif method == "DELETE":
            return requests.delete(url, json=payload, headers=headers, verify=certverify, timeout=timeout)
        else:
            return requests.post(url, json=payload, headers=headers, verify=certverify, timeout=timeout)
    except requests.exceptions.Timeout as exc:
        raise DemistoException(f"Request to Axonius timed out: {exc}") from exc
    except requests.exceptions.RequestException as exc:
        raise DemistoException(f"Error connecting to Axonius: {exc}") from exc


def _handle_api_response(response: Optional[requests.Response], endpoint: str) -> dict:
    """Validate an API response and return parsed JSON.

    Raises:
        DemistoException: on missing URL, non-2xx status, or invalid JSON.
    """
    if response is None:
        raise DemistoException("No URL configured for the Axonius instance.")

    if not response.ok:
        raise DemistoException(f"API call to '{endpoint}' failed with HTTP {response.status_code}: {response.text[:1000]}")

    if not response.content:
        return {}

    try:
        return response.json()
    except ValueError as exc:
        raise DemistoException(f"Failed to parse response from '{endpoint}' as JSON: {exc}") from exc


def _get_all_items(endpoint: str, key: str, query_params: Optional[dict] = None) -> List[dict]:
    """Get every item of a paged v2 API list.

    Args:
        endpoint: API endpoint path of the list.
        key: Key of the response that holds the items of a page.
        query_params: URL query parameters to send with each page request.

    Returns:
        The items of all pages.
    """
    items: List[dict] = []

    for _ in range(MAX_PAGES):
        page_params: dict = {**(query_params or {}), "page[offset]": len(items), "page[limit]": V2_PAGE_SIZE_MAX}
        response = make_api_call(endpoint=endpoint, method="GET", query_params=page_params)
        page_items: List[dict] = _handle_api_response(response=response, endpoint=endpoint).get(key) or []
        items.extend(page_items)

        if len(page_items) < V2_PAGE_SIZE_MAX:
            break

    return items


def add_note(args: dict) -> CommandResults:
    """Add a note to assets via POST /api/v2/assets/{asset_type}/{internal_axon_id}/notes."""
    note: str = args["note"]
    asset_type: str = args["type"]
    internal_axon_id_arr: list = argToList(args["ids"])
    success_count: int = 0

    for internal_axon_id in internal_axon_id_arr:
        response = make_api_call(endpoint=f"api/v2/assets/{asset_type}/{internal_axon_id}/notes", payload={"note": note})
        if response is not None and response.ok:
            success_count += 1

    readable_output = f"{success_count} {asset_type}(s) updated."
    return CommandResults(
        outputs_prefix="Axonius.asset.updates",
        readable_output=readable_output,
        outputs=success_count,
        raw_response=success_count,
    )


def get_tags(args: dict) -> CommandResults:  # noqa: F821, F405
    """Get the tags of an asset type via GET /api/v2/tags."""
    tag_rows = _get_all_items(endpoint="api/v2/tags", key="tags", query_params={"asset_type": get_asset_type(args)})
    tags: List[str] = list(dict.fromkeys(tag["name"] for tag in tag_rows if tag.get("name")))
    return CommandResults(
        outputs_prefix=f"Axonius.tags.{args['type']}",
        readable_output=",".join(tags),
        outputs=tags,
        raw_response=tags,
    )


def update_tags(args: dict, method_name: str) -> CommandResults:  # noqa: F821, F405
    """Add or remove a tag via POST /api/v2/assets/{asset_type}/add_tags or /remove_tags, and count the assets the API updated."""
    asset_type = get_asset_type(args)
    endpoint = f"api/v2/assets/{asset_type}/{method_name}_tags"
    payload: dict = {"tags": [args["tag_name"]], "entities": {"internal_axon_ids": argToList(args["ids"])}}
    response = make_api_call(endpoint=endpoint, payload=payload)
    data = _handle_api_response(response=response, endpoint=endpoint)

    res: int = len(data.get("internal_axon_ids") or [])
    readable_output = f"{res} {ASSET_TYPE_NAMES[asset_type]}(s) updated."
    return CommandResults(
        outputs_prefix=f"Axonius.asset.updates.{args['type']}",
        readable_output=readable_output,
        outputs=res,
        raw_response=res,
    )


def get_by_value(
    asset_type: str,
    args: dict,
    method_name: str,
) -> CommandResults:  # noqa: F821, F405
    """Get assets where a field equals a value, or matches it as a regex when method_name ends with '_regex'.

    The AQL has the value between double quotes, so a double quote of the value gets a backslash. A double quote
    that the user already escaped stays as it is.
    """
    value: str = UNESCAPED_QUOTE.sub(r'\1\\"', args["value"])
    field: str = VALUE_FIELDS[method_name.removesuffix("_regex")]
    if method_name.endswith("_regex"):
        query = f'({field} == regex("{value}", "i"))'
    else:
        query = f'({field} == "{value}")'
    return fetch_assets(asset_type=asset_type, query=query)


def fetch_assets(
    asset_type: str,
    query: Optional[str] = None,
    saved_query_name: Optional[str] = None,
) -> CommandResults:
    """Get the assets of an AQL query or of a saved query via POST /api/v2/assets/{asset_type}.

    An AQL query returns the default fields of the asset type and the fields the user asks for. A saved query
    returns its own fields and the fields the user asks for. The query cache is not read, so a playbook that changes
    an asset reads the change back.
    """
    fields: List[str] = [qualify_field(field) for field in get_csv_arg(key="fields", required=False)]
    max_rows: int = get_int_arg(key="max_results", required=False, default=MAX_ROWS)
    request: dict = {"include_details": False, "use_cache_entry": False}

    if saved_query_name:
        request["saved_query_name"] = saved_query_name
        found_by = f"saved query: {saved_query_name}"
    else:
        fields = list(dict.fromkeys(DEFAULT_FIELDS[asset_type] + fields))
        found_by = f"AQL: {query}"
    if fields:
        request["fields"] = fields

    assets = _fetch_all_pages(
        asset_type=asset_type,
        query=query,
        page_size=min(max_rows, V2_PAGE_SIZE_MAX) if max_rows > 0 else V2_PAGE_SIZE_MAX,
        max_rows=max_rows if max_rows > 0 else None,
        request=request,
        timeout=ASSET_FETCH_TIMEOUT,
    )
    return parse_assets(assets=assets, asset_type=asset_type, found_by=found_by)


def parse_assets(
    assets: List[dict],
    asset_type: str,
    found_by: str,
    outputs_key_field=AXONIUS_ID,
    extension="",
    exclude_raw=False,
) -> CommandResults:  # noqa: F821, F405
    """Parse assets into CommandResults."""
    api_name = ASSET_TYPE_NAMES[asset_type]
    results = [parse_asset(asset=asset) for asset in assets]

    readable_output: Optional[str] = None
    outputs: Union[List[dict], dict] = results

    if not results:
        readable_output = f"No {api_name} assets found using {found_by}"

    if len(results) == 1:
        outputs = results[0]

    outputs_prefix = f"Axonius.{api_name}"
    if extension:
        outputs_prefix += f".{extension}"
    raw_response = None if exclude_raw else assets

    return CommandResults(
        outputs_prefix=outputs_prefix,
        outputs_key_field=outputs_key_field,
        readable_output=readable_output,
        outputs=outputs,
        raw_response=raw_response,
    )  # noqa: F821, F405


# ---------------------------------------------------------------------------
# axonius-get-assets
# ---------------------------------------------------------------------------


def get_assets(args: dict) -> CommandResults:
    """Fetch assets of any type via POST /api/v2/assets/{asset_type}.

    Supports all asset types including alert_findings and
    vulnerability_instances. Returns a single page of results together with a
    cursor (next_token) for subsequent calls.

    Note on large payloads: when a response exceeds ~10 MB, XSOAR automatically
    stores the data as a downloadable file instead of writing it to the context.
    Use the page_size argument to keep responses within manageable bounds.
    """
    asset_type: str = args.get("asset_type", "devices")
    query: Optional[str] = args.get("query") or None
    fields: List[str] = argToList(args.get("fields"))
    fields_to_exclude: List[str] = argToList(args.get("fields_to_exclude"))
    page_size: int = arg_to_number(args.get("page_size")) or V2_PAGE_SIZE_DEFAULT
    limit: int = arg_to_number(args.get("limit")) or page_size
    next_token: Optional[str] = args.get("next_token") or None
    include_metadata: bool = argToBoolean(args.get("include_metadata", False))
    include_details: bool = argToBoolean(args.get("include_details", False))
    use_cache_entry: bool = argToBoolean(args.get("use_cache_entry", False))

    payload: dict = {"page": {"limit": page_size}}
    if next_token:
        payload["next_page"] = next_token
    if query:
        payload["query"] = query
    if fields:
        payload["fields"] = fields
    if fields_to_exclude:
        payload["fields_to_exclude"] = fields_to_exclude
    if include_metadata:
        payload["include_metadata"] = True
    if include_details:
        payload["include_details"] = True
    if use_cache_entry:
        payload["use_cache_entry"] = True

    endpoint = f"api/v2/assets/{asset_type}"
    response = make_api_call(endpoint=endpoint, payload=payload, method="POST")
    data = _handle_api_response(response=response, endpoint=endpoint)

    assets: List[dict] = data.get("assets") or []
    assets = assets[:limit]
    meta: dict = data.get("meta") or {}
    next_cursor: Optional[str] = meta.get("next_page")
    page_meta: dict = meta.get("page") or {}
    total_count: Optional[int] = page_meta.get("totalResources")

    if not assets:
        readable_output = f"No {asset_type} assets found."
    else:
        readable_output = tableToMarkdown(
            f"Axonius Assets — {asset_type} ({len(assets)} returned)",
            assets,
            removeNull=True,
        )

    outputs: dict = {
        "asset_type": asset_type,
        "assets": assets,
        "count": len(assets),
    }
    if total_count is not None:
        outputs["total_count"] = total_count
    if next_cursor:
        outputs["next_token"] = next_cursor

    return CommandResults(
        outputs_prefix="Axonius.Assets",
        outputs_key_field="asset_type",
        readable_output=readable_output,
        outputs=outputs,
        raw_response=data,
    )


# ---------------------------------------------------------------------------
# axonius-get-asset-types
# ---------------------------------------------------------------------------


def get_asset_types() -> CommandResults:
    """Return available asset types via GET /api/v2/assets/asset_types."""
    endpoint = "api/v2/assets/asset_types"
    response = make_api_call(endpoint=endpoint, method="GET")
    data = _handle_api_response(response=response, endpoint=endpoint)

    raw_types: list = data.get("asset_types") or []
    asset_types: List[dict] = [t if isinstance(t, dict) else {"asset_type": t} for t in raw_types]

    readable_output = tableToMarkdown("Axonius Asset Types", asset_types, removeNull=True)

    return CommandResults(
        outputs_prefix="Axonius.AssetTypes",
        outputs_key_field="asset_type",
        readable_output=readable_output,
        outputs=asset_types,
        raw_response=data,
    )


# ---------------------------------------------------------------------------
# Custom Data Management
# ---------------------------------------------------------------------------


def get_custom_data(args: dict) -> CommandResults:
    """List custom data entries via GET /api/v2/custom_data_management."""
    page: int = arg_to_number(args.get("page")) or 1
    page_size: int = arg_to_number(args.get("page_size")) or 50
    limit: int = arg_to_number(args.get("limit")) or page_size
    offset: int = (page - 1) * page_size
    endpoint = "api/v2/custom_data_management"
    response = make_api_call(
        endpoint=endpoint,
        method="GET",
        query_params={"limit": min(page_size, limit), "offset": offset},
    )
    data = _handle_api_response(response=response, endpoint=endpoint)

    entries: list = (data.get("custom_fields") or [])[:limit]

    readable_output = tableToMarkdown(
        "Axonius Custom Data",
        entries,
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="Axonius.CustomData",
        outputs_key_field="id",
        readable_output=readable_output,
        outputs=entries,
        raw_response=data,
    )


def create_custom_data(args: dict) -> CommandResults:
    """Create a custom data entry via POST /api/v2/custom_data_management."""
    payload_str: Optional[str] = args.get("payload")
    if not payload_str:
        raise DemistoException("The 'payload' argument is required for axonius-create-custom-data.")
    try:
        payload: dict = json.loads(payload_str)
    except (ValueError, TypeError) as exc:
        raise DemistoException(f"Invalid JSON in 'payload' argument: {exc}") from exc

    endpoint = "api/v2/custom_data_management"
    response = make_api_call(endpoint=endpoint, payload=payload, method="POST")
    data = _handle_api_response(response=response, endpoint=endpoint)

    return CommandResults(
        outputs_prefix="Axonius.CustomData",
        readable_output="Custom data entry created successfully.",
        outputs=data,
        raw_response=data,
    )


def delete_custom_data(args: dict) -> CommandResults:
    """Delete a custom data entry via DELETE /api/v2/custom_data_management/{id}."""
    entry_id: str = args.get("id", "")
    if not entry_id:
        raise DemistoException("The 'id' argument is required for axonius-delete-custom-data.")

    endpoint = f"api/v2/custom_data_management/{entry_id}"
    response = make_api_call(endpoint=endpoint, method="DELETE")
    _handle_api_response(response=response, endpoint=endpoint)

    return CommandResults(
        outputs_prefix="Axonius.CustomData",
        readable_output=f"Custom data entry '{entry_id}' deleted successfully.",
        outputs={"id": entry_id, "deleted": True},
    )


# ---------------------------------------------------------------------------
# Enforcements
# ---------------------------------------------------------------------------


def get_enforcements(args: dict) -> CommandResults:
    """List enforcements via GET /api/v2/enforcements."""
    page: int = arg_to_number(args.get("page")) or 1
    page_size: int = arg_to_number(args.get("page_size")) or 50
    limit: int = arg_to_number(args.get("limit")) or page_size
    offset: int = (page - 1) * page_size
    endpoint = "api/v2/enforcements"
    response = make_api_call(
        endpoint=endpoint,
        method="GET",
        query_params={"limit": min(page_size, limit), "offset": offset},
    )
    data = _handle_api_response(response=response, endpoint=endpoint)

    enforcements: list = (data.get("enforcements") or [])[:limit]

    readable_output = tableToMarkdown(
        "Axonius Enforcements",
        enforcements,
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="Axonius.Enforcements",
        outputs_key_field="uuid",
        readable_output=readable_output,
        outputs=enforcements,
        raw_response=data,
    )


def run_enforcement(args: dict) -> CommandResults:
    """Trigger an enforcement run via POST /api/v2/enforcements/{id}/run."""
    enforcement_id: str = args.get("enforcement_id", "")
    if not enforcement_id:
        raise DemistoException("The 'enforcement_id' argument is required for axonius-run-enforcement.")

    endpoint = f"api/v2/enforcements/{enforcement_id}/run"
    response = make_api_call(endpoint=endpoint, method="POST")
    data = _handle_api_response(response=response, endpoint=endpoint)

    return CommandResults(
        outputs_prefix="Axonius.Enforcements",
        readable_output=f"Enforcement '{enforcement_id}' triggered successfully.",
        outputs={"enforcement_id": enforcement_id, "triggered": True, "response": data},
        raw_response=data,
    )


# ---------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------


def get_queries(args: dict) -> CommandResults:
    """List saved queries via GET /api/v2/queries."""
    asset_type: Optional[str] = args.get("asset_type") or None
    page: int = arg_to_number(args.get("page")) or 1
    page_size: int = arg_to_number(args.get("page_size")) or 50
    limit: int = arg_to_number(args.get("limit")) or page_size
    offset: int = (page - 1) * page_size
    endpoint = "api/v2/queries"
    qp: dict = {"limit": min(page_size, limit), "offset": offset}
    if asset_type:
        qp["asset_type"] = asset_type
    response = make_api_call(endpoint=endpoint, method="GET", query_params=qp)
    data = _handle_api_response(response=response, endpoint=endpoint)

    queries: list = (data.get("queries") or [])[:limit]

    readable_output = tableToMarkdown(
        "Axonius Queries",
        queries,
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="Axonius.Queries",
        outputs_key_field="uuid",
        readable_output=readable_output,
        outputs=queries,
        raw_response=data,
    )


def create_query(args: dict) -> CommandResults:
    """Create a saved query via POST /api/v2/queries."""
    name: str = args.get("name", "")
    query: str = args.get("query", "")
    asset_type: str = args.get("asset_type", "devices")
    description: Optional[str] = args.get("description") or None

    if not name:
        raise DemistoException("The 'name' argument is required for axonius-create-query.")
    if not query:
        raise DemistoException("The 'query' argument is required for axonius-create-query.")

    payload: dict = {"name": name, "query": query, "asset_type": asset_type}
    if description:
        payload["description"] = description

    endpoint = "api/v2/queries"
    response = make_api_call(endpoint=endpoint, payload=payload, method="POST")
    data = _handle_api_response(response=response, endpoint=endpoint)

    return CommandResults(
        outputs_prefix="Axonius.Queries",
        outputs_key_field="uuid",
        readable_output=f"Query '{name}' created successfully.",
        outputs=data,
        raw_response=data,
    )


def delete_query(args: dict) -> CommandResults:
    """Delete a saved query via DELETE /api/v2/queries/{query_id}."""
    query_id: str = args.get("query_id", "")
    if not query_id:
        raise DemistoException("The 'query_id' argument is required for axonius-delete-query.")

    endpoint = f"api/v2/queries/{query_id}"
    response = make_api_call(endpoint=endpoint, method="DELETE")
    _handle_api_response(response=response, endpoint=endpoint)

    return CommandResults(
        outputs_prefix="Axonius.Queries",
        readable_output=f"Query '{query_id}' deleted successfully.",
        outputs={"query_id": query_id, "deleted": True},
    )


# ---------------------------------------------------------------------------
# Grouped Vulnerabilities
# ---------------------------------------------------------------------------


def _fetch_all_pages(
    asset_type: str,
    query: Optional[str] = None,
    page_size: int = V2_PAGE_SIZE_ALL_PAGES,
    max_rows: Optional[int] = None,
    request: Optional[dict] = None,
    timeout: int = REQUEST_TIMEOUT,
) -> List[dict]:
    """Fetch all pages of an asset type from the v2 API.

    Args:
        asset_type: Axonius asset type (e.g. 'vulnerability_instances').
        query: Optional AQL filter string.
        page_size: Number of records per page request.
        max_rows: Stop when this number of records is collected. None collects all records.
        request: More fields of the request body (e.g. 'fields', 'saved_query_name').
        timeout: Seconds to wait for the response of each page.

    Returns:
        Flat list of all asset records across all pages.
    """
    all_assets: List[dict] = []
    next_page: Optional[str] = None
    endpoint = f"api/v2/assets/{asset_type}"
    first_payload: dict = {**(request or {}), "page": {"limit": page_size}}
    if query:
        first_payload["query"] = query

    for _ in range(MAX_PAGES):
        payload: dict = {**first_payload, "next_page": next_page} if next_page else first_payload
        response = make_api_call(endpoint=endpoint, payload=payload, method="POST", timeout=timeout)
        data = _handle_api_response(response=response, endpoint=endpoint)

        page_assets: List[dict] = data.get("assets") or []
        all_assets.extend(page_assets)

        meta: dict = data.get("meta") or {}
        next_page = meta.get("next_page")

        if not next_page or not page_assets or (max_rows and len(all_assets) >= max_rows):
            break
    else:
        if next_page:
            return_warning(
                f"The result has the first {len(all_assets)} {asset_type} only: "
                f"the read stopped at the limit of {MAX_PAGES} pages."
            )

    return all_assets[:max_rows] if max_rows else all_assets


def _flatten_instance(instance: dict) -> dict:
    """Flatten single-element lists in a vulnerability instance dict."""
    flattened: dict = {}
    for key, value in instance.items():
        if isinstance(value, list) and len(value) == 1:
            flattened[key] = value[0]
        else:
            flattened[key] = value
    return flattened


def _safe_float(value: Any) -> Optional[float]:
    """Convert value to float, returning None on failure."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def get_grouped_vulnerabilities(args: dict) -> CommandResults:
    """Fetch all vulnerability instances and group them by CVE ID.

    Fetches all pages of /v2/assets/vulnerability_instances, flattens each
    instance, groups by cve_id, counts affected hosts, averages CVSS scores,
    and returns the Top N CVEs sorted by affected_hosts_count descending.
    """
    query: Optional[str] = args.get("query") or None
    team_name: Optional[str] = args.get("team_name") or None
    urgent: Optional[str] = args.get("urgent") or None
    top_n: int = arg_to_number(args.get("top_n")) or 10
    page_size: int = arg_to_number(args.get("page_size")) or V2_PAGE_SIZE_ALL_PAGES

    # Build composite query filter
    query_parts: List[str] = []
    if query:
        query_parts.append(query)
    if team_name:
        query_parts.append(f'(specific_data.data.team_name == "{team_name}")')
    if urgent is not None:
        urgent_bool = "true" if argToBoolean(urgent) else "false"
        query_parts.append(f"(specific_data.data.urgent == {urgent_bool})")
    final_query = " and ".join(query_parts) if query_parts else None

    instances = _fetch_all_pages(asset_type="vulnerability_instances", query=final_query, page_size=page_size)

    if not instances:
        return CommandResults(
            outputs_prefix="Axonius.GroupedVulnerabilities",
            outputs_key_field="cve_id",
            readable_output="No vulnerability instances found.",
            outputs=[],
        )

    # Group by CVE ID
    grouped: dict = {}
    for raw in instances:
        inst = _flatten_instance(raw)
        cve_id = inst.get("cve_id") or inst.get("specific_data.data.cve_id")
        if not cve_id:
            continue

        if cve_id not in grouped:
            grouped[cve_id] = {"affected_hosts_count": 0, "cvss_scores": []}

        grouped[cve_id]["affected_hosts_count"] += 1
        cvss = _safe_float(inst.get("cvss_score") or inst.get("specific_data.data.cvss_score"))
        if cvss is not None:
            grouped[cve_id]["cvss_scores"].append(cvss)

    # Build sorted output
    results: List[dict] = []
    for cve_id, group_data in grouped.items():
        scores = group_data["cvss_scores"]
        avg_cvss = round(sum(scores) / len(scores), 2) if scores else None
        results.append(
            {
                "cve_id": cve_id,
                "affected_hosts_count": group_data["affected_hosts_count"],
                "average_cvss_score": avg_cvss,
            }
        )

    results.sort(key=lambda x: x["affected_hosts_count"], reverse=True)
    top_results = results[:top_n]

    readable_output = tableToMarkdown(
        f"Top {top_n} CVEs by Affected Hosts",
        top_results,
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="Axonius.GroupedVulnerabilities",
        outputs_key_field="cve_id",
        readable_output=readable_output,
        outputs=top_results,
        raw_response=top_results,
    )


def run_command(args: dict, command: str):
    results: Union[CommandResults, str, None] = None

    if command == "test-module":
        results = test_module()

    elif command == "axonius-get-devices-by-savedquery":
        results = fetch_assets(asset_type="devices", saved_query_name=args["saved_query_name"])

    elif command == "axonius-get-users-by-savedquery":
        results = fetch_assets(asset_type="users", saved_query_name=args["saved_query_name"])

    elif command == "axonius-get-devices-by-aql":
        results = fetch_assets(asset_type="devices", query=args["query"])

    elif command == "axonius-get-users-by-aql":
        results = fetch_assets(asset_type="users", query=args["query"])

    elif command == "axonius-get-users-by-mail":
        results = get_by_value(asset_type="users", args=args, method_name="mail")

    elif command == "axonius-get-users-by-mail-regex":
        results = get_by_value(asset_type="users", args=args, method_name="mail_regex")

    elif command == "axonius-get-users-by-username":
        results = get_by_value(asset_type="users", args=args, method_name="username")

    elif command == "axonius-get-users-by-username-regex":
        results = get_by_value(asset_type="users", args=args, method_name="username_regex")

    elif command == "axonius-get-devices-by-hostname":
        results = get_by_value(asset_type="devices", args=args, method_name="hostname")

    elif command == "axonius-get-devices-by-hostname-regex":
        results = get_by_value(asset_type="devices", args=args, method_name="hostname_regex")

    elif command == "axonius-get-devices-by-ip":
        results = get_by_value(asset_type="devices", args=args, method_name="ip")

    elif command == "axonius-get-devices-by-ip-regex":
        results = get_by_value(asset_type="devices", args=args, method_name="ip_regex")

    elif command == "axonius-get-devices-by-mac":
        results = get_by_value(asset_type="devices", args=args, method_name="mac")

    elif command == "axonius-get-devices-by-mac-regex":
        results = get_by_value(asset_type="devices", args=args, method_name="mac_regex")

    elif command == "axonius-get-saved-queries":
        results = get_saved_queries(args=args)

    elif command == "axonius-get-tags":
        results = get_tags(args=args)

    elif command == "axonius-add-note":
        results = add_note(args=args)

    elif command == "axonius-add-tag":
        results = update_tags(args=args, method_name="add")

    elif command == "axonius-remove-tag":
        results = update_tags(args=args, method_name="remove")

    elif command == "axonius-get-assets":
        results = get_assets(args=args)

    elif command == "axonius-get-asset-types":
        results = get_asset_types()

    elif command == "axonius-get-custom-data":
        results = get_custom_data(args=args)

    elif command == "axonius-create-custom-data":
        results = create_custom_data(args=args)

    elif command == "axonius-delete-custom-data":
        results = delete_custom_data(args=args)

    elif command == "axonius-get-enforcements":
        results = get_enforcements(args=args)

    elif command == "axonius-run-enforcement":
        results = run_enforcement(args=args)

    elif command == "axonius-get-queries":
        results = get_queries(args=args)

    elif command == "axonius-create-query":
        results = create_query(args=args)

    elif command == "axonius-delete-query":
        results = delete_query(args=args)

    elif command == "axonius-get-grouped-vulnerabilities":
        results = get_grouped_vulnerabilities(args=args)

    return results


def main():
    """PARSE AND VALIDATE INTEGRATION PARAMS."""
    command: str = demisto.command()

    handle_proxy()  # noqa: F821, F405

    demisto.debug(f"Command being called is {command}")
    args: dict = demisto.args()

    try:
        return_results(run_command(args, command))  # noqa: F821, F405

    except Exception as exc:
        demisto.error(traceback.format_exc())
        msg: List[str] = [f"Failed to execute {command} command", "Error:", str(exc)]
        return_error("\n".join(msg))  # noqa: F821, F405


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
