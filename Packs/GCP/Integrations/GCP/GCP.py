from CommonServerPython import *  # noqa
from CommonServerUserPython import *  # noqa
import base64
import io
import urllib3
from GCPCOOCApiModule import *
from googleapiclient.errors import HttpError
from googleapiclient.http import MediaFileUpload, MediaIoBaseDownload
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

urllib3.disable_warnings()

# The context of a CryptoKey unifies the raw API response with the identifiers the integration adds,
# so the table mixes the API's camelCase fields with those PascalCase identifiers.
KMS_KEY_TABLE = [
    "Name",
    "Project",
    "Location",
    "KeyRing",
    "purpose",
    "createTime",
    "nextRotationTime",
    "rotationPeriod",
    "labels",
]

# The KMS locations the "all locations" listing commands sweep when `all_locations` is set.
# Matches the locations documented at
# https://docs.cloud.google.com/kms/docs/locations.
KMS_ALL_LOCATIONS = [
    "global",
    "nam-eur-asia1",
    # Americas
    "ca",
    "nam3",
    "nam4",
    "nam6",
    "nam7",
    "nam8",
    "nam9",
    "nam10",
    "nam11",
    "nam12",
    "northamerica-northeast1",
    "northamerica-northeast2",
    "northamerica-south1",
    "southamerica-east1",
    "southamerica-west1",
    "us",
    "us-central1",
    "us-east1",
    "us-east4",
    "us-east5",
    "us-south1",
    "us-west1",
    "us-west2",
    "us-west3",
    "us-west4",
    # Asia-Pacific
    "asia",
    "asia1",
    "asia-east1",
    "asia-east2",
    "asia-northeast1",
    "asia-northeast2",
    "asia-northeast3",
    "asia-south1",
    "asia-south2",
    "asia-southeast1",
    "asia-southeast2",
    "australia-southeast1",
    "australia-southeast2",
    "au",
    "in",
    # Europe, Middle East, and Africa
    "africa-south1",
    "eur3",
    "eur4",
    "eur5",
    "eur6",
    "eur7",
    "eur8",
    "europe",
    "europe-central2",
    "europe-north1",
    "europe-north2",
    "europe-southwest1",
    "europe-west1",
    "europe-west2",
    "europe-west3",
    "europe-west4",
    "europe-west6",
    "europe-west8",
    "europe-west9",
    "europe-west10",
    "europe-west12",
    "me-west1",
    "de",
    "it",
    "me-central2",
    "me-west1",
]

OPERATION_TABLE = ["id", "kind", "name", "operationType", "progress", "zone", "status"]
DISK_TABLE = ["id", "name", "sizeGb", "zone", "status", "type"]
DISK_TYPE_TABLE = ["id", "name", "validDiskSize", "defaultDiskSizeGb", "zone"]
# Safety bounds for API-driven loops, so a misbehaving API cannot cause a command timeout.
MAX_OBJECT_LIST_PAGES = 100
MAX_DOWNLOAD_CHUNKS = 10000
DEFAULT_LIST_LIMIT = 50
# The operation table of the wait commands, which also serve regional operations.
OPERATION_WAIT_TABLE = ["id", "kind", "name", "operationType", "progress", "zone", "region", "status"]
OPERATION_DONE_STATUS = "DONE"  # The terminal status of a Compute Engine long-running operation.
DEFAULT_INTERVAL_IN_SECONDS = 30  # Interval between polling attempts for wait commands.
DEFAULT_TIMEOUT_POLLING_COMMAND = 600  # Default timeout for polling commands.
# taken from GoogleCloudCompute
FIREWALL_RULE_REGEX = re.compile(r"ipprotocol=([\w\d_:.-]+),ports=([ /\w\d@_,.\*-]+)", flags=re.I)
KEY_VALUE_ITEM_REGEX = re.compile(r"key=([\w\d_:.-]+),value=([ /\w\d@_,.\*-]+)", flags=re.I)
NAMED_PORT_REGEX = re.compile(r"name=([\w\d_:.-]+),port=(\d+)", flags=re.I)


def parse_firewall_rule(rule_str: str) -> list[dict[str, list[str] | str]]:
    """
    Transforms a string of firewall rules into a list of dictionaries.

    Args:
        rule_str (str): A semicolon-separated string of firewall rules,
                        e.g., "ipprotocol=abc,ports=123;ipprotocol=ded,ports=22,443".

    Returns:
        list[dict[str, list[str] | str]]: A list of dictionaries containing 'IPProtocol' and 'ports'.
    """
    rules = []
    for f in rule_str.split(";"):
        match = FIREWALL_RULE_REGEX.match(f)
        if match is None:
            raise ValueError(
                f"Could not parse field: {f}. Please make sure you provided like so: "
                "ipprotocol=abc,ports=123;ipprotocol=fed,ports=456"
            )
        rules.append({"IPProtocol": match.group(1), "ports": match.group(2).split(",")})
    return rules


def parse_metadata_items(tags_str: str) -> list[dict[str, str]]:
    """
    Transforms a string of metadata items into a list of dictionaries.

    Args:
        tags_str (str): A semicolon-separated string of metadata items,
                        e.g., "key=abc,value=123;key=fed,value=456".

    Returns:
        list[dict[str, str]]: A list of dictionaries containing 'key' and 'value' pairs.
    """
    tags = []
    for f in tags_str.split(";"):
        match = KEY_VALUE_ITEM_REGEX.match(f)
        if match is None:
            raise ValueError(
                f"Could not parse field: {f}. Please make sure you provided like so: key=abc,value=123;key=fed,value=456"
            )
        tags.append({"key": match.group(1), "value": match.group(2)})
    return tags


def extract_zone_name(zone_input: str | None) -> str:
    """
    Extracts the GCP zone name from a full URL or returns it directly if already a zone string.

    Args:
        zone_input (str): The zone string or full GCP zone URL.

    Returns:
        str: The zone name, e.g., "us-central1-b".
        https://www.googleapis.com/compute/v1/projects/test/zones/us-central1-b -> us-central1-b

    Raises:
        DemistoException: If the zone input is empty or invalid.
    """
    if not zone_input or not zone_input.strip():
        raise DemistoException("The zone argument cannot be empty")

    if "/" in zone_input:
        return zone_input.strip().split("/")[-1]
    return zone_input.strip()


def extract_region_name(region_input: str | None) -> str:
    """
    Extracts the GCP region name from a full URL or returns it directly if already a region string.

    Args:
        region_input (str): The region string or full GCP region URL.

    Returns:
        str: The region name, e.g., "us-central1".
        https://www.googleapis.com/compute/v1/projects/test/regions/us-central1 -> us-central1

    Raises:
        DemistoException: If the region input is empty or invalid.
    """
    if not region_input or not region_input.strip():
        raise DemistoException("The region argument cannot be empty")

    if "/" in region_input:
        return region_input.strip().split("/")[-1]
    return region_input.strip()


def parse_named_ports(named_ports_str: str) -> list[dict[str, Any]]:
    """
    Transforms a string of named ports into a list of dictionaries.

    Args:
        named_ports_str (str): A semicolon-separated string of named ports,
                               e.g., "name=http,port=80;name=https,port=443".

    Returns:
        list[dict[str, Any]]: A list of dictionaries containing 'name' and 'port' pairs.
    """
    named_ports = []
    for f in named_ports_str.split(";"):
        if f := f.strip():
            match = NAMED_PORT_REGEX.match(f)
            if match is None:
                raise ValueError(
                    f"Could not parse field: {f}. Please make sure you provided like so: name=abc,port=123;name=fed,port=456"
                )
            named_ports.append({"name": match.group(1).lower(), "port": arg_to_number(match.group(2))})
    return named_ports


def parse_labels(labels_str: str) -> dict:
    """
    Transforms a string of multiple inputs to a dictionary
    Args:
        labels_str (str): The actual string to parse to a key & value pair.

    Returns:
        Returns the labels dictionary with the extracted key & value pairs.
    """
    labels = {}
    for f in labels_str.strip().split(";"):
        if f:
            match = KEY_VALUE_ITEM_REGEX.match(f)
            if match is None:
                raise ValueError(
                    f"Could not parse field: {f}. Please make sure you provided like so: key=abc,value=123;key=def,value=456"
                )

            labels.update({match.group(1).lower(): match.group(2).lower()})
    return labels


def _format_gcp_datetime(ts: str | None) -> str | None:
    if not ts:
        return None
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _delete_all_bucket_objects(storage_client, bucket_name: str) -> int:
    """Deletes every object (including all generations) in the bucket and returns the deleted count.

    Args:
        storage_client: A built GCS API client.
        bucket_name (str): The bucket whose objects should be deleted.

    Returns:
        int: The number of objects deleted.

    Raises:
        DemistoException: If one or more objects failed to delete, or if the bucket still
            contains objects after reaching MAX_OBJECT_LIST_PAGES. In both cases the bucket
            cannot be deleted while it still holds objects, so an informative error is raised
            that reports how many objects were already deleted.
    """
    deleted = 0
    failed_objects: list[str] = []
    page_token = None
    for _ in range(MAX_OBJECT_LIST_PAGES):
        request_params = {"bucket": bucket_name, "versions": True, "pageToken": page_token}
        remove_nulls_from_dictionary(request_params)
        response = storage_client.objects().list(**request_params).execute()  # pylint: disable=E1101
        for obj in response.get("items", []):
            try:
                storage_client.objects().delete(  # pylint: disable=E1101
                    bucket=bucket_name, object=obj["name"], generation=obj.get("generation")
                ).execute()
                deleted += 1
            except Exception as e:
                failed_objects.append(obj["name"])
                demisto.debug(
                    f"[GCP: _delete_all_bucket_objects] Failed to delete object {obj['name']} " f"from bucket {bucket_name}: {e}"
                )
        page_token = response.get("nextPageToken")
        if not page_token:
            break

    if failed_objects:
        raise DemistoException(
            f"Failed to delete {len(failed_objects)} object(s) from bucket {bucket_name}: "
            f"{', '.join(failed_objects)}. {deleted} object(s) were successfully deleted. "
            f"The bucket cannot be deleted while it still contains objects."
        )

    if page_token:
        raise DemistoException(
            f"Reached the maximum page limit ({MAX_OBJECT_LIST_PAGES}) while deleting objects in bucket "
            f"{bucket_name}, but it still contains objects. {deleted} object(s) were deleted. "
            f"The bucket cannot be deleted while it still contains objects."
        )

    return deleted


def _is_ubla_enabled(storage_client, bucket_name: str) -> bool:
    """Returns True if Uniform Bucket-Level Access (UBLA) is enabled for the bucket."""
    try:
        meta = storage_client.buckets().get(bucket=bucket_name, fields="iamConfiguration").execute()  # pylint: disable=E1101
        return meta.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {}).get("enabled") is True
    except Exception as e:
        demisto.debug(f"_is_ubla_enabled: failed to fetch bucket metadata for {bucket_name}: {e}")
        return False


def _is_ubla_error(e: HttpError) -> bool:
    """Detects UBLA-related 400 error content from Google API."""
    try:
        if isinstance(e.content, bytes | bytearray):
            content_lower = e.content.decode("utf-8", errors="ignore").lower()
        else:
            content_lower = str(e.content).lower()
    except Exception:
        content_lower = ""
    return e.resp.status == 400 and "uniform bucket-level access" in content_lower


def _validate_bucket_policy_for_set(policy: dict[str, Any], add_mode: bool) -> None:
    """Validate the structure of a bucket IAM policy for set operation.

    Args:
        policy: The JSON-decoded policy payload provided by the user.
        add_mode: If True, we only require valid bindings for merge; if False, validate full policy fields where applicable.

    Raises:
        DemistoException: If validation fails.
    """
    if not isinstance(policy, dict):
        raise DemistoException("Policy must be a JSON object.")

    bindings = policy.get("bindings")
    if bindings is not None and (not isinstance(bindings, list) or any(not isinstance(b, dict) for b in bindings)):
        if add_mode:
            raise DemistoException("Policy must include 'bindings' as an array of objects when add=true.")
        else:
            raise DemistoException("'bindings' must be an array of objects if provided.")

    if isinstance(bindings, list):
        for idx, b in enumerate(bindings):
            role = b.get("role")
            if not isinstance(role, str) or not role:
                raise DemistoException(f"Binding at index {idx} is missing a valid 'role' string.")
            members = b.get("members", [])
            if not isinstance(members, list) or any(not isinstance(m, str) for m in members):
                raise DemistoException(f"Binding at index {idx} must include 'members' as an array of strings.")
            if "condition" in b:
                version = policy.get("version", 1)
                if not isinstance(version, int) or version < 3:
                    raise DemistoException("Policy with IAM Conditions requires 'version' to be 3 or greater.")


def _merge_context_items(
    context_path: str,
    new_items: list[dict[str, Any]],
    id_key: str = "name",
    items_key: str | None = None,
    parent_id_key: str | None = None,
    parent_id_value: Any = None,
) -> list[dict[str, Any]]:
    """
    Merges newly fetched items into the items already stored in the context under the given path.

    Items are identified by `id_key`: an item that already exists in the context is replaced in place,
    while a new item is appended to the end of the list. This is useful for paginated commands, where each
    call should extend the previously fetched results instead of overwriting them.

    Two layouts are supported:
        - Flat: `context_path` holds the items themselves (leave `items_key` as None).
        - Nested: `context_path` holds parent entries, and the items live under the `items_key` key of the
          parent whose `parent_id_key` equals `parent_id_value` (for example, objects inside a storage bucket).

    Args:
        context_path (str): The context path holding the existing data, e.g. "GCP.Storage.Buckets".
        new_items (list[dict[str, Any]]): The items returned by the current API call.
        id_key (str): The key uniquely identifying an item. Defaults to "name".
        items_key (str | None): The key holding the items inside each parent entry, for a nested layout.
        parent_id_key (str | None): The key uniquely identifying a parent entry, for a nested layout.
        parent_id_value (Any): The value of `parent_id_key` of the parent entry to merge into.

    Returns:
        list[dict[str, Any]]: The merged list of items.
    """
    existing_entries = demisto.get(demisto.context(), context_path) or []
    if isinstance(existing_entries, dict):
        existing_entries = [existing_entries]

    merged_items: dict[Any, dict[str, Any]] = {}
    for entry in existing_entries:
        if not isinstance(entry, dict):
            continue
        if items_key:
            if parent_id_key and entry.get(parent_id_key) != parent_id_value:
                continue
            existing_items = entry.get(items_key) or []
        else:
            existing_items = [entry]
        for item in existing_items:
            if isinstance(item, dict) and item.get(id_key):
                merged_items[item[id_key]] = item

    for item in new_items:
        if item.get(id_key):
            merged_items[item[id_key]] = item

    demisto.debug(f"[GCP] Items in context '{context_path}' after merge: {len(merged_items)}")
    return list(merged_items.values())


def collect_aggregated_items(response: dict[str, Any], items_key: str) -> list[dict[str, Any]]:
    """
    Flattens the scoped lists of an aggregated list response into a single list of resources.

    Scopes that returned a warning instead of resources (for example, NO_RESULTS_ON_PAGE for a zone
    holding no resources) are excluded from the results and logged.

    Args:
        response (dict): The aggregated list response returned by the Compute Engine API.
        items_key (str): The key holding the resources within each scoped list, for example 'disks'.

    Returns:
        list[dict[str, Any]]: The resources collected from all the scopes that returned results.
    """
    items: list[dict[str, Any]] = []
    excluded_scopes: dict[str, Any] = {}
    for scope_name, scoped_list in response.get("items", {}).items():
        if warning := scoped_list.get("warning"):
            excluded_scopes[scope_name] = warning.get("code")
            continue
        items.extend(scoped_list.get(items_key, []) or [])
    if excluded_scopes:
        demisto.debug(
            f"[GCP] {demisto.command()}: excluded {len(excluded_scopes)} scopes that returned a warning: {excluded_scopes}"
        )
    return items


##########


@GCPIntegration.register(
    "gcp-compute-firewall-patch",
    permissions=[
        "compute.firewalls.update",
        "compute.firewalls.get",
        "compute.firewalls.list",
        "compute.networks.updatePolicy",
        "compute.networks.list",
    ],
)
@GCPIntegration.register(
    "gcp-compute-firewall-patch-disable-gcp-default-firewall-rule-quick-action",
    permissions=[
        "compute.firewalls.update",
        "compute.firewalls.get",
        "compute.firewalls.list",
        "compute.networks.updatePolicy",
        "compute.networks.list",
    ],
)
def compute_firewall_patch(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Disables a firewall rule in a GCP project.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id' and 'resource_name'.

    Returns:
        CommandResults: Result of the firewall patch operation.
    """
    project_id = args.get("project_id")
    resource_name = args.get("resource_name")
    config = {}

    if description := args.get("description"):
        config["description"] = description
    if network := args.get("network"):
        config["network"] = network
    if priority := args.get("priority"):
        config["priority"] = priority
    if sourceRanges := args.get("sourceRanges"):
        config["sourceRanges"] = argToList(sourceRanges)
    if destinationRanges := args.get("destinationRanges"):
        config["destinationRanges"] = destinationRanges
    if sourceTags := args.get("sourceTags"):
        config["sourceTags"] = argToList(sourceTags)
    if targetTags := args.get("targetTags"):
        config["targetTags"] = argToList(targetTags)
    if sourceServiceAccounts := args.get("sourceServiceAccounts"):
        config["sourceServiceAccounts"] = argToList(sourceServiceAccounts)
    if targetServiceAccounts := args.get("targetServiceAccounts"):
        config["targetServiceAccounts"] = argToList(targetServiceAccounts)
    if allowed := args.get("allowed"):
        config["allowed"] = parse_firewall_rule(allowed)
    if denied := args.get("denied"):
        config["denied"] = parse_firewall_rule(denied)
    if direction := args.get("direction"):
        config["direction"] = direction
    if logConfigEnable := args.get("logConfigEnable"):
        config["logConfig"] = {"enable": argToBoolean(logConfigEnable)}
    if disabled := args.get("disabled"):
        config["disabled"] = argToBoolean(disabled)

    demisto.debug(f"Firewall patch config for {resource_name} in project {project_id}: {config}")
    response = (
        client.firewalls()  # pylint: disable=E1101
        .patch(project=project_id, firewall=resource_name, body=config)
        .execute()
    )

    hr = tableToMarkdown(
        "Google Cloud Compute Firewall Rule Update Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        removeNull=True,
    )
    return CommandResults(readable_output=hr, outputs_prefix="GCP.Compute.Operations", outputs=response)


@GCPIntegration.register("gcp-storage-bucket-list", permissions=["storage.buckets.list"])
@GCPIntegration.register("gcp-storage-buckets-list", permissions=["storage.buckets.list"])
def storage_bucket_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the list of buckets in the project associated with the client.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including optional project_id, max_results, prefix, page_token.

    Returns:
        CommandResults: List of buckets with their metadata.
    """
    project_id = args.get("project_id")
    max_results = arg_to_number(args.get("limit"))
    prefix = args.get("prefix")
    page_token = args.get("page_token")
    demisto.debug(f"[GCP: storage_bucket_list] \nMax results: {max_results}, \nPrefix: {prefix}, \nPage token: {page_token}")

    # Build request parameters
    request_params = {"project": project_id, "maxResults": max_results, "prefix": prefix, "pageToken": page_token}

    remove_nulls_from_dictionary(request_params)

    demisto.debug(f"[GCP: storage_bucket_list] Request params: {request_params}")
    response = client.buckets().list(**request_params).execute()  # pylint: disable=E1101

    buckets = response.get("items", [])
    demisto.debug(f"[GCP: storage_bucket_list] Buckets returned: {len(buckets)}")
    hr_bucket_data: list[dict[str, Any]] = []

    for bucket in buckets:
        hr_bucket_data.append(
            {
                "Name": bucket.get("name"),
                "TimeCreated": _format_gcp_datetime(bucket.get("timeCreated")),
                "TimeUpdated": _format_gcp_datetime(bucket.get("updated")),
                "OwnerID": bucket.get("owner", {}).get("entityId", ""),
                "Location": bucket.get("location"),
                "StorageClass": bucket.get("storageClass"),
            }
        )
    hr = tableToMarkdown("GCP Storage Buckets", hr_bucket_data, removeNull=True, headerTransform=pascalToSpace)

    outputs = {
        "GCP.Storage.Buckets(val.name && val.name == obj.name)": buckets,
        "GCP.Storage(true)": {"BucketsNextToken": response.get("nextPageToken")},
    }

    command_name = demisto.command()
    if command_name == "gcp-storage-bucket-list":
        return CommandResults(
            readable_output=hr,
            outputs_prefix="GCP.Storage.Bucket",
            outputs=buckets,
            outputs_key_field="name",
            raw_response=response,
        )
    else:  # command_name == "gcp-storage-buckets-list"
        return CommandResults(
            readable_output=hr,
            outputs=outputs,
            raw_response=response,
        )


@GCPIntegration.register("gcp-storage-bucket-get", permissions=["storage.buckets.get"])
def storage_bucket_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves information about a specific bucket.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required bucket_name.

    Returns:
        CommandResults: Bucket information.
    """
    bucket_name = args.get("bucket_name", "")

    response = client.buckets().get(bucket=bucket_name).execute()  # pylint: disable=E1101

    demisto.debug(f"[GCP: storage_bucket_get] \nResponse: \n{response}")

    bucket_info = {
        "Name": response.get("name"),
        "TimeCreated": _format_gcp_datetime(response.get("timeCreated")),
        "TimeUpdated": _format_gcp_datetime(response.get("updated")),
        "OwnerID": response.get("owner", {}).get("entityId", ""),
        "Location": response.get("location"),
        "StorageClass": response.get("storageClass"),
    }

    hr = tableToMarkdown(f"GCP Storage Bucket: {bucket_name}", bucket_info, removeNull=True, headerTransform=pascalToSpace)

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Storage.Buckets",
        outputs=response,
        outputs_key_field="name",
        raw_response=response,
    )


@GCPIntegration.register("gcp-storage-bucket-objects-list", permissions=["storage.objects.list"])
def storage_bucket_objects_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the list of objects in a bucket.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required bucket_name and optional filters.

    Returns:
        CommandResults: List of objects in the bucket.
    """
    bucket_name = args.get("bucket_name", "")

    prefix = args.get("prefix", "")
    delimiter = args.get("delimiter", "")
    max_results = arg_to_number(args.get("limit"))
    page_token = args.get("page_token", "")

    # Build request parameters
    request_params = {
        "bucket": bucket_name,
        "prefix": prefix,
        "delimiter": delimiter,
        "maxResults": max_results,
        "pageToken": page_token,
    }
    remove_nulls_from_dictionary(request_params)
    demisto.debug(f"[GCP: storage_bucket_objects_list] Request params: {request_params}")

    response = client.objects().list(**request_params).execute()  # pylint: disable=E1101
    demisto.debug(f" \nResponse: \n{response}")

    objects = response.get("items", [])
    demisto.debug(f"[GCP: storage_bucket_objects_list] Objects returned: {len(objects)}")
    object_data: list[dict[str, Any]] = []

    for obj in objects:
        object_info = {
            "Name": obj.get("name", ""),
            "Bucket": obj.get("bucket", ""),
            "ContentType": obj.get("contentType", ""),
            "Size": obj.get("size", ""),
            "TimeCreated": _format_gcp_datetime(obj.get("timeCreated", "")),
            "TimeUpdated": _format_gcp_datetime(obj.get("updated", "")),
            "MD5Hash": obj.get("md5Hash", ""),
            "CRC32c": obj.get("crc32c", ""),
        }
        object_data.append(object_info)
    hr = tableToMarkdown(f"Objects in bucket: {bucket_name}", object_data, removeNull=True, headerTransform=pascalToSpace)
    # The objects are merged with the ones already in the context, so the bucket entry that matches the bucket
    # name is updated with the full objects list instead of overwriting the previously fetched objects.
    outputs = {
        "GCP.Storage.Buckets(val.name && val.name == obj.name)": {
            "name": bucket_name,
            "Objects": _merge_context_items(
                "GCP.Storage.Buckets",
                objects,
                items_key="Objects",
                parent_id_key="name",
                parent_id_value=bucket_name,
            ),
            "ObjectsNextToken": response.get("nextPageToken"),
        }
    }

    return CommandResults(
        readable_output=hr,
        outputs=outputs,
        raw_response=objects,
    )


@GCPIntegration.register("gcp-storage-bucket-policies-list", permissions=["storage.buckets.getIamPolicy", "storage.buckets.get"])
@GCPIntegration.register("gcp-storage-bucket-policy-list", permissions=["storage.buckets.getIamPolicy", "storage.buckets.get"])
def storage_bucket_policy_list(
    client: Resource,
    args: dict[str, Any],
    outputs_prefix: str = "GCP.Storage.BucketPolicies",
    object_name: str = "",
) -> CommandResults:
    """
    Retrieves the IAM policy for a bucket.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required bucket_name and optional requested_policy_version.

    Returns:
        CommandResults: IAM policy for the bucket.
    """
    bucket_name = args.get("bucket_name", "")
    requested_policy_version = arg_to_number(args.get("requested_policy_version"))

    # Build request parameters
    request_params = {
        "bucket": bucket_name,
        "optionsRequestedPolicyVersion": requested_policy_version,
    }
    remove_nulls_from_dictionary(request_params)
    demisto.debug(f"[GCP: storage_bucket_policy_list] Request params: {request_params}")
    response = client.buckets().getIamPolicy(**request_params).execute()  # pylint: disable=E1101

    policy_summary = {
        "Bucket": bucket_name,
        "Version": response.get("version"),
        "ETag": response.get("etag"),
        "Bindings count": len(response.get("bindings", [])),
    }
    bindings_rows = []
    for binding in response.get("bindings", []):
        role = binding.get("role", "")
        members = binding.get("members", [])
        bindings_rows.append({"Role": role, "Members": "\n".join(members) if members else ""})

    summary_object_type = f"bucket: {bucket_name}"
    outputs = response
    primary_key: str | list[str] = "resourceId"
    # Build outputs for object policy command
    if object_name:
        summary_object_type = f"object: {object_name}"
        outputs = {"bucketName": bucket_name, "objectName": object_name, "bindings": response.get("bindings", [])}
        primary_key = ["bucketName", "objectName"]

    summary_text = (
        f"IAM Policy for {summary_object_type}\n Version: {policy_summary['Version']}\n"
        f"ETag: {policy_summary['ETag']}\n Bindings count: {policy_summary['Bindings count']}"
    )

    hr_bindings = tableToMarkdown(
        "Bindings",
        bindings_rows,
        headers=["Role", "Members"],
        removeNull=True,
        headerTransform=pascalToSpace,
    )
    demisto.debug(f"[GCP: storage_bucket_policy_list] Bindings count: {len(bindings_rows)}")
    hr = f"{summary_text}\n\n{hr_bindings}"

    command_name = demisto.command()
    outputs_prefix = "GCP.Storage.BucketPolicy" if command_name == "gcp-storage-bucket-policy-list" else outputs_prefix

    return CommandResults(
        readable_output=hr,
        outputs_prefix=outputs_prefix,
        outputs=outputs,
        raw_response=response,
        outputs_key_field=primary_key,
    )


@GCPIntegration.register("gcp-storage-bucket-policy-set", permissions=["storage.buckets.setIamPolicy"])
def storage_bucket_policy_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Sets the IAM policy for a bucket.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required bucket_name and policy.

    Returns:
        CommandResults: Result of the policy update operation.
    """
    bucket_name = args.get("bucket_name", "")
    policy_json = args.get("policy", {})

    try:
        policy = json.loads(policy_json)
    except json.JSONDecodeError as e:
        raise DemistoException(f"Invalid JSON format for policy: {str(e)}")

    demisto.debug(f"[GCP: storage_bucket_policy_set] Bucket: {bucket_name}; Policy keys: {list(policy.keys())}")
    add_flag = argToBoolean(args.get("add"))

    _validate_bucket_policy_for_set(policy=policy, add_mode=add_flag)
    if add_flag:
        current = client.buckets().getIamPolicy(bucket=bucket_name).execute()  # pylint: disable=E1101
        current_bindings: list[dict] = current.get("bindings", [])
        provided_bindings: list[dict] = policy.get("bindings", [])

        # Index current bindings by role
        by_role: dict[str, dict] = {
            str(b.get("role")): {"role": b.get("role"), "members": set(b.get("members", []))}
            for b in current_bindings
            if b.get("role")
        }
        # Merge provided bindings
        for pb in provided_bindings:
            role = pb.get("role")
            members = set(pb.get("members", []) or [])
            if not role:
                continue
            if role in by_role:
                by_role[role]["members"].update(members)
            else:
                by_role[role] = {"role": role, "members": set(members)}

        # Build merged bindings list
        merged_bindings = [{"role": r, "members": sorted(data["members"])} for r, data in by_role.items()]
        # Preserve other top-level fields from current policy if present (e.g., etag/version)
        merged_policy = dict(current)
        merged_policy["bindings"] = merged_bindings
        response = client.buckets().setIamPolicy(bucket=bucket_name, body=merged_policy).execute()  # pylint: disable=E1101
    else:
        response = client.buckets().setIamPolicy(bucket=bucket_name, body=policy).execute()  # pylint: disable=E1101

    demisto.debug(f" \nResponse: \n{response}")

    result_info = {"Bucket": bucket_name, "PolicyUpdatedSuccessfully": True, "NewPolicyVersion": response.get("version")}

    hr = tableToMarkdown(
        f"IAM Policy updated for bucket: {bucket_name}",
        result_info,
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Storage.BucketPolicies",
        outputs=response,
        outputs_key_field="etag",
        raw_response=response,
    )


@GCPIntegration.register("gcp-storage-bucket-object-policy-list", permissions=["storage.objects.getIamPolicy"])
@GCPIntegration.register("gcp-storage-bucket-object-policies-list", permissions=["storage.objects.getIamPolicy"])
def storage_bucket_object_policy_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists object-level ACLs for a specific object using the GCS ObjectAccessControls API.

    If Uniform Bucket-Level Access (UBLA) is enabled on the bucket, object-level ACLs are
    disabled and the command returns the bucket-level IAM policy instead for guidance.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]):
            - bucket_name (str): Target bucket name.
            - object_name (str): Target object name.
            - generation (Number, optional): Object generation to target when listing ACLs.

    Returns:
        CommandResults: Human-readable table of ACL entries and machine outputs under
        'GCP.Storage.BucketObjectPolicy'.
    """
    bucket_name = args.get("bucket_name", "")
    object_name = args.get("object_name", "")
    generation = arg_to_number(args.get("generation"))

    command_name = demisto.command()
    output_prefix = (
        "GCP.Storage.BucketObjectPolicy"
        if command_name == "gcp-storage-bucket-object-policy-list"
        else "GCP.Storage.BucketObjectPolicies"
    )

    # UBLA short-circuit
    if _is_ubla_enabled(client, bucket_name):
        demisto.debug(f"Uniform Bucket-Level Access is enabled for {bucket_name} bucket. return the bucket policy")
        return storage_bucket_policy_list(
            client=client,
            args=args,
            outputs_prefix=output_prefix,
            object_name=object_name,
        )

    # Build request parameters
    request_params = {"bucket": bucket_name, "object": object_name, "generation": generation}
    remove_nulls_from_dictionary(request_params)

    demisto.debug(f"[GCP: storage_bucket_object_policy_list] Request params: {request_params}")
    try:
        response = (
            client.objectAccessControls()  # pylint: disable=E1101
            .list(bucket=bucket_name, object=object_name)
            .execute()
        )
    except HttpError as e:
        if _is_ubla_error(e):
            demisto.debug(f"Uniform Bucket-Level Access is enabled for {bucket_name} bucket. return the bucket policy")
            return storage_bucket_policy_list(
                client=client,
                args=args,
                outputs_prefix=output_prefix,
                object_name=object_name,
            )
        demisto.debug(f"[GCP: storage_bucket_object_policy_get] HttpError status={getattr(e.resp, 'status', None)}")
        raise
    # Build human readable output: summary + bindings table
    items = response.get("items", [])
    hr = tableToMarkdown(f"Policy for object: {object_name} in bucket: {bucket_name}", items, headerTransform=pascalToSpace)

    return CommandResults(
        readable_output=hr,
        outputs_prefix=output_prefix,
        outputs=items,
        raw_response=response,
        outputs_key_field=["Bucket", "Key"],
    )


@GCPIntegration.register("gcp-storage-bucket-object-policy-set", permissions=["storage.objects.setIamPolicy"])
def storage_bucket_object_policy_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Sets object-level ACLs using the GCS ObjectAccessControls API.

    This command applies one or more ACL entries to a specific object. For each provided entry
    (with fields like 'entity' and 'role'), it attempts an idempotent update first and falls back
    to insert if the ACL entry does not exist. If Uniform Bucket-Level Access (UBLA) is enabled
    on the bucket, object-level ACLs are not permitted and the command returns guidance to use
    bucket-level IAM instead.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]):
            - bucket_name (str): Target bucket name.
            - object_name (str): Target object name.
            - policy (JSON str): A single ACL object or a JSON array of ACL objects. Each object must
              include 'entity' and 'role' (e.g., {"entity": "allUsers", "role": "READER"}).
            - generation (Number, optional): Object generation to target.

    Returns:
        CommandResults: Human-readable table of applied ACL entries and machine outputs under
        'GCP.Storage.BucketObjectPolicy'.
    """
    bucket_name = args.get("bucket_name", "")
    object_name = args.get("object_name", "")
    policy_json = args.get("policy", {})
    generation = arg_to_number(args.get("generation"))

    try:
        policy = json.loads(policy_json)
    except json.JSONDecodeError as e:
        raise DemistoException(f"Invalid JSON format for policy: {str(e)}")

    # UBLA short-circuit
    ubla_message = f"""Uniform Bucket-Level Access (UBLA) is enabled for the bucket: {bucket_name}.
    Use `gcp-storage-bucket-policy-set` at the bucket level instead."""
    if _is_ubla_enabled(client, bucket_name):
        return CommandResults(readable_output=ubla_message)

    # Interpret policy as one or many ObjectAccessControls entries
    entries: list[dict[str, Any]]
    if isinstance(policy, list):
        entries = policy
    elif isinstance(policy, dict):
        entries = [policy]
    else:
        raise DemistoException("'policy' must be a JSON object or an array of objects representing ACL entries.")

    results: list[dict[str, Any]] = []
    for idx, entry in enumerate(entries):
        entity = entry.get("entity")
        role = entry.get("role")
        if not entity or not role:
            raise DemistoException("Each ACL entry must include 'entity' and 'role'.")

        # Try update first (idempotent). If it doesn't exist, fallback to insert.
        update_params = {"bucket": bucket_name, "object": object_name, "entity": entity, "body": entry, "generation": generation}
        remove_nulls_from_dictionary(update_params)
        try:
            demisto.debug(f"[GCP: storage_bucket_object_policy_set] Updating ACL #{idx + 1} for entity {entity}")
            resp = client.objectAccessControls().patch(**update_params).execute()  # pylint: disable=E1101
            results.append(resp)
            continue
        except Exception as e:
            # If update fails (e.g., 404), attempt insert. If UBLA error detected, short-circuit.
            if isinstance(e, HttpError) and _is_ubla_error(e):
                return CommandResults(readable_output=ubla_message)
            demisto.debug(f"[GCP: storage_bucket_object_policy_set] Update failed for entity {entity}: {e}. Trying insert.")
            try:
                insert_params = {"bucket": bucket_name, "object": object_name, "body": entry, "generation": generation}
                remove_nulls_from_dictionary(insert_params)
                resp = client.objectAccessControls().insert(**insert_params).execute()  # pylint: disable=E1101
                results.append(resp)
            except Exception as ie:
                if isinstance(ie, HttpError) and _is_ubla_error(ie):
                    return CommandResults(readable_output=ubla_message)
                raise

    hr = tableToMarkdown(
        f"Object ACLs set for object: {object_name} in bucket: {bucket_name}",
        results if results else [{"message": "No ACL changes applied"}],
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Storage.BucketObjectPolicies",
        outputs=results,
        raw_response=results,
        outputs_key_field="resourceId",
    )


@GCPIntegration.register("gcp-compute-firewall-insert", permissions=["compute.firewalls.create"])
def compute_firewall_insert(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Creates a new Google Cloud Compute Engine firewall rule.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The ID of the GCP project where the rule will be created.
            - resource_name (str): The name of the firewall rule.
            - description (str, optional): Description of the rule.
            - network (str, optional): The URL of the network for the rule.
            - priority (int, optional): Priority value for the rule (lower means higher priority).
            - source_ranges (str, optional): Comma-separated list of CIDR blocks for allowed sources.
            - destination_ranges (str, optional): Comma-separated list of CIDR blocks for destinations.
            - source_tags (str, optional): Comma-separated list of source tags.
            - target_tags (str, optional): Comma-separated list of target tags.
            - source_service_accounts (str, optional): Comma-separated list of source service accounts.
            - target_service_accounts (str, optional): Comma-separated list of target service accounts.
            - allowed (str, optional): Allowed protocols and ports (in JSON format).
            - denied (str, optional): Denied protocols and ports (in JSON format).
            - direction (str, optional): Direction of traffic ('INGRESS' or 'EGRESS').
            - log_config_enable (bool, optional): Whether to enable logging for this rule.
            - disabled (bool, optional): Whether the rule should be disabled upon creation.

    Returns:
        CommandResults: Object containing the operation details of the firewall insert request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    resource_name = args.get("resource_name")
    body: dict[str, Any] = {"name": resource_name}

    if description := args.get("description"):
        body["description"] = description
    if network := args.get("network"):
        body["network"] = network
    if priority := args.get("priority"):
        body["priority"] = arg_to_number(priority)
    if sourceRanges := args.get("source_ranges"):
        body["sourceRanges"] = argToList(sourceRanges)
    if destinationRanges := args.get("destination_ranges"):
        body["destinationRanges"] = argToList(destinationRanges)
    if sourceTags := args.get("source_tags"):
        body["sourceTags"] = argToList(sourceTags)
    if targetTags := args.get("target_tags"):
        body["targetTags"] = argToList(targetTags)
    if sourceServiceAccounts := args.get("source_service_accounts"):
        body["sourceServiceAccounts"] = argToList(sourceServiceAccounts)
    if targetServiceAccounts := args.get("target_service_accounts"):
        body["targetServiceAccounts"] = argToList(targetServiceAccounts)
    if allowed := args.get("allowed"):
        body["allowed"] = parse_firewall_rule(allowed)
    if denied := args.get("denied"):
        body["denied"] = parse_firewall_rule(denied)
    if direction := args.get("direction"):
        body["direction"] = direction
    if logConfigEnable := args.get("log_config_enable"):
        body["logConfig"] = {"enable": argToBoolean(logConfigEnable)}
    if disabled := args.get("disabled"):
        body["disabled"] = argToBoolean(disabled)

    demisto.debug(f"Firewall insert body for {resource_name} in project {project_id}: {body}")
    response = (
        client.firewalls()  # pylint: disable=E1101
        .insert(project=project_id, body=body)
        .execute()
    )

    hr = tableToMarkdown(
        "Google Cloud Compute Firewall Rule Insert Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(readable_output=hr, outputs_prefix="GCP.Compute.Operations", outputs=response, raw_response=response)


@GCPIntegration.register("gcp-compute-firewall-list", permissions=["compute.firewalls.list"])
@GCPIntegration.register("gcp-compute-firewalls-list", permissions=["compute.firewalls.list"])
def compute_firewall_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists all firewall rules in the specified GCP project.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - limit (int, optional): Maximum number of results to return (1–500). Defaults to API default.
            - page_token (str, optional): Token to retrieve the next page of results.
            - filter (str, optional): Expression for filtering the listed resources.

    Returns:
        CommandResults: Object containing the list of firewall rules in the project,
        with `GCP.Compute.Firewall` and `GCP.Compute.FirewallNextToken` context outputs.
    """
    project_id = args.get("project_id")
    limit = arg_to_number(args.get("limit"))
    page_token = args.get("page_token")
    flt = args.get("filter")
    validate_limit(limit)
    command_name = demisto.command()

    params: dict[str, Any] = {
        "project": project_id,
        "maxResults": limit,
        "pageToken": page_token,
        "filter": flt,
    }
    remove_nulls_from_dictionary(params)

    response = client.firewalls().list(**params).execute()  # pylint: disable=E1101
    items = response.get("items", [])
    next_token = response.get("nextPageToken")
    headers = ["name", "id", "direction", "priority", "sourceRanges", "targetTags", "creationTimestamp", "network", "disabled"]
    metadata = (
        "Run the following command to retrieve the next batch of firewalls:\n"
        f"!{command_name} project_id={project_id} page_token={next_token}"
        if next_token
        else None
    )
    readable_output = tableToMarkdown(
        "GCP Compute Firewalls",
        items,
        headers=headers,
        headerTransform=pascalToSpace,
        metadata=metadata,
    )

    resource = "Firewall" if command_name == "gcp-compute-firewall-list" else "Firewalls"

    outputs = {
        f"GCP.Compute.{resource}(val.name && val.name == obj.name)": items,
        "GCP.Compute(true)": {f"{resource}NextToken": next_token},
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=items,
    )


@GCPIntegration.register("gcp-compute-firewall-get", permissions=["compute.firewalls.get"])
def compute_firewall_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves details of a specific Google Cloud firewall rule.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - resource_name (str): The name of the firewall rule to retrieve.

    Returns:
        CommandResults: Object containing the firewall rule details under `GCP.Compute.Firewall`.
        If the firewall rule is not found, returns a human-readable message.
    """
    project_id = args.get("project_id")
    resource_name = args.get("resource_name")
    try:
        response = client.firewalls().get(project=project_id, firewall=resource_name).execute()  # pylint: disable=E1101
    except HttpError as e:
        reason = e._get_reason()
        if e.resp.status == 404 and ("The resource" and "was not found" in reason):
            return CommandResults(readable_output=f"Firewall '{resource_name}' not found in project '{project_id}'")
        raise
    demisto.debug(f"Firewall get response for {project_id}: \n{response}")
    hr = tableToMarkdown(
        f"GCP Compute Firewall: {resource_name}",
        response,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Firewalls",
        outputs=response,
        outputs_key_field="name",
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-firewall-delete", permissions=["compute.firewalls.delete"])
def compute_firewall_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes a specific Google Cloud firewall rule.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - resource_name (str): The name of the firewall rule to delete.

    Returns:
        CommandResults: Object containing the delete operation details under `GCP.Compute.Operations`.
    """
    project_id = args.get("project_id")
    resource_name = args["resource_name"]

    response = client.firewalls().delete(project=project_id, firewall=resource_name).execute()  # pylint: disable=E1101
    demisto.debug(
        f"Firewall delete operation for {resource_name} in project {project_id}: "
        f"{response.get('name')=}, {response.get('status')=}"
    )

    hr = tableToMarkdown(
        f"GCP Compute Firewall Rule {resource_name} Delete Operation Started Successfully",
        response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-snapshots-list", permissions=["compute.snapshots.list"])
def compute_snapshots_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists all Compute Engine snapshots in a specified GCP project.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - limit (int, optional): Maximum number of results to return (1–500).
            - page_token (str, optional): Token for pagination.
            - filter (str, optional): Expression for filtering listed snapshots.

    Returns:
        CommandResults: Object containing a list of snapshot details under `GCP.Compute.Snapshot`
        and pagination token under `GCP.Compute.SnapshotNextToken`.
    """
    project_id = args.get("project_id")
    limit = arg_to_number(args.get("limit"))
    page_token = args.get("page_token")
    flt = args.get("filter")

    params: dict[str, Any] = {"project": project_id}
    validate_limit(limit)
    if limit:
        params["maxResults"] = limit
    if page_token:
        params["pageToken"] = page_token
    if flt:
        params["filter"] = flt

    response = client.snapshots().list(**params).execute()  # pylint: disable=E1101
    demisto.debug(f"GCP Compute Snapshots \nresponse: \n{response}")
    items = response.get("items", [])
    next_token = response.get("nextPageToken")
    metadata = (
        "Run the following command to retrieve the next batch of snapshots:\n"
        f"!gcp-compute-snapshots-list project_id={project_id} page_token={next_token}"
        if next_token
        else None
    )
    headers = ["name", "status", "creationTimestamp"]
    hr = tableToMarkdown(
        "GCP Compute Snapshots",
        items,
        headers=headers,
        removeNull=True,
        metadata=metadata,
        headerTransform=pascalToSpace,
    )
    outputs = {
        "GCP.Compute.Snapshots(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": {"SnapshotsNextToken": next_token},
    }
    return CommandResults(readable_output=hr, outputs=outputs, raw_response=response)


@GCPIntegration.register("gcp-compute-snapshot-get", permissions=["compute.snapshots.get"])
def compute_snapshot_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves a specific Compute Engine snapshot by name.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - resource_name (str): The name of the snapshot to retrieve.

    Returns:
        CommandResults: Object containing the snapshot details under `GCP.Compute.Snapshot`.
        If not found, returns a readable message instead of raising an exception.
    """
    project_id = args.get("project_id")
    resource_name = args.get("resource_name")
    try:
        response = client.snapshots().get(project=project_id, snapshot=resource_name).execute()  # pylint: disable=E1101
    except HttpError as e:
        reason = e._get_reason()
        if e.resp.status == 404 and ("The resource" and "was not found" in reason):
            return CommandResults(readable_output=f"Snapshot '{resource_name}' not found in project '{project_id}'")
        raise
    demisto.debug(f"Snapshot get response for {project_id}: \n{response}")

    hr = tableToMarkdown(
        f"GCP Compute Snapshot: {resource_name}",
        response,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Snapshots",
        outputs=response,
        outputs_key_field="id",
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-snapshot-delete", permissions=["compute.snapshots.delete"])
def compute_snapshot_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes a specific Compute Engine snapshot.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - resource_name (str): The name of the snapshot to delete.

    Returns:
        CommandResults: Object containing the delete operation details under `GCP.Compute.Operations`.
    """
    project_id = args.get("project_id")
    resource_name = args["resource_name"]

    response = client.snapshots().delete(project=project_id, snapshot=resource_name).execute()  # pylint: disable=E1101
    demisto.debug(
        f"Snapshot delete operation for {resource_name} in project {project_id}: "
        f"{response.get('name')=}, {response.get('status')=}"
    )

    hr = tableToMarkdown(
        f"GCP Compute Snapshot {resource_name} Delete Operation Started Successfully",
        response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-snapshot-labels-set", permissions=["compute.snapshots.setLabels", "compute.snapshots.get"])
def compute_snapshot_labels_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Sets the labels on a Compute Engine snapshot.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - resource_name (str): The name of the snapshot.
            - labels (str): Labels to apply, e.g., "key=abc,value=123;key=def,value=456".
            - label_fingerprint (str, optional): The fingerprint of the previous set of labels, used to detect
                conflicts. Required when add_labels is false, and ignored when add_labels is true, since the
                fingerprint of the fetched snapshot is used instead.
            - add_labels (bool, optional): Whether to add the labels to the existing ones or override them.

    Returns:
        CommandResults: Object containing the setLabels operation details under `GCP.Compute.Operations`.
    """
    project_id = args.get("project_id")
    resource_name = args["resource_name"]
    label_fingerprint = args.get("label_fingerprint")
    add_labels = argToBoolean(args.get("add_labels", False))
    if not add_labels and not label_fingerprint:
        raise DemistoException("The 'label_fingerprint' argument is required when 'add_labels' is false.")
    labels = parse_labels(args["labels"])
    demisto.debug(f"The parsed {labels=}")

    current_labels = {}
    if add_labels:
        snapshot_result = compute_snapshot_get(client, args)
        snapshot_info = snapshot_result.outputs
        if not isinstance(snapshot_info, dict):
            # The snapshot was not found, so its "not found" readable output is returned as is.
            return snapshot_result
        current_labels = snapshot_info.get("labels", {})
        # The snapshot was just fetched, so its fingerprint is the most up to date one. The supplied
        # fingerprint may already be stale, which would fail the request with a conflict error.
        label_fingerprint = snapshot_info.get("labelFingerprint") or label_fingerprint
        demisto.debug(f"Adding the new labels {labels=} to the current ones {current_labels}")

    body = {"labels": current_labels | labels, "labelFingerprint": label_fingerprint}

    response = (
        client.snapshots()  # pylint: disable=E1101
        .setLabels(project=project_id, resource=resource_name, body=body)
        .execute()
    )
    demisto.debug(
        f"Snapshot setLabels operation for {resource_name} in project {project_id}: "
        f"{response.get('name')=}, {response.get('status')=}"
    )

    hr = tableToMarkdown(
        f"GCP Compute Snapshot {resource_name} Labels Update Operation Started Successfully",
        response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-disks-list", permissions=["compute.disks.list"])
def compute_disks_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves a list of persistent disks contained within the specified zone.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'zone', 'limit', 'filter',
            'order_by' and 'next_token'.

    Returns:
        CommandResults: Object containing the list of disks under `GCP.Compute.Disks`,
        the pagination token under `GCP.Compute.DisksNextToken` and, when the API returns
        one, the informational warning under `GCP.Compute.DisksWarning`.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    limit = arg_to_number(args.get("limit")) or 50

    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project_id,
        "zone": zone,
        "maxResults": limit,
        "filter": args.get("filter"),
        "orderBy": args.get("order_by"),
        "pageToken": args.get("next_token"),
    }
    remove_nulls_from_dictionary(params)

    demisto.debug(f"[GCP] Listing disks with params: {params}")
    response = client.disks().list(**params).execute()  # pylint: disable=E1101

    items = response.get("items", [])
    next_token = response.get("nextPageToken")
    warning = response.get("warning", {})
    demisto.debug(
        f"[GCP] Disks list for project {project_id}, zone {zone}: {len(items)} disks, "
        f"{bool(next_token)=}, {warning.get('code')=}"
    )
    readable_output = tableToMarkdown(
        "GCP Compute Disks",
        items,
        headers=DISK_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    compute_outputs: dict[str, Any] = {"DisksNextToken": next_token}
    if warning:
        demisto.debug(f"[GCP] Disks list returned a warning: {warning}")
        compute_outputs["DisksWarning"] = warning

    outputs = {
        "GCP.Compute.Disks(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": compute_outputs,
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-disks-aggregated-list", permissions=["compute.disks.list"])
def compute_disks_aggregated_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves an aggregated list of persistent disks across all zones in the specified project.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'limit', 'filter', 'order_by'
            and 'next_token'.

    Returns:
        CommandResults: Object containing the aggregated list of disks under `GCP.Compute.Disks`,
        the pagination token under `GCP.Compute.AggregatedDisksNextToken` and, when the API returns
        one, the informational warning under `GCP.Compute.AggregatedDisksWarning`.
    """
    project_id = args.get("project_id")
    limit = arg_to_number(args.get("limit")) or 50

    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project_id,
        "maxResults": limit,
        "filter": args.get("filter"),
        "orderBy": args.get("order_by"),
        "pageToken": args.get("next_token"),
    }
    remove_nulls_from_dictionary(params)

    demisto.debug(f"[GCP] Listing aggregated disks with params: {params}")
    response = client.disks().aggregatedList(**params).execute()  # pylint: disable=E1101

    items = collect_aggregated_items(response, "disks")

    next_token = response.get("nextPageToken")
    warning = response.get("warning", {})
    demisto.debug(
        f"[GCP] Disks aggregated list for project {project_id}: {len(items)} disks, "
        f"{bool(next_token)=}, {warning.get('code')=}"
    )
    readable_output = tableToMarkdown(
        "GCP Compute Disks",
        items,
        headers=DISK_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    compute_outputs: dict[str, Any] = {"AggregatedDisksNextToken": next_token}
    if warning:
        demisto.debug(f"[GCP] Disks aggregated list returned a warning: {warning}")
        compute_outputs["AggregatedDisksWarning"] = warning

    outputs = {
        "GCP.Compute.Disks(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": compute_outputs,
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-disk-get", permissions=["compute.disks.get"])
def compute_disk_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves a specified persistent disk.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'zone' and 'resource_name'.

    Returns:
        CommandResults: Object containing the disk details under `GCP.Compute.Disks`.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")

    demisto.debug(f"[GCP] Getting disk {resource_name} in project {project_id}, zone {zone}")
    response = client.disks().get(project=project_id, zone=zone, disk=resource_name).execute()  # pylint: disable=E1101
    demisto.debug(f"[GCP] Disk get {resource_name}: {response.get('id')=}, {response.get('status')=}")

    readable_output = tableToMarkdown(
        f"GCP Compute Disk: {resource_name}",
        response,
        headers=DISK_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Disks",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-disk-insert", permissions=["compute.disks.create"])
def compute_disk_insert(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Creates a persistent disk in the specified project and zone.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'zone', 'resource_name',
            'disk_type', 'size_gb' and the optional source, encryption key and label arguments.

    Returns:
        CommandResults: Object containing the operation details of the disk insert request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name", "")

    guest_os_features = argToList(args.get("guest_os_features"))
    body: dict[str, Any] = {
        "name": resource_name.lower(),
        "type": args.get("disk_type"),
        "description": args.get("description"),
        "sizeGb": arg_to_number(args.get("size_gb")),
        "sourceSnapshot": args.get("source_snapshot"),
        "sourceImage": args.get("source_image"),
        "licenses": argToList(args.get("licenses")),
        "guestOsFeatures": [{"type": feature} for feature in guest_os_features],
        "diskEncryptionKey": {
            "rawKey": args.get("disk_encryption_key_raw_key"),
            "kmsKeyName": args.get("disk_encryption_key_kms_key_name"),
        },
        "sourceImageEncryptionKey": {
            "rawKey": args.get("source_image_encryption_key_raw_key"),
            "kmsKeyName": args.get("source_image_encryption_key_kms_key_name"),
        },
        "sourceSnapshotEncryptionKey": {
            "rawKey": args.get("source_snapshot_encryption_key_raw_key"),
            "kmsKeyName": args.get("source_snapshot_encryption_key_kms_key_name"),
        },
        "labels": parse_labels(args.get("labels", "")),
        "labelFingerprint": args.get("label_fingerprint"),
        "replicaZones": argToList(args.get("replica_zones")),
        "licenseCodes": argToList(args.get("license_codes")),
        "physicalBlockSizeBytes": arg_to_number(args.get("physical_block_size_bytes")),
    }
    body = remove_empty_elements(body)

    demisto.debug(f"[GCP] Disk insert {resource_name} in project {project_id}, body keys: {list(body.keys())}")
    response = client.disks().insert(project=project_id, zone=zone, body=body).execute()  # pylint: disable=E1101

    readable_output = tableToMarkdown(
        f"GCP Compute Disk {resource_name} Insert Operation Started Successfully",
        response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-disk-delete", permissions=["compute.disks.delete"])
def compute_disk_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes the specified persistent disk.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'zone' and 'resource_name'.

    Returns:
        CommandResults: Object containing the operation details of the disk delete request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")

    response = client.disks().delete(project=project_id, zone=zone, disk=resource_name).execute()  # pylint: disable=E1101

    readable_output = tableToMarkdown(
        f"GCP Compute Disk {resource_name} Delete Operation Started Successfully",
        response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-disk-resize", permissions=["compute.disks.resize"])
def compute_disk_resize(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Resizes the specified persistent disk. The disk size can only be increased.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'zone', 'resource_name' and 'size_gb'.

    Returns:
        CommandResults: Object containing the operation details of the disk resize request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")

    body = {"sizeGb": arg_to_number(args.get("size_gb"))}

    demisto.debug(f"[GCP] Disk resize {resource_name} in project {project_id}: {body.get('sizeGb')=}")
    response = (
        client.disks()  # pylint: disable=E1101
        .resize(project=project_id, zone=zone, disk=resource_name, body=body)
        .execute()
    )

    readable_output = tableToMarkdown(
        f"GCP Compute Disk {resource_name} Resize Operation Started Successfully",
        response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-disk-labels-set", permissions=["compute.disks.setLabels"])
def compute_disk_labels_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Sets the labels on a persistent disk.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'zone', 'resource_name', 'labels'
            and the optional 'label_fingerprint'.

    Returns:
        CommandResults: Object containing the operation details of the set labels request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")

    body: dict[str, Any] = {
        "labels": parse_labels(args.get("labels", "")),
        "labelFingerprint": args.get("label_fingerprint"),
    }
    remove_nulls_from_dictionary(body)

    demisto.debug(f"[GCP] Disk set labels {resource_name} in project {project_id}, body keys: {list(body.keys())}")
    response = (
        client.disks()  # pylint: disable=E1101
        .setLabels(project=project_id, zone=zone, resource=resource_name, body=body)
        .execute()
    )

    readable_output = tableToMarkdown(
        f"GCP Compute Disk {resource_name} Set Labels Operation Started Successfully",
        response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register(
    "gcp-compute-disk-snapshot-create", permissions=["compute.disks.createSnapshot", "compute.snapshots.create"]
)
def compute_disk_snapshot_create(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Creates a snapshot of a specified persistent disk.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'zone', 'resource_name',
            'snapshot_name' and the optional description, encryption key and label arguments.

    Returns:
        CommandResults: Object containing the operation details of the create snapshot request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")
    snapshot_name = args.get("snapshot_name", "")

    body: dict[str, Any] = {
        "name": snapshot_name.lower(),
        "description": args.get("description"),
        "snapshotEncryptionKey": {
            "rawKey": args.get("snapshot_encryption_key_raw_key"),
            "kmsKeyName": args.get("snapshot_encryption_key_kms_key_name"),
        },
        "sourceDiskEncryptionKey": {
            "rawKey": args.get("source_disk_encryption_key_raw_key"),
            "kmsKeyName": args.get("source_disk_encryption_key_kms_key_name"),
        },
        "labels": parse_labels(args.get("labels", "")),
        "labelFingerprint": args.get("label_fingerprint"),
    }
    body = remove_empty_elements(body)

    demisto.debug(f"[GCP] Disk create snapshot {resource_name} in project {project_id}, body keys: {list(body.keys())}")
    response = (
        client.disks()  # pylint: disable=E1101
        .createSnapshot(project=project_id, zone=zone, disk=resource_name, body=body)
        .execute()
    )

    readable_output = tableToMarkdown(
        f"GCP Compute Disk {resource_name} Create Snapshot Operation Started Successfully",
        response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-disk-types-list", permissions=["compute.diskTypes.list"])
def compute_disk_types_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves a list of disk types available in the specified zone.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'zone', 'limit', 'filter',
            'order_by' and 'next_token'.

    Returns:
        CommandResults: Object containing the list of disk types under `GCP.Compute.DiskTypes`,
        the pagination token under `GCP.Compute.DiskTypesNextToken` and, when the API returns
        one, the informational warning under `GCP.Compute.DiskTypesWarning`.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    limit = arg_to_number(args.get("limit")) or 50

    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project_id,
        "zone": zone,
        "maxResults": limit,
        "filter": args.get("filter"),
        "orderBy": args.get("order_by"),
        "pageToken": args.get("next_token"),
    }
    remove_nulls_from_dictionary(params)

    demisto.debug(f"[GCP] Listing disk types with params: {params}")
    response = client.diskTypes().list(**params).execute()  # pylint: disable=E1101

    items = response.get("items", [])
    next_token = response.get("nextPageToken")
    warning = response.get("warning", {})
    demisto.debug(
        f"[GCP] Disk types list for project {project_id}, zone {zone}: {len(items)} disk types, "
        f"{bool(next_token)=}, {warning.get('code')=}"
    )
    readable_output = tableToMarkdown(
        "GCP Compute Disk Types",
        items,
        headers=DISK_TYPE_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    compute_outputs: dict[str, Any] = {"DiskTypesNextToken": next_token}
    if warning:
        demisto.debug(f"[GCP] Disk types list returned a warning: {warning}")
        compute_outputs["DiskTypesWarning"] = warning

    outputs = {
        "GCP.Compute.DiskTypes(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": compute_outputs,
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-disk-types-aggregated-list", permissions=["compute.diskTypes.list"])
def compute_disk_types_aggregated_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves an aggregated list of disk types across all zones in the specified project.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'limit', 'filter', 'order_by'
            and 'next_token'.

    Returns:
        CommandResults: Object containing the aggregated list of disk types under
        `GCP.Compute.DiskTypes`, the pagination token under `GCP.Compute.AggregatedDiskTypesNextToken`
        and, when the API returns one, the informational warning under `GCP.Compute.AggregatedDiskTypesWarning`.
    """
    project_id = args.get("project_id")
    limit = arg_to_number(args.get("limit")) or 50

    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project_id,
        "maxResults": limit,
        "filter": args.get("filter"),
        "orderBy": args.get("order_by"),
        "pageToken": args.get("next_token"),
    }
    remove_nulls_from_dictionary(params)

    demisto.debug(f"[GCP] Listing aggregated disk types with params: {params}")
    response = client.diskTypes().aggregatedList(**params).execute()  # pylint: disable=E1101

    items = collect_aggregated_items(response, "diskTypes")

    next_token = response.get("nextPageToken")
    warning = response.get("warning", {})
    demisto.debug(
        f"[GCP] Disk types aggregated list for project {project_id}: {len(items)} disk types, "
        f"{bool(next_token)=}, {warning.get('code')=}"
    )
    readable_output = tableToMarkdown(
        "GCP Compute Disk Types",
        items,
        headers=DISK_TYPE_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    compute_outputs: dict[str, Any] = {"AggregatedDiskTypesNextToken": next_token}
    if warning:
        demisto.debug(f"[GCP] Disk types aggregated list returned a warning: {warning}")
        compute_outputs["AggregatedDiskTypesWarning"] = warning

    outputs = {
        "GCP.Compute.DiskTypes(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": compute_outputs,
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-disk-type-get", permissions=["compute.diskTypes.get"])
def compute_disk_type_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the specified disk type.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'zone' and 'resource_name'.

    Returns:
        CommandResults: Object containing the disk type details under `GCP.Compute.DiskTypes`.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")

    demisto.debug(f"[GCP] Getting disk type {resource_name} in project {project_id}, zone {zone}")
    response = (
        client.diskTypes()  # pylint: disable=E1101
        .get(project=project_id, zone=zone, diskType=resource_name)
        .execute()
    )
    demisto.debug(f"[GCP] Disk type get {resource_name}: {response.get('id')=}, {response.get('validDiskSize')=}")

    readable_output = tableToMarkdown(
        f"GCP Compute Disk Type: {resource_name}",
        response,
        headers=DISK_TYPE_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.DiskTypes",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


def _collect_instance_ips(instance: dict[str, Any]) -> tuple[list[str], list[str]]:
    """
    Collects internal and external IP addresses from a Compute Engine instance.

    Args:
        instance (dict): The instance resource object.

    Returns:
        Tuple[List[str], List[str]]: A tuple containing two lists -
        the first for internal IPs and the second for external IPs.
    """
    internal_ips: list[str] = []
    external_ips: list[str] = []
    for nic in instance.get("networkInterfaces", []) or []:
        if ip := nic.get("networkIP"):
            internal_ips.append(ip)
        for ac in nic.get("accessConfigs", []) or []:
            if eip := ac.get("natIP"):
                external_ips.append(eip)
    return internal_ips, external_ips


def _match_instance_by_ip(instance: dict[str, Any], ip_address: str, match_external: bool) -> tuple[bool, str]:
    """
    Checks if the given IP address matches the instance IPs based on the match mode.

    Args:
        instance (dict): The instance resource object.
        ip_address (str): The IP address to match.
        match_external (bool): Whether to check external IPs (True) or internal IPs (False).

    Returns:
        Tuple[bool, str]: A tuple indicating whether a match was found,
        and the match type ('internal', 'external', or 'none').
    """
    internal_ips, external_ips = _collect_instance_ips(instance)
    if match_external:
        return (ip_address in external_ips, "external" if ip_address in external_ips else "none")
    return (ip_address in internal_ips, "internal" if ip_address in internal_ips else "none")


@GCPIntegration.register("gcp-compute-instances-aggregated-list-by-ip", permissions=["cloudasset.assets.searchAllResources"])
def compute_instances_aggregated_list_by_ip(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists Compute Engine instances aggregated across all zones and filters them by IP address.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - ip_address (str): The IP address to match.
            - match_external (bool, optional): Whether to search external IPs (default is False).
            - limit (int, optional): Maximum number of results per API call.
            - page_token (str, optional): Token for pagination.

    Returns:
        CommandResults: Object containing matched instances under `GCP.Compute.Instance`,
        including match type and matched IP, along with readable summary table.
    """
    project_id = args.get("project_id")
    ip_address = args.get("ip_address", "")
    match_external = argToBoolean(args.get("match_external", "false"))
    limit = arg_to_number(args.get("limit"))
    page_token = args.get("page_token")
    validate_limit(limit)

    params: dict[str, Any] = {"project": project_id}
    if limit:
        params["maxResults"] = limit
    if page_token:
        params["pageToken"] = page_token

    response = client.instances().aggregatedList(**params).execute()  # pylint: disable=E1101
    demisto.debug(f"Instances aggregated list response for {project_id}: \n{response}")

    matched: list[dict[str, Any]] = []
    hr_items: list[dict[str, str]] = []
    for scope in response.get("items", {}).values():
        for inst in scope.get("instances", []) or []:
            is_match, match_type = _match_instance_by_ip(inst, ip_address, match_external)
            if is_match:
                internal_ips, external_ips = _collect_instance_ips(inst)
                matched.append(inst)
                hr_items.append(
                    {
                        "name": inst.get("name"),
                        "id": inst.get("id"),
                        "status": inst.get("status"),
                        "zone": inst.get("zone"),
                        "networkIP": ", ".join(internal_ips),
                        "accessConfigs.natIP": ", ".join(external_ips),
                        "matchType": match_type,
                        "matchedIP": ip_address,
                    }
                )

    hr_headers = ["name", "id", "status", "zone", "networkIP", "accessConfigs.natIP", "matchType", "matchedIP"]
    hr = tableToMarkdown(
        "GCP Compute Instances (filtered by IP)",
        hr_items,
        headers=hr_headers,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    outputs = {
        "GCP.Compute.Instances(val.id && val.id == obj.id)": matched,
        "GCP.Compute(true)": {"AggregatedByIPInstancesNextToken": response.get("nextPageToken")},
    }
    return CommandResults(
        readable_output=hr,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-network-tag-set", permissions=["compute.instances.setTags"])
def compute_network_tag_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Adds or updates network tags for a Compute Engine VM instance.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - zone (str): The zone of the instance (e.g., "us-central1-a").
            - resource_name (str): The name of the VM instance.
            - tag (str): The tag or list of tags to apply.
            - add_tag (bool, optional): Whether to merge with existing tags (default: True).
            - tags_fingerprint (str): The current fingerprint of the instance's tags,
              required for updates.

    Returns:
        CommandResults: Object containing operation details under `GCP.Compute.Operations`,
        and a readable message confirming tag update.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")
    tags = argToList(args.get("tag"))
    add_tag = argToBoolean(args.get("add_tag", "true"))

    fingerprint = args.get("tags_fingerprint", "")

    if add_tag:
        instance = client.instances().get(project=project_id, zone=zone, instance=resource_name).execute()  # pylint: disable=E1101
        demisto.debug(f"Instance get response for {project_id}: \n{instance}")
        tags_obj = instance.get("tags", {})
        items = tags_obj.get("items", []) or []
        if tags not in items:
            tags.extend(items)

    body = {"items": tags, "fingerprint": fingerprint}

    response = (
        client.instances()  # pylint: disable=E1101
        .setTags(project=project_id, zone=zone, instance=resource_name, body=body)
        .execute()
    )

    demisto.debug(f"Add network tag response for {project_id}: \n{response}")
    new_tag = args.get("tag")
    readable_output = f"Added '{new_tag}' tag to instance {resource_name} successfully\nThe full network tag list is: {tags}"

    return CommandResults(
        readable_output=readable_output,
        outputs=response,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        raw_response=response,
    )


STORAGE_BUCKET_POLICY_DELETE_PERMISSIONS = ["storage.buckets.getIamPolicy", "storage.buckets.setIamPolicy"]


@GCPIntegration.register("gcp-storage-bucket-policy-delete", permissions=STORAGE_BUCKET_POLICY_DELETE_PERMISSIONS)
@GCPIntegration.register(
    "gcp-storage-bucket-policy-delete-remove-allusers-access-quick-action", permissions=STORAGE_BUCKET_POLICY_DELETE_PERMISSIONS
)
@GCPIntegration.register(
    "gcp-storage-bucket-policy-delete-remove-AllAuthenticatedUser-access-quick-action",
    permissions=STORAGE_BUCKET_POLICY_DELETE_PERMISSIONS,
)
@GCPIntegration.register(
    "gcp-storage-bucket-policy-delete-make-gcp-bucket-private-quick-action", permissions=STORAGE_BUCKET_POLICY_DELETE_PERMISSIONS
)
def storage_bucket_policy_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes public IAM policy bindings from a GCS bucket.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'resource_name' (bucket name) and optional 'entity'.

    Returns:
        CommandResults: Result of the policy removal operation.
    """
    bucket = args.get("resource_name")
    entities_to_remove = set(argToList(args.get("entity", "allUsers")))

    policy = client.buckets().getIamPolicy(bucket=bucket).execute()  # pylint: disable=E1101

    modified = False
    updated_bindings = []
    bindings = policy.get("bindings", [])
    for binding in bindings:
        role = binding["role"]
        original_members = set(binding.get("members", []))
        filtered_members = original_members - entities_to_remove
        removed = original_members & entities_to_remove
        if removed:
            modified = True
            demisto.debug(f"Removing members {removed} from role '{role}'.")
        if filtered_members:
            updated_bindings.append({"role": role, "members": list(filtered_members)})

    if modified:
        policy["bindings"] = updated_bindings
        client.buckets().setIamPolicy(bucket=bucket, body=policy).execute()  # pylint: disable=E1101
        hr = (
            f"Access permissions for {', '.join(f'`{e}`' for e in entities_to_remove)} were successfully "
            f"revoked from bucket **{bucket}**"
        )
    else:
        hr = f"No IAM changes made for bucket '{bucket}'."
    return CommandResults(readable_output=hr)


@GCPIntegration.register(
    "gcp-compute-subnet-update",
    permissions=[
        "compute.subnetworks.setPrivateIpGoogleAccess",
        "compute.subnetworks.update",
        "compute.subnetworks.get",
        "compute.subnetworks.list",
    ],
)
@GCPIntegration.register(
    "gcp-compute-enable-private-ip-access-on-subnet-quick-action",
    permissions=[
        "compute.subnetworks.setPrivateIpGoogleAccess",
        "compute.subnetworks.update",
        "compute.subnetworks.get",
        "compute.subnetworks.list",
    ],
)
@GCPIntegration.register(
    "gcp-compute-subnet-update-enable-gcp-subnet-flow-logs-quick-action",
    permissions=[
        "compute.subnetworks.setPrivateIpGoogleAccess",
        "compute.subnetworks.update",
        "compute.subnetworks.get",
        "compute.subnetworks.list",
    ],
)
def compute_subnet_update(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Updates subnet properties such as flow logs and private Google access.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'region', 'resource_name',
        and optional flow log and private access flags.

    Returns:
        CommandResults: Result of the subnet patch operation.
    """
    project_id = args.get("project_id")
    region = args.get("region")
    resource_name = args.get("resource_name")

    hr, response_patch, response_set = "", {}, {}
    patch_body = {}
    if enable_flow_logs := args.get("enable_flow_logs"):
        patch_body["enableFlowLogs"] = argToBoolean(enable_flow_logs)
        subnetwork = (
            client.subnetworks()  # pylint: disable=E1101
            .get(project=project_id, region=region, subnetwork=resource_name)
            .execute()
        )
        fingerprint = subnetwork.get("fingerprint")
        if not fingerprint:
            raise DemistoException("Fingerprint for the subnetwork is missing.")
        patch_body["fingerprint"] = fingerprint
        response_patch = (
            client.subnetworks()  # pylint: disable=E1101
            .patch(project=project_id, region=region, subnetwork=resource_name, body=patch_body)
            .execute()
        )

        hr += tableToMarkdown(
            f"Flow Logs configuration for subnet {resource_name} in project {project_id}",
            t=response_patch,
            headers=OPERATION_TABLE,
            removeNull=True,
        )
    if enable_private_access := args.get("enable_private_ip_google_access"):
        response_set = (
            client.subnetworks()  # pylint: disable=E1101
            .setPrivateIpGoogleAccess(
                project=project_id,
                region=region,
                subnetwork=resource_name,
                body={"privateIpGoogleAccess": argToBoolean(enable_private_access)},
            )
            .execute()
        )
        hr += tableToMarkdown(
            f"Private IP Google Access configuration for subnet {resource_name} in project {project_id}",
            t=response_set,
            headers=OPERATION_TABLE,
            removeNull=True,
        )

    if not hr:
        hr = f"No updates were made to subnet configuration for {resource_name} in project {project_id}"
        return CommandResults(readable_output=hr)
    return CommandResults(readable_output=hr, outputs_prefix="GCP.Compute.Operations", outputs=[response_patch, response_set])


# def compute_instance_metadata_add(creds: Credentials, args: dict[str, Any]) -> CommandResults:
#     """
#     Adds metadata key-value pairs to a GCE instance.
#
#     Args:
#         creds (Credentials): GCP credentials.
#         args (dict[str, Any]): Must include 'project_id', 'zone', 'resource_name', and 'metadata' in key=value format.
#
#     Returns:
#         CommandResults: Result of the metadata update operation.
#     """
#     project_id = args.get("project_id")
#     zone = extract_zone_name(args.get("zone"))
#     resource_name = args.get("resource_name")
#     metadata_str: str = args.get("metadata", "")
#     compute = GCPServices.COMPUTE.build(creds)
#
#     instance = compute.instances().get(project=project_id, zone=zone, instance=resource_name).execute()  # pylint: disable=E1101
#     fingerprint = instance.get("metadata", {}).get("fingerprint")
#     existing_items = instance.get("metadata", {}).get("items", [])
#     existing_metadata = {item["key"]: item["value"] for item in existing_items}
#
#     new_items = parse_metadata_items(metadata_str)
#     for item in new_items:
#         existing_metadata[item["key"]] = item["value"]
#
#     body = {"fingerprint": fingerprint, "items": [{"key": k, "value": v} for k, v in existing_metadata.items()]}
#     response = (
#         compute.instances()  # pylint: disable=E1101
#         .setMetadata(
#             project=project_id,
#             zone=zone,
#             instance=resource_name,
#             body=body,
#         )
#         .execute()
#     )
#
#     hr = tableToMarkdown(
#         "Google Cloud Compute Project Metadata Update Operation Started Successfully",
#         t=response,
#         headers=OPERATION_TABLE,
#         removeNull=True,
#     )
#     return CommandResults(readable_output=hr, outputs_prefix="GCP.Compute.Operations", outputs=response)


def _container_operation_result(response: dict[str, Any], title: str, outputs_prefix: str) -> CommandResults:
    """
    Builds the standard CommandResults for a GKE operation response.

    Args:
        response (dict[str, Any]): The operation response returned by the container API.
        title (str): The human-readable table title for the operation.
        outputs_prefix (str): The context output prefix for the operation.

    Returns:
        CommandResults: Operation rendered under the given operations context.
    """
    hr = tableToMarkdown(
        title,
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix=outputs_prefix,
        outputs=response,
        outputs_key_field="name",
        raw_response=response,
    )


@GCPIntegration.register(
    "gcp-container-cluster-security-update",
    permissions=["container.clusters.update", "container.clusters.get", "container.clusters.list"],
)
@GCPIntegration.register(
    "gcp-gke-cluster-security-update",
    permissions=["container.clusters.update", "container.clusters.get", "container.clusters.list"],
)
@GCPIntegration.register(
    "gcp-container-cluster-security-update-enable-gke-cluster-intra-node-visibility-quick-action",
    permissions=["container.clusters.update", "container.clusters.get", "container.clusters.list"],
)
@GCPIntegration.register(
    "gcp-container-cluster-security-update-enable-master-authorized-networks-on-gke-quick-action",
    permissions=["container.clusters.update", "container.clusters.get", "container.clusters.list"],
)
def container_cluster_security_update(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Updates security-related configurations for a GKE cluster.

    Only one update may be applied to a cluster per request. Provide exactly one of the supported
    security flags.

    Args:
        client (Resource): Kubernetes Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'region', 'resource_name' and optional security flags.
            - enable_intra_node_visibility: Whether to enable intra-node visibility.
            - enable_master_authorized_networks: Whether to enable master authorized networks (required if cidrs provided).
            - cidrs: Comma-separated list of CIDR blocks (e.g. "192.168.0.0/24,10.0.0.0/32").
                     Required if enable_master_authorized_networks is True.
            - enable_binary_authorization: Whether to enable Binary Authorization on the cluster.
            - enable_http_load_balancing: Whether to enable the HTTP load balancing addon.
            - enable_kubernetes_dashboard: Whether to enable the Kubernetes dashboard addon.
            - enable_network_policy: Whether to enable the network policy addon.
            - enable_stackdriver_kubernetes: Whether to enable Stackdriver Kubernetes monitoring and logging.

    Returns:
        CommandResults: Result of the cluster update operation.
    """
    project_id = args.get("project_id")
    region = args.get("region")
    resource_name = args.get("resource_name")
    cidrs = argToList(args.get("cidrs"))
    cluster_path = f"projects/{project_id}/locations/{region}/clusters/{resource_name}"

    update_flags = [
        "enable_intra_node_visibility",
        "enable_master_authorized_networks",
        "enable_binary_authorization",
        "enable_http_load_balancing",
        "enable_kubernetes_dashboard",
        "enable_network_policy",
        "enable_stackdriver_kubernetes",
    ]
    provided_flags = [flag for flag in update_flags if flag in args]
    if len(provided_flags) != 1:
        raise DemistoException(
            "Only one update can be applied to a cluster with each request. "
            f"Please provide exactly one of: {', '.join(update_flags)}."
        )

    if cidrs and not args.get("enable_master_authorized_networks"):
        raise DemistoException(
            "You provided CIDRs, but 'enable_master_authorized_networks' is not enabled. "
            "To apply CIDRs, you must enable Master Authorized Networks."
        )

    clusters = client.projects().locations().clusters()  # pylint: disable=E1101

    enable_stackdriver = arg_to_bool_or_none(args.get("enable_stackdriver_kubernetes"))
    update_fields: dict[str, Any] = {
        "desiredIntraNodeVisibilityConfig": {"enabled": arg_to_bool_or_none(args.get("enable_intra_node_visibility"))},
        "desiredControlPlaneEndpointsConfig": {
            "ipEndpointsConfig": {
                "authorizedNetworksConfig": {
                    "enabled": arg_to_bool_or_none(args.get("enable_master_authorized_networks")),
                    "cidrBlocks": [{"cidrBlock": cidr} for cidr in cidrs],
                }
            }
        }
        if "enable_master_authorized_networks" in args
        else {},
        "desiredBinaryAuthorization": {"enabled": arg_to_bool_or_none(args.get("enable_binary_authorization"))},
        "desiredAddonsConfig": {
            "httpLoadBalancing": {"disabled": not argToBoolean(args["enable_http_load_balancing"])}
            if "enable_http_load_balancing" in args
            else None,
            "kubernetesDashboard": {"disabled": not argToBoolean(args["enable_kubernetes_dashboard"])}
            if "enable_kubernetes_dashboard" in args
            else None,
            "networkPolicyConfig": {"disabled": not argToBoolean(args["enable_network_policy"])}
            if "enable_network_policy" in args
            else None,
        },
        "desiredMonitoringService": ("monitoring.googleapis.com/kubernetes" if enable_stackdriver else "none")
        if enable_stackdriver is not None
        else None,
        "desiredLoggingService": ("logging.googleapis.com/kubernetes" if enable_stackdriver else "none")
        if enable_stackdriver is not None
        else None,
    }
    update_fields = remove_empty_elements(update_fields)

    response = clusters.update(name=cluster_path, body={"update": update_fields}).execute()
    command_name = demisto.command()
    outputs_prefix = (
        "GCP.Container.Operations" if command_name == "gcp-container-cluster-security-update" else "GCP.GKE.Operations"
    )
    return _container_operation_result(
        response, "Google Cloud Container Cluster Security Update Operation Started Successfully", outputs_prefix
    )


@GCPIntegration.register("gcp-gke-cluster-legacy-abac-auth-set", permissions=["container.clusters.update"])
def gke_cluster_legacy_abac_auth_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Enables or disables legacy ABAC authorization for a GKE cluster.

    Uses the dedicated clusters.setLegacyAbac endpoint (not part of clusters.update).

    Args:
        client (Resource): Kubernetes Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'region', 'resource_name' and 'enabled'.

    Returns:
        CommandResults: Result of the legacy ABAC set operation.
    """
    project_id = args.get("project_id")
    region = args.get("region")
    resource_name = args.get("resource_name")
    cluster_path = f"projects/{project_id}/locations/{region}/clusters/{resource_name}"

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .clusters()
        .setLegacyAbac(name=cluster_path, body={"enabled": argToBoolean(args.get("enabled"))})
        .execute()
    )
    return _container_operation_result(
        response,
        "Google Cloud Container Cluster Legacy ABAC Authorization Operation Started Successfully",
        outputs_prefix="GCP.GKE.Operations",
    )


@GCPIntegration.register("gcp-gke-clusters-list", permissions=["container.clusters.list"])
def gke_clusters_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists all GKE clusters owned by a project in a specified location.

    Args:
        client (Resource): Kubernetes Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id' and 'region' (location, e.g. "us-central1-c" or "-" for all).

    Returns:
        CommandResults: The clusters under the GCP.GKE.Clusters context.
    """
    project_id = args.get("project_id")
    region = args.get("region")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .clusters()
        .list(parent=f"projects/{project_id}/locations/{region}")
        .execute()
    )

    clusters = response.get("clusters", [])
    if not clusters:
        return CommandResults(readable_output=f"No clusters found for project {project_id} in location {region}.")

    hr = tableToMarkdown(
        f"Google Cloud Container Clusters (Project={project_id}, Location={region})",
        t=clusters,
        headers=["name", "location", "currentMasterVersion", "endpoint", "status"],
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.GKE.Clusters",
        outputs=clusters,
        outputs_key_field="name",
        raw_response=response,
    )


@GCPIntegration.register("gcp-gke-cluster-get", permissions=["container.clusters.get"])
def gke_cluster_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Gets the details of a specific GKE cluster.

    Args:
        client (Resource): Kubernetes Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'region' and 'resource_name' (cluster name).

    Returns:
        CommandResults: The cluster under the GCP.GKE.Clusters context.
    """
    project_id = args.get("project_id")
    region = args.get("region")
    resource_name = args.get("resource_name")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .clusters()
        .get(name=f"projects/{project_id}/locations/{region}/clusters/{resource_name}")
        .execute()
    )

    hr = tableToMarkdown(
        f"Google Cloud Container Cluster {resource_name}",
        t=response,
        headers=["name", "location", "currentMasterVersion", "endpoint", "status"],
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.GKE.Clusters",
        outputs=response,
        outputs_key_field="name",
        raw_response=response,
    )


@GCPIntegration.register("gcp-gke-node-pools-list", permissions=["container.clusters.get"])
def gke_node_pools_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists the node pools for a GKE cluster.

    Args:
        client (Resource): Kubernetes Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'region' and 'cluster' (cluster name).

    Returns:
        CommandResults: The node pools under the GCP.GKE.NodePools context.
    """
    project_id = args.get("project_id")
    region = args.get("region")
    cluster = args.get("cluster")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .clusters()
        .nodePools()
        .list(parent=f"projects/{project_id}/locations/{region}/clusters/{cluster}")
        .execute()
    )

    node_pools = response.get("nodePools", [])
    if not node_pools:
        return CommandResults(readable_output=f"No node pools found for cluster {cluster}.")

    hr = tableToMarkdown(
        f"Google Cloud Container Node Pools (Cluster={cluster})",
        t=node_pools,
        headers=["name", "version", "status", "initialNodeCount"],
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.GKE.NodePools",
        outputs=node_pools,
        outputs_key_field="name",
        raw_response=response,
    )


@GCPIntegration.register("gcp-gke-node-pool-get", permissions=["container.clusters.get"])
def gke_node_pool_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Gets the details of a specific node pool in a GKE cluster.

    Args:
        client (Resource): Kubernetes Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'region', 'cluster' and 'node_pool'.

    Returns:
        CommandResults: The node pool under the GCP.GKE.NodePools context.
    """
    project_id = args.get("project_id")
    region = args.get("region")
    cluster = args.get("cluster")
    node_pool = args.get("node_pool")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .clusters()
        .nodePools()
        .get(name=f"projects/{project_id}/locations/{region}/clusters/{cluster}/nodePools/{node_pool}")
        .execute()
    )

    hr = tableToMarkdown(
        f"Google Cloud Container Node Pool {node_pool}",
        t=response,
        headers=["name", "version", "status", "initialNodeCount"],
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.GKE.NodePools",
        outputs=response,
        outputs_key_field="name",
        raw_response=response,
    )


@GCPIntegration.register("gcp-gke-node-pool-management-set", permissions=["container.clusters.update"])
def gke_node_pool_management_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Enables or disables the auto-repair and/or auto-upgrade management features of a node pool.

    Args:
        client (Resource): Kubernetes Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'region', 'cluster', 'node_pool' and at least one of
            'auto_repair' or 'auto_upgrade'.

    Returns:
        CommandResults: Result of the node pool management update operation.
    """
    project_id = args.get("project_id")
    region = args.get("region")
    cluster = args.get("cluster")
    node_pool = args.get("node_pool")

    management: dict[str, Any] = {
        "autoRepair": arg_to_bool_or_none(args.get("auto_repair")),
        "autoUpgrade": arg_to_bool_or_none(args.get("auto_upgrade")),
    }
    remove_nulls_from_dictionary(management)

    if not management:
        raise DemistoException("You must provide at least one of 'auto_repair' or 'auto_upgrade'.")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .clusters()
        .nodePools()
        .setManagement(
            name=f"projects/{project_id}/locations/{region}/clusters/{cluster}/nodePools/{node_pool}",
            body={"management": management},
        )
        .execute()
    )
    return _container_operation_result(
        response,
        "Google Cloud Container Node Pool Management Update Operation Started Successfully",
        outputs_prefix="GCP.GKE.Operations",
    )


@GCPIntegration.register("gcp-gke-operations-list", permissions=["container.operations.list"])
def gke_operations_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists all GKE operations in a project for a specified location.

    Args:
        client (Resource): Kubernetes Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id' and 'region' (location, e.g. "us-central1-c" or "-" for all).

    Returns:
        CommandResults: The operations under the GCP.GKE.Operations context.
    """
    project_id = args.get("project_id")
    region = args.get("region")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .operations()
        .list(parent=f"projects/{project_id}/locations/{region}")
        .execute()
    )

    operations = response.get("operations", [])
    if not operations:
        return CommandResults(readable_output=f"No operations found for project {project_id} in location {region}.")

    hr = tableToMarkdown(
        f"Google Cloud Container Operations (Project={project_id}, Location={region})",
        t=operations,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.GKE.Operations",
        outputs=operations,
        outputs_key_field="name",
        raw_response=response,
    )


@GCPIntegration.register("gcp-gke-operation-get", permissions=["container.operations.get"])
def gke_operation_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Gets the details of a specific GKE operation.

    Args:
        client (Resource): Kubernetes Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'region' and 'operation' (operation name).

    Returns:
        CommandResults: The operation under the GCP.GKE.Operations context.
    """
    project_id = args.get("project_id")
    region = args.get("region")
    operation = args.get("operation")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .operations()
        .get(name=f"projects/{project_id}/locations/{region}/operations/{operation}")
        .execute()
    )

    hr = tableToMarkdown(
        f"Google Cloud Container Operation {operation}",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.GKE.Operations",
        outputs=response,
        outputs_key_field="name",
        raw_response=response,
    )


@GCPIntegration.register("gcp-gke-operation-cancel", permissions=["container.operations.update"])
def gke_operation_cancel(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Cancels a specific GKE operation.

    Args:
        client (Resource): Kubernetes Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'region' and 'operation' (operation name).

    Returns:
        CommandResults: A readable output confirming the cancellation request.
    """
    project_id = args.get("project_id")
    region = args.get("region")
    operation = args.get("operation")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .operations()
        .cancel(name=f"projects/{project_id}/locations/{region}/operations/{operation}")
        .execute()
    )

    return CommandResults(
        readable_output=f"Google Cloud Container operation {operation} was successfully canceled.",
        raw_response=response,
    )


@GCPIntegration.register("gcp-storage-bucket-metadata-update", permissions=["storage.buckets.update"])
@GCPIntegration.register(
    "gcp-storage-bucket-metadata-update-enable-GCP-bucket-versioning-quick-action", permissions=["storage.buckets.update"]
)
@GCPIntegration.register(
    "gcp-storage-bucket-metadata-update-set-GCP-bucket-access-to-uniform-quick-action", permissions=["storage.buckets.update"]
)
def storage_bucket_metadata_update(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Updates metadata configuration for a GCS bucket.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'resource_name' (bucket name) and optional versioning/uniform access flags.

    Returns:
        CommandResults: Result of the metadata update operation.
    """
    bucket = args.get("resource_name")

    body: dict[str, Any] = {}
    if enable_versioning := args.get("enable_versioning"):
        body["versioning"] = {"enabled": argToBoolean(enable_versioning)}
    if enable_uniform_access := args.get("enable_uniform_access"):
        body.setdefault("iamConfiguration", {})["uniformBucketLevelAccess"] = {"enabled": argToBoolean(enable_uniform_access)}

    response = client.buckets().patch(bucket=bucket, body=body).execute()  # pylint: disable=E1101
    data_res = {
        "name": response.get("name"),
        "id": response.get("id"),
        "kind": response.get("kind"),
        "selfLink": response.get("selfLink"),
        "projectNumber": response.get("projectNumber"),
        "updated": response.get("updated"),
        "location": response.get("location"),
        "versioning": response.get("versioning", {}).get("enabled"),
        "uniformBucketLevelAccess": response.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {}).get("enabled"),
    }
    hr = tableToMarkdown(f"Metadata for bucket {bucket} was successfully updated.", data_res, removeNull=True)
    return CommandResults(readable_output=hr, outputs_prefix="GCP.Storage.Buckets", outputs=response, outputs_key_field="name")


@GCPIntegration.register("gcp-storage-bucket-create", permissions=["storage.buckets.create"])
def storage_bucket_create(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Creates a new Google Cloud Storage (GCS) bucket in the given project.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required bucket_name and project_id,
            optional location, bucket_acl (predefined), default_object_acl (predefined), and
            uniform_bucket_level_access.

    Returns:
        CommandResults: Information about the created bucket.
    """
    project_id = args.get("project_id")
    bucket_name = args["bucket_name"]
    location = args.get("location")
    bucket_acl = args.get("bucket_acl")
    default_object_acl = args.get("default_object_acl")
    uniform_bucket_level_access = arg_to_bool_or_none(args.get("uniform_bucket_level_access"))

    body: dict[str, Any] = {
        "name": bucket_name,
        "location": location,
        "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}} if uniform_bucket_level_access else None,
    }

    request_params: dict[str, Any] = remove_empty_elements(
        {
            "project": project_id,
            "body": body,
            "predefinedAcl": bucket_acl,
            "predefinedDefaultObjectAcl": default_object_acl,
        }
    )

    demisto.debug(f"[GCP: storage_bucket_create] Request params keys: {list(request_params.keys())}")
    response = client.buckets().insert(**request_params).execute()  # pylint: disable=E1101

    bucket_info = {
        "Name": response.get("name"),
        "Location": response.get("location"),
        "StorageClass": response.get("storageClass"),
        "TimeCreated": _format_gcp_datetime(response.get("timeCreated")),
    }
    hr = tableToMarkdown(
        f"Bucket {bucket_name} was created successfully.", bucket_info, removeNull=True, headerTransform=pascalToSpace
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Storage.Buckets",
        outputs=response,
        outputs_key_field="name",
        raw_response=response,
    )


@GCPIntegration.register(
    "gcp-storage-bucket-delete", permissions=["storage.buckets.delete", "storage.objects.list", "storage.objects.delete"]
)
def storage_bucket_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes a Google Cloud Storage (GCS) bucket.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required bucket_name and optional force,
            which deletes all objects in the bucket before deleting the bucket itself.

    Returns:
        CommandResults: Human-readable confirmation of the deletion.
    """
    bucket_name = args["bucket_name"]
    force = argToBoolean(args.get("force", False))

    deleted_objects = 0
    if force:
        deleted_objects = _delete_all_bucket_objects(client, bucket_name)
        demisto.debug(f"[GCP: storage_bucket_delete] Force deleted {deleted_objects} objects from bucket {bucket_name}")

    demisto.debug(f"[GCP: storage_bucket_delete] Deleting bucket {bucket_name}")
    client.buckets().delete(bucket=bucket_name).execute()  # pylint: disable=E1101

    readable_output = f"Bucket {bucket_name} was deleted successfully."
    if deleted_objects:
        readable_output += f" {deleted_objects} object(s) were deleted from the bucket before deletion."
    return CommandResults(readable_output=readable_output)


@GCPIntegration.register(
    "gcp-storage-bucket-public-access-block", permissions=["storage.buckets.update", "storage.buckets.setIamPolicy"]
)
def storage_bucket_public_access_block(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Sets the public access prevention configuration on a GCS bucket.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required bucket_name and optional
            public_access_prevention ('enforced' or 'inherited').

    Returns:
        CommandResults: Human-readable confirmation of the applied configuration.
    """
    bucket_name = args["bucket_name"]
    public_access_prevention = args.get("public_access_prevention") or "enforced"

    body = {"iamConfiguration": {"publicAccessPrevention": public_access_prevention}}

    demisto.debug(f"[GCP: storage_bucket_public_access_block] Setting public access prevention to {public_access_prevention}")
    response = client.buckets().patch(bucket=bucket_name, body=body).execute()  # pylint: disable=E1101

    return CommandResults(
        readable_output=f"Public access prevention is set to {public_access_prevention} for {bucket_name}.",
        outputs_prefix="GCP.Storage.Buckets",
        outputs=response,
        outputs_key_field="name",
        raw_response=response,
    )


@GCPIntegration.register("gcp-storage-bucket-object-upload", permissions=["storage.objects.create"])
def storage_bucket_object_upload(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Uploads a War Room file (by entry ID) to a GCS bucket as an object.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required bucket_name, object_name, and
            entry_id, and optional object_acl (predefined ACL).

    Returns:
        CommandResults: Human-readable confirmation and metadata of the uploaded object.

    Raises:
        DemistoException: If the War Room entry does not expose a file path and name.
    """
    bucket_name = args["bucket_name"]
    object_name = args["object_name"]
    entry_id = args["entry_id"]
    object_acl = args.get("object_acl")

    file = demisto.getFilePath(entry_id)
    try:
        file_path = file["path"]
        file_name = file["name"]
    except (KeyError, TypeError) as e:
        raise DemistoException(f"Failed to retrieve the file path or name for entry ID {entry_id}.") from e

    media_body = MediaFileUpload(file_path, resumable=True)
    request_params = {
        "bucket": bucket_name,
        "name": object_name,
        "media_body": media_body,
        "predefinedAcl": object_acl,
    }
    remove_nulls_from_dictionary(request_params)

    demisto.debug(f"[GCP: storage_bucket_object_upload] Uploading {file_name} to bucket {bucket_name} as {object_name}")
    response = client.objects().insert(**request_params).execute()  # pylint: disable=E1101

    outputs = {
        "GCP.Storage.Buckets(val.name && val.name == obj.name)": {
            "name": bucket_name,
            "Objects": _merge_context_items(
                "GCP.Storage.Buckets",
                [response],
                items_key="Objects",
                parent_id_key="name",
                parent_id_value=bucket_name,
            ),
        }
    }

    return CommandResults(
        readable_output=f"File {file_name} was successfully uploaded to bucket {bucket_name} as {object_name}.",
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-storage-bucket-object-download", permissions=["storage.objects.get"])
def storage_bucket_object_download(client: Resource, args: dict[str, Any]) -> dict[str, Any]:
    """
    Downloads an object from a GCS bucket and returns it as a War Room file.

    The object is streamed in chunks into an in-memory buffer and returned via fileResult.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required bucket_name and object_name,
            and optional saved_file_name.

    Returns:
        dict[str, Any]: A file result entry for the downloaded object.

    Raises:
        DemistoException: If the download did not complete within MAX_DOWNLOAD_CHUNKS chunks.
    """
    bucket_name = args["bucket_name"]
    object_name = args["object_name"]
    requested_file_name = args.get("saved_file_name") or object_name
    # Keep only the base name so that a value containing path separators cannot influence the
    # created War Room file name (for example "../../etc/passwd").
    saved_file_name = os.path.basename(requested_file_name.replace("\\", "/").rstrip("/")) or demisto.uniqueFile()

    demisto.debug(f"[GCP: storage_bucket_object_download] Downloading {object_name} from bucket {bucket_name}")
    request = client.objects().get_media(bucket=bucket_name, object=object_name)  # pylint: disable=E1101

    file_buffer = io.BytesIO()
    downloader = MediaIoBaseDownload(file_buffer, request)
    done = False
    for _ in range(MAX_DOWNLOAD_CHUNKS):
        _, done = downloader.next_chunk()
        if done:
            break

    if not done:
        raise DemistoException(
            f"Reached the maximum chunk limit ({MAX_DOWNLOAD_CHUNKS}) while downloading object {object_name} "
            f"from bucket {bucket_name}. The downloaded file is incomplete."
        )

    return fileResult(saved_file_name, file_buffer.getvalue())


@GCPIntegration.register("gcp-storage-bucket-object-copy", permissions=["storage.objects.get", "storage.objects.create"])
def storage_bucket_object_copy(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Copies an object from a source bucket to a destination bucket.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required source_bucket_name,
            source_object_name, and destination_bucket_name, and optional destination_object_name
            (defaults to source_object_name).

    Returns:
        CommandResults: Human-readable confirmation and metadata of the copied object.
    """
    source_bucket_name = args["source_bucket_name"]
    source_object_name = args["source_object_name"]
    destination_bucket_name = args["destination_bucket_name"]
    destination_object_name = args.get("destination_object_name") or source_object_name

    demisto.debug(
        f"[GCP: storage_bucket_object_copy] Copying {source_object_name} from {source_bucket_name} "
        f"to {destination_bucket_name} as {destination_object_name}"
    )
    response = (
        client.objects()  # pylint: disable=E1101
        .copy(
            sourceBucket=source_bucket_name,
            sourceObject=source_object_name,
            destinationBucket=destination_bucket_name,
            destinationObject=destination_object_name,
            body={},
        )
        .execute()
    )

    outputs = {
        "GCP.Storage.Buckets(val.name && val.name == obj.name)": {
            "name": destination_bucket_name,
            "Objects": _merge_context_items(
                "GCP.Storage.Buckets",
                [response],
                items_key="Objects",
                parent_id_key="name",
                parent_id_value=destination_bucket_name,
            ),
        }
    }

    return CommandResults(
        readable_output=(f"File was successfully copied to bucket {destination_bucket_name} as {destination_object_name}."),
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-storage-bucket-object-delete", permissions=["storage.objects.delete"])
def storage_bucket_object_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes an object from a GCS bucket.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required bucket_name and object_name,
            and optional generation.

    Returns:
        CommandResults: Human-readable confirmation of the deletion.
    """
    bucket_name = args["bucket_name"]
    object_name = args["object_name"]
    generation = arg_to_number(args.get("generation"))

    request_params = {"bucket": bucket_name, "object": object_name, "generation": generation}
    remove_nulls_from_dictionary(request_params)

    demisto.debug(f"[GCP: storage_bucket_object_delete] Deleting {object_name} from bucket {bucket_name}")
    client.objects().delete(**request_params).execute()  # pylint: disable=E1101

    return CommandResults(readable_output=f"File {object_name} was successfully deleted from bucket {bucket_name}.")


@GCPIntegration.register("gcp-storage-bucket-object-policy-delete", permissions=["storage.objects.get", "storage.objects.update"])
def storage_bucket_object_policy_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Removes an ACL entry (entity) from a GCS object's ObjectAccessControls.

    If Uniform Bucket-Level Access (UBLA) is enabled on the bucket, object-level ACLs are
    disabled and the command returns guidance to use bucket-level IAM instead.

    Args:
        client (Resource): Cloud Storage API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including required bucket_name, object_name, and
            entity, and optional generation.

    Returns:
        CommandResults: Human-readable confirmation of the ACL entry removal.
    """
    bucket_name = args["bucket_name"]
    object_name = args["object_name"]
    entity = args["entity"]
    generation = arg_to_number(args.get("generation"))

    # UBLA short-circuit
    ubla_message = f"""Uniform Bucket-Level Access (UBLA) is enabled for the bucket: {bucket_name}.
    Use `gcp-storage-bucket-policy-delete` at the bucket level instead."""
    if _is_ubla_enabled(client, bucket_name):
        demisto.debug(f"[GCP: storage_bucket_object_policy_delete] UBLA is enabled for bucket {bucket_name}")
        return CommandResults(readable_output=ubla_message)

    request_params = {"bucket": bucket_name, "object": object_name, "entity": entity, "generation": generation}
    remove_nulls_from_dictionary(request_params)

    demisto.debug(f"[GCP: storage_bucket_object_policy_delete] Removing entity {entity} from object {object_name}")
    try:
        client.objectAccessControls().delete(**request_params).execute()  # pylint: disable=E1101
    except HttpError as e:
        if _is_ubla_error(e):
            demisto.debug(f"[GCP: storage_bucket_object_policy_delete] UBLA error for bucket {bucket_name}")
            return CommandResults(readable_output=ubla_message)
        raise

    return CommandResults(readable_output=f"Removed entity {entity} from ACL of object {object_name} in bucket {bucket_name}.")


@GCPIntegration.register(
    "gcp-iam-project-policy-binding-remove",
    permissions=["resourcemanager.projects.getIamPolicy", "resourcemanager.projects.setIamPolicy"],
)
def iam_project_policy_binding_remove(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Removes specified IAM role bindings from a GCP project.

    Args:
        client (Resource): Cloud Resource Manager API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'member', and 'role'.
                              'member' can be a single member or a comma-separated list.

    Returns:
        CommandResults: Result of the IAM binding removal operation.
    """
    project_id = args.get("project_id")
    entities_to_remove = set(argToList(args.get("member")))
    role = args.get("role")

    policy_request = client.projects().getIamPolicy(resource=f"projects/{project_id}")  # pylint: disable=E1101
    policy = policy_request.execute()

    modified = False
    updated_bindings = []
    bindings = policy.get("bindings", [])

    for binding in bindings:
        binding_role = binding["role"]
        if binding_role == role:
            original_members = set(binding.get("members", []))
            filtered_members = original_members - entities_to_remove
            removed = original_members & entities_to_remove

            if removed:
                modified = True
                demisto.debug(f"Removing members {removed} from role '{binding_role}'.")

            if filtered_members:
                updated_bindings.append({"role": binding_role, "members": list(filtered_members)})
        else:
            updated_bindings.append(binding)

    if modified:
        policy["bindings"] = updated_bindings
        set_policy_request = client.projects().setIamPolicy(  # pylint: disable=E1101
            resource=f"projects/{project_id}", body={"policy": policy}
        )
        set_policy_request.execute()

        hr = (
            f"IAM role '{role}' was successfully removed from {', '.join(f'`{e}`' for e in entities_to_remove)} "
            f"in project **{project_id}**"
        )
    else:
        hr = f"No IAM changes made for role '{role}' in project '{project_id}'."

    return CommandResults(readable_output=hr)


# ---------------------------------------------------------------------------
# Resource Manager (Projects & Organizations) commands
# ---------------------------------------------------------------------------

PROJECT_TABLE_HEADERS = ["displayName", "projectId", "name", "state", "createTime", "parent"]
ORGANIZATION_TABLE_HEADERS = ["name", "displayName", "state", "directoryCustomerId", "createTime"]


@GCPIntegration.register("gcp-resource-manager-project-create", permissions=["resourcemanager.projects.create"])
def resource_manager_project_create(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Creates a new GCP project.

    Args:
        client (Resource): Cloud Resource Manager API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id' and 'parent'. May include 'display_name' and 'labels'.

    Returns:
        CommandResults: The long-running Operation resource tracking the project creation.
    """
    body = remove_empty_elements(
        {
            "projectId": args.get("project_id"),
            "parent": args.get("parent"),
            "displayName": args.get("display_name"),
            "labels": parse_labels(args.get("labels", "")),
        }
    )

    demisto.debug(f"Creating GCP project with body keys: {list(body.keys())}")
    operation = client.projects().create(body=body).execute()  # pylint: disable=E1101

    readable_output = tableToMarkdown("The creation of the new project was initiated successfully", operation)
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.ResourceManager.Operations",
        outputs_key_field="name",
        outputs=operation,
        raw_response=operation,
    )


@GCPIntegration.register("gcp-resource-manager-project-get", permissions=["resourcemanager.projects.get"])
def resource_manager_project_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves a GCP project by its project ID.

    Args:
        client (Resource): Cloud Resource Manager API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id'.

    Returns:
        CommandResults: The requested Project resource.
    """
    project_id = args.get("project_id")

    project = client.projects().get(name=f"projects/{project_id}").execute()  # pylint: disable=E1101

    readable_output = tableToMarkdown(
        f"Google Cloud Project {project_id}",
        project,
        headers=PROJECT_TABLE_HEADERS,
        removeNull=True,
        headerTransform=pascalToSpace,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.ResourceManager.Projects",
        outputs_key_field="projectId",
        outputs=project,
        raw_response=project,
    )


@GCPIntegration.register("gcp-resource-manager-project-search", permissions=["resourcemanager.projects.get"])
def resource_manager_project_search(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Searches for GCP projects that are visible to the caller and match an optional query.

    Args:
        client (Resource): Cloud Resource Manager API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): May include 'identifier', 'query', 'limit', and 'next_token'.

    Returns:
        CommandResults: A list of matching Project resources and a token to continue pagination.
    """
    query = args.get("query")
    next_token = args.get("next_token")
    limit = arg_to_number(args.get("limit"))
    validate_limit(limit)

    response = (
        client.projects()  # pylint: disable=E1101
        .search(query=query, pageSize=limit, pageToken=next_token)
        .execute()
    )
    projects = response.get("projects", [])

    if not projects:
        return CommandResults(readable_output="No projects found.")

    next_page_token = response.get("nextPageToken")

    readable_output = tableToMarkdown(
        "Google Cloud Projects",
        projects,
        headers=PROJECT_TABLE_HEADERS,
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    outputs = {
        "GCP.ResourceManager.Projects(val.projectId && val.projectId == obj.projectId)": projects,
        "GCP.ResourceManager(true)": {"ProjectsNextToken": next_page_token},
    }
    outputs = remove_empty_elements(outputs)
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-resource-manager-project-update", permissions=["resourcemanager.projects.update"])
def resource_manager_project_update(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Updates the display name and/or labels of an existing GCP project.

    Args:
        client (Resource): Cloud Resource Manager API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id'. May include 'display_name' and 'labels'.

    Returns:
        CommandResults: The long-running Operation resource tracking the project update.
    """
    project_id = args.get("project_id")

    body: dict[str, Any] = {}
    update_mask_fields = []
    if display_name := args.get("display_name"):
        body["displayName"] = display_name
        update_mask_fields.append("displayName")
    if (labels_arg := args.get("labels")) is not None:
        body["labels"] = parse_labels(labels_arg)
        update_mask_fields.append("labels")

    if not update_mask_fields:
        raise ValueError("At least one of 'display_name' or 'labels' must be provided to update a project.")

    operation = (
        client.projects()  # pylint: disable=E1101
        .patch(name=f"projects/{project_id}", updateMask=",".join(update_mask_fields), body=body)
        .execute()
    )

    readable_output = tableToMarkdown(f"The update of project {project_id} was initiated successfully", operation)
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.ResourceManager.Operations",
        outputs_key_field="name",
        outputs=operation,
        raw_response=operation,
    )


@GCPIntegration.register("gcp-resource-manager-project-delete", permissions=["resourcemanager.projects.delete"])
def resource_manager_project_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Marks a GCP project for deletion.

    Args:
        client (Resource): Cloud Resource Manager API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id'.

    Returns:
        CommandResults: The long-running Operation resource tracking the project deletion.
    """
    project_id = args.get("project_id")

    operation = client.projects().delete(name=f"projects/{project_id}").execute()  # pylint: disable=E1101

    readable_output = tableToMarkdown(f"The deletion of project {project_id} was initiated successfully", operation)
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.ResourceManager.Operations",
        outputs_key_field="name",
        outputs=operation,
        raw_response=operation,
    )


@GCPIntegration.register("gcp-resource-manager-project-undelete", permissions=["resourcemanager.projects.undelete"])
def resource_manager_project_undelete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Restores a GCP project that was previously marked for deletion.

    Args:
        client (Resource): Cloud Resource Manager API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id'.

    Returns:
        CommandResults: The long-running Operation resource tracking the project restoration.
    """
    project_id = args.get("project_id")

    operation = client.projects().undelete(name=f"projects/{project_id}", body={}).execute()  # pylint: disable=E1101

    readable_output = tableToMarkdown(f"The restoration of project {project_id} was initiated successfully", operation)
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.ResourceManager.Operations",
        outputs_key_field="name",
        outputs=operation,
        raw_response=operation,
    )


@GCPIntegration.register("gcp-resource-manager-organization-search", permissions=["resourcemanager.organizations.get"])
def resource_manager_organization_search(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Searches for GCP organizations that are visible to the caller and match an optional query.

    Args:
        client (Resource): Cloud Resource Manager API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): May include 'identifier', 'query', 'limit', and 'next_token'.

    Returns:
        CommandResults: A list of matching Organization resources and a token to continue pagination.
    """
    query = args.get("query")
    next_token = args.get("next_token")
    limit = arg_to_number(args.get("limit"))
    validate_limit(limit)

    response = (
        client.organizations()  # pylint: disable=E1101
        .search(query=query, pageSize=limit, pageToken=next_token)
        .execute()
    )
    organizations = response.get("organizations", [])

    if not organizations:
        return CommandResults(readable_output="No organizations found.")

    next_page_token = response.get("nextPageToken")

    readable_output = tableToMarkdown(
        "Google Cloud Organizations",
        organizations,
        headers=ORGANIZATION_TABLE_HEADERS,
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    outputs = {
        "GCP.ResourceManager.Organizations(val.name && val.name == obj.name)": organizations,
        "GCP.ResourceManager(true)": {"OrganizationsNextToken": next_page_token},
    }
    outputs = remove_empty_elements(outputs)
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-resource-manager-organization-get", permissions=["resourcemanager.organizations.get"])
def resource_manager_organization_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves a GCP organization by its resource name.

    Args:
        client (Resource): Cloud Resource Manager API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'name' (e.g. "organizations/1234").

    Returns:
        CommandResults: The requested Organization resource.
    """
    name = args.get("name")

    organization = client.organizations().get(name=name).execute()  # pylint: disable=E1101

    readable_output = tableToMarkdown(
        f"Google Cloud Organization {name}",
        organization,
        headers=ORGANIZATION_TABLE_HEADERS,
        removeNull=True,
        headerTransform=pascalToSpace,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.ResourceManager.Organizations",
        outputs_key_field="name",
        outputs=organization,
        raw_response=organization,
    )


# The command is currently unsupported.
# def iam_project_deny_policy_create(creds, args: dict[str, Any]) -> CommandResults:
#     """
#     Creates an IAM deny policy to explicitly block access to specific resources.
#
#     Args:
#         creds: GCP credentials.
#         args (dict[str, Any]):
#             - project_id (str): GCP project ID.
#             - policy_id (str): Deny policy identifier.
#             - display_name (str): Display name for the policy.
#             - denied_principals (str): Comma-separated principals to deny.
#             - denied_permissions (str): Comma-separated permissions to deny.
#
#     Returns:
#         CommandResults: Result of the deny policy creation.
#     """
#
#     project_id = args.get("project_id")
#     policy_id = args.get("policy_id")
#     display_name = args.get("display_name")
#     denied_principals = argToList(args.get("denied_principals"))
#     denied_permissions = argToList(args.get("denied_permissions"))
#
#     iam = GCPServices.IAM_V2.build(creds)
#     attachment_point = f"cloudresourcemanager.googleapis.com%2Fprojects%2F{project_id}"
#     parent = f"policies/{attachment_point}/denypolicies"
#
#     policy = {
#         "displayName": display_name,
#         "rules": [
#             {
#                 "denyRule": {
#                     "deniedPrincipals": denied_principals,
#                     "deniedPermissions": denied_permissions,
#                 }
#             }
#         ],
#     }
#
#     response = iam.policies().createPolicy(parent=parent, policyId=policy_id, body=policy).execute()  # pylint: disable=E1101
#
#     readable_output = f"Deny policy `{policy_id}` was successfully created and attached to `{project_id}`."
#     return CommandResults(
#         readable_output=readable_output,
#         outputs_prefix="GCP.IAM.DenyPolicy",
#         outputs=response,
#     )


@GCPIntegration.register(
    "gcp-compute-instance-service-account-set", permissions=["compute.instances.setServiceAccount", "compute.instances.get"]
)
def compute_instance_service_account_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Sets the service account for a GCP Compute Engine VM instance.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'zone', 'resource_name',
                              and optional 'service_account' and 'scopes'.

    Returns:
        CommandResults: Result of the service account update operation.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")
    service_account_email = args.get("service_account_email", "")
    scopes = argToList(args.get("scopes", []))

    body = {"email": service_account_email, "scopes": scopes}

    response = (
        client.instances()  # pylint: disable=E1101
        .setServiceAccount(project=project_id, zone=zone, instance=resource_name, body=body)
        .execute()
    )

    hr = tableToMarkdown(
        f"Service Account Updated Operation Started Successfully for VM Instance {resource_name} in project {project_id}.",
        t=response,
        headers=OPERATION_TABLE,
        removeNull=True,
    )
    return CommandResults(readable_output=hr, outputs_prefix="GCP.Compute.Operations", outputs=response)


@GCPIntegration.register(
    "gcp-compute-instance-service-account-remove", permissions=["compute.instances.setServiceAccount", "compute.instances.get"]
)
def compute_instance_service_account_remove(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Removes a service account from a GCP Compute Engine VM instance.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'zone', and 'resource_name'.

    Returns:
        CommandResults: Result of the service account removal operation.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")

    body = {"email": "", "scopes": []}
    response = (
        client.instances()  # pylint: disable=E1101
        .setServiceAccount(project=project_id, zone=zone, instance=resource_name, body=body)
        .execute()
    )

    hr = tableToMarkdown(
        f"Service Account Removed Operation Started Successfully for VM Instance {resource_name} in project {project_id}.",
        t=response,
        headers=OPERATION_TABLE,
        removeNull=True,
    )
    return CommandResults(readable_output=hr, outputs_prefix="GCP.Compute.Operations", outputs=response)


# The command is currently unsupported.
# def iam_group_membership_delete(creds: Credentials, args: dict[str, Any]) -> CommandResults:
#     """
#     Removes a user or service account from a Google Cloud Identity group.
#
#     Args:
#         creds (Credentials): GCP credentials.
#         args (dict[str, Any]): Must include 'group_id' and 'membership_id'.
#
#     Returns:
#         CommandResults: Result of the group membership removal.
#     """
#     group_id = args.get("group_id")
#     membership_id = args.get("membership_id")
#
#     cloud_identity = GCPServices.CLOUD_IDENTITY.build(creds)
#     membership_name = f"groups/{group_id}/memberships/{membership_id}"
#     cloud_identity.groups().memberships().delete(name=membership_name).execute()  # pylint: disable=E1101
#
#     hr = f"Membership {membership_id} was deleted from group {group_id} successfully."
#
#     return CommandResults(readable_output=hr)

# The command is currently unsupported.
# def iam_service_account_delete(creds: Credentials, args: dict[str, Any]) -> CommandResults:
#     """
#     Deletes a GCP IAM service account.
#
#     Args:
#         creds (Credentials): GCP credentials.
#         args (dict[str, Any]): Must include 'project_id' and 'service_account_email'.
#
#     Returns:
#         CommandResults: Result of the service account deletion.
#     """
#     project_id = args.get("project_id")
#     service_account_email = args.get("service_account_email")
#
#     iam = GCPServices.IAM_V1.build(creds)
#
#     name = f"projects/{project_id}/serviceAccounts/{service_account_email}"
#
#     iam.projects().serviceAccounts().delete(name=name).execute()  # pylint: disable=E1101
#     hr = f"Service account {service_account_email} was successfully deleted from project {project_id}."
#     return CommandResults(readable_output=hr)


@GCPIntegration.register("gcp-compute-instance-start", permissions=["compute.instances.start"])
def compute_instance_start(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Starts a stopped Compute Engine VM instance.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'zone', and 'resource_name'.

    Returns:
        CommandResults: Result of the VM start operation.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")

    response = (
        client.instances()  # pylint: disable=E1101
        .start(project=project_id, zone=zone, instance=resource_name)
        .execute()
    )

    hr = tableToMarkdown(
        f"VM instance {resource_name} was started in project {project_id}",
        t=response,
        headers=OPERATION_TABLE,
        removeNull=True,
    )

    return CommandResults(readable_output=hr, outputs_prefix="GCP.Compute.Operations", outputs=response)


@GCPIntegration.register("gcp-compute-instance-stop", permissions=["compute.instances.stop"])
def compute_instance_stop(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Stops a running Compute Engine VM instance.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'zone', and 'resource_name'.

    Returns:
        CommandResults: Result of the VM stop operation.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")

    response = (
        client.instances()  # pylint: disable=E1101
        .stop(project=project_id, zone=zone, instance=resource_name)
        .execute()
    )

    hr = tableToMarkdown(
        f"VM instance {resource_name} was stopped in project {project_id}",
        t=response,
        headers=OPERATION_TABLE,
        removeNull=True,
    )

    return CommandResults(readable_output=hr, outputs_prefix="GCP.Compute.Operations", outputs=response)


@GCPIntegration.register("gcp-compute-instance-insert", permissions=["compute.instances.create"])
def compute_instance_insert(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Creates a Compute Engine VM instance in the specified zone.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'zone', 'name', and 'machine_type'.

    Returns:
        CommandResults: Result of the VM instance creation operation.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    name = args.get("name")
    metadata_items = args.get("metadata_items")
    service_account_email = args.get("service_account_email")
    service_account_scopes = args.get("service_account_scopes")
    labels = args.get("labels")
    machine_type = args.get("machine_type", "")

    # Accept either a bare machine type name (e.g. n1-standard-1) or a full/partial URL
    # (e.g. zones/zone/machineTypes/n1-standard-1), consistent with gcp-compute-instance-machine-type-set.
    if "/" not in machine_type:
        machine_type = f"zones/{zone}/machineTypes/{machine_type}"

    if bool(service_account_email) != bool(service_account_scopes):
        raise DemistoException(
            "The arguments service_account_email and service_account_scopes must be provided together. "
            "Provide both to attach a service account to the instance, or neither to omit it."
        )

    access_config: dict[str, Any] = {"natIP": args.get("external_nat_ip")}
    if arg_to_bool_or_none(args.get("external_internet_access")):
        access_config.update({"type": "ONE_TO_ONE_NAT", "name": "External NAT"})

    # Build the full instance body, then recursively strip empty elements. Note that
    # remove_empty_elements keeps False/0, so explicit boolean flags are preserved.
    body = remove_empty_elements(
        {
            "name": name.lower() if name else None,
            "description": args.get("description"),
            "machineType": machine_type,
            "canIpForward": arg_to_bool_or_none(args.get("can_ip_forward")),
            "tags": {
                "items": argToList(args.get("tags")),
                "fingerprint": args.get("tags_fingerprint"),
            },
            "networkInterfaces": [
                {
                    "network": args.get("network"),
                    "subnetwork": args.get("subnetwork"),
                    "networkIP": args.get("network_ip"),
                    "accessConfigs": [access_config],
                }
            ],
            "disks": [
                {
                    "source": args.get("disk_source"),
                    "deviceName": args.get("disk_device_name"),
                    "boot": arg_to_bool_or_none(args.get("disk_boot")),
                    "autoDelete": arg_to_bool_or_none(args.get("disk_auto_delete")),
                    "initializeParams": {
                        "sourceImage": args.get("source_image"),
                        "diskSizeGb": arg_to_number(args.get("disk_size_gb")),
                        "diskType": args.get("disk_type"),
                    },
                }
            ],
            "metadata": {"items": parse_metadata_items(metadata_items)} if metadata_items else None,
            "serviceAccounts": [{"email": service_account_email, "scopes": argToList(service_account_scopes)}]
            if service_account_email
            else None,
            "labels": parse_labels(labels) if labels else None,
            "deletionProtection": arg_to_bool_or_none(args.get("deletion_protection")),
        }
    )

    response = client.instances().insert(project=project_id, zone=zone, body=body).execute()  # pylint: disable=E1101

    hr = tableToMarkdown(
        f"VM instance {args.get('name')} is being created in project {project_id}",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-delete", permissions=["compute.instances.delete"])
def compute_instance_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes the specified Compute Engine VM instance.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'zone', and 'resource_name'.

    Returns:
        CommandResults: Result of the VM instance delete operation.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")

    response = (
        client.instances()  # pylint: disable=E1101
        .delete(project=project_id, zone=zone, instance=resource_name)
        .execute()
    )

    hr = tableToMarkdown(
        f"VM instance {resource_name} is being deleted in project {project_id}",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-reset", permissions=["compute.instances.reset"])
def compute_instance_reset(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Performs a hard reset on the specified Compute Engine VM instance.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'zone', and 'resource_name'.

    Returns:
        CommandResults: Result of the VM instance reset operation.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")

    response = (
        client.instances()  # pylint: disable=E1101
        .reset(project=project_id, zone=zone, instance=resource_name)
        .execute()
    )

    hr = tableToMarkdown(
        f"VM instance {resource_name} is being reset in project {project_id}",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-metadata-set", permissions=["compute.instances.setMetadata"])
def compute_instance_metadata_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Sets metadata for the specified Compute Engine VM instance.

    Note that GCP's setMetadata API replaces the instance metadata in full rather than merging,
    so any key absent from 'metadata_items' is removed from the instance.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'zone', 'resource_name', and
            'metadata_items'.

    Returns:
        CommandResults: Result of the VM instance set metadata operation.
    """
    metadata_items = args.get("metadata_items")
    if metadata_items is None:
        raise DemistoException(
            "The 'metadata_items' argument is required. The GCP setMetadata API replaces the instance "
            "metadata in full, so omitting it would delete all existing metadata, including keys such as "
            "ssh-keys and startup-script. Pass an empty value explicitly to clear all metadata."
        )

    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")

    body: dict[str, Any] = {}
    metadata_fingerprint = args.get("metadata_fingerprint")
    if not metadata_fingerprint:
        # GCP's setMetadata API requires the current metadata fingerprint for optimistic
        # locking. When the caller does not supply one, fetch it from the current instance.
        instance = (
            client.instances()  # pylint: disable=E1101
            .get(project=project_id, zone=zone, instance=resource_name)
            .execute()
        )
        metadata_fingerprint = instance.get("metadata", {}).get("fingerprint")
    if metadata_fingerprint:
        body["fingerprint"] = metadata_fingerprint
    if metadata_items:
        body["items"] = parse_metadata_items(metadata_items)

    demisto.debug(f"[GCP: compute_instance_metadata_set] Body for {resource_name}: {body}")

    response = (
        client.instances()  # pylint: disable=E1101
        .setMetadata(project=project_id, zone=zone, instance=resource_name, body=body)
        .execute()
    )

    hr = tableToMarkdown(
        f"VM instance {resource_name} metadata is being updated in project {project_id}",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-machine-type-set", permissions=["compute.instances.setMachineType"])
def compute_instance_machine_type_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Changes the machine type of a stopped Compute Engine VM instance.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id', 'zone', 'resource_name', and 'machine_type'.

    Returns:
        CommandResults: Result of the VM instance set machine type operation.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    resource_name = args.get("resource_name")
    machine_type = args.get("machine_type", "")

    # Accept either a bare machine type name (e.g. n1-standard-1) or a full/partial URL
    # (e.g. zones/zone/machineTypes/n1-standard-1), consistent with gcp-compute-instance-insert.
    if "/" not in machine_type:
        machine_type = f"zones/{zone}/machineTypes/{machine_type}"

    body = {"machineType": machine_type}

    response = (
        client.instances()  # pylint: disable=E1101
        .setMachineType(project=project_id, zone=zone, instance=resource_name, body=body)
        .execute()
    )

    hr = tableToMarkdown(
        f"VM instance {resource_name} machine type is being updated in project {project_id}",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instances-aggregated-list", permissions=["compute.instances.list"])
def compute_instances_aggregated_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves an aggregated list of Compute Engine VM instances across all zones in the project.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id'. Supports 'filter', 'order_by',
            'limit' (1-500, defaults to 50), and 'next_token'.

    Returns:
        CommandResults: outputs, readable outputs and raw response for XSOAR.
    """
    project_id = args.get("project_id")
    # A missing limit - or an explicit 0, which would request zero results - falls back to 50.
    limit = arg_to_number(args.get("limit")) or 50
    filter_expression = args.get("filter")
    order_by = args.get("order_by")
    next_token = args.get("next_token")
    validate_limit(limit)

    request_params: dict[str, Any] = {
        "project": project_id,
        "filter": filter_expression,
        "maxResults": limit,
        "orderBy": order_by,
        "pageToken": next_token,
    }
    remove_nulls_from_dictionary(request_params)
    demisto.debug(f"[GCP: compute_instances_aggregated_list] Request params: {request_params}")

    response = client.instances().aggregatedList(**request_params).execute()  # pylint: disable=E1101

    instances: list[dict[str, Any]] = []
    for scope_name, scope in response.get("items", {}).items():
        if "warning" in scope:
            demisto.debug(f"[GCP: compute_instances_aggregated_list] Skipping scope {scope_name}: {scope['warning']}")
            continue
        instances.extend(scope.get("instances") or [])

    demisto.debug(f"[GCP: compute_instances_aggregated_list] Instances returned: {len(instances)}")

    next_page_token = response.get("nextPageToken")
    metadata = (
        "Run the following command to retrieve the next batch of instances:\n"
        f"!gcp-compute-instances-aggregated-list project_id={project_id} next_token={next_page_token}"
        if next_page_token
        else None
    )

    readable_output = (
        tableToMarkdown(
            f"GCP Compute Instances in project {project_id}",
            instances,
            headers=["id", "name", "status", "machineType", "zone"],
            headerTransform=pascalToSpace,
            removeNull=True,
            metadata=metadata,
        )
        if instances
        else "No instances were found."
    )

    outputs = {
        "GCP.Compute.Instances(val.id && val.id == obj.id)": instances,
        # The token is always emitted, even when None, so that a token from a previous page is
        # overwritten in the context rather than lingering after the last page was reached.
        "GCP.Compute(true)": {"AggregatedInstancesNextToken": next_page_token},
    }

    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


# The command is currently unsupported.
# def admin_user_update(creds: Credentials, args: dict[str, Any]) -> CommandResults:
#     """
#     Updates user account fields in GSuite, such as names, org unit, or status.
#
#     Args:
#         creds (Credentials): GCP credentials with admin directory scopes.
#         args (dict[str, Any]): Must include 'user_key' and 'update_fields'.
#
#     Returns:
#         CommandResults: Result of the user update operation.
#     """
#     user_key = args.get("user_key")
#     update_fields = json.loads(args.get("update_fields", "{}"))
#
#     directory = GCPServices.ADMIN_DIRECTORY.build(creds)
#
#     try:
#         response = directory.users().update(userKey=user_key, body=update_fields).execute()  # pylint: disable=E1101
#         hr = f"GSuite user {user_key} was successfully updated."
#     except Exception as e:
#         raise DemistoException(f"Failed to update user: {str(e)}") from e
#
#     return CommandResults(readable_output=hr, outputs_prefix="GCP.GSuite.User", outputs=response)

# The command is currently unsupported.
# def admin_user_password_reset(creds: Credentials, args: dict[str, Any]) -> CommandResults:
#     """
#     Resets the password for a GSuite user account.
#
#     Args:
#         creds (Credentials): GCP credentials with admin directory security scope.
#         args (dict[str, Any]): Must include 'user_key' and 'new_password'.
#
#     Returns:
#         CommandResults: Result of the password reset operation.
#     """
#     user_key = args.get("user_key")
#     new_password = args.get("new_password")
#
#     directory = GCPServices.ADMIN_DIRECTORY.build(creds)
#
#     try:
#         # Create password update body
#         password_update = {"password": new_password}
#
#         response = directory.users().update(userKey=user_key, body=password_update).execute()  # pylint: disable=E1101
#         hr = f"Password for GSuite user {user_key} was successfully reset."
#     except Exception as e:
#         raise DemistoException(f"Failed to reset password: {str(e)}") from e
#
#     return CommandResults(readable_output=hr, outputs_prefix="GCP.GSuite.User.Password", outputs=response)

# The command is currently unsupported.
# def admin_user_signout(creds: Credentials, args: dict[str, Any]) -> CommandResults:
#     """
#     Invalidates all active sessions for a GSuite user, forcing them to sign in again.
#
#     Args:
#         creds (Credentials): GCP credentials with admin directory security scope.
#         args (dict[str, Any]): Must include 'user_key'.
#
#     Returns:
#         CommandResults: Result of the signout operation.
#     """
#     user_key = args.get("user_key")
#
#     directory = GCPServices.ADMIN_DIRECTORY.build(creds)
#
#     try:
#         directory.users().signOut(userKey=user_key).execute()  # pylint: disable=E1101
#         hr = f"All active sessions for GSuite user {user_key} were successfully signed out."
#     except Exception as e:
#         raise DemistoException(f"Failed to sign out user: {str(e)}") from e
#
#     return CommandResults(readable_output=hr)


@GCPIntegration.register("gcp-compute-instances-list", permissions=["compute.instances.list"])
def gcp_compute_instances_list_command(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the list of instances contained within the specified zone.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'resource_name'.

    Returns:
        CommandResults: outputs, readable outputs and raw response for XSOAR.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    limit = (arg_to_number(args.get("limit")) or 50) if args.get("limit", "50") != "0" else 0
    filters = args.get("filters")
    order_by = args.get("order_by")
    page_token = args.get("page_token")

    validate_limit(limit)

    response = (
        client.instances()
        .list(project=project_id, zone=zone, filter=filters, maxResults=limit, orderBy=order_by, pageToken=page_token)
        .execute()
    )

    next_page_token = response.get("nextPageToken", "")
    metadata = (
        "Run the following command to retrieve the next batch of instances:\n"
        f"!gcp-compute-instances-list project_id={project_id} zone={zone} page_token={next_page_token}"
        if next_page_token
        else None
    )
    if limit != 50:
        metadata = f"{metadata} {limit=}"

    if next_page_token:
        response["InstancesNextPageToken"] = response.pop("nextPageToken")

    if response.get("items"):
        response["Instances"] = response.pop("items")

    hr_data = []
    for instance in response.get("Instances", [{}]):
        d = {
            "id": instance.get("id"),
            "name": instance.get("name"),
            "kind": instance.get("kind"),
            "creationTimestamp": instance.get("creationTimestamp"),
            "description": instance.get("description"),
            "status": instance.get("status"),
            "machineType": instance.get("machineType"),
            "zone": instance.get("zone"),
        }
        hr_data.append(d)

    readable_output = tableToMarkdown(
        "GCP Instances",
        hr_data,
        headers=["id", "name", "kind", "creationTimestamp", "description", "status", "machineType", "zone"],
        headerTransform=pascalToSpace,
        removeNull=True,
        metadata=metadata,
    )

    outputs = {
        "GCP.Compute.Instances(val.id && val.id == obj.id)": response.get("Instances", []),
        "GCP.Compute(true)": {
            "InstancesNextPageToken": response.get("InstancesNextPageToken"),
            "InstancesSelfLink": response.get("selfLink"),
            "InstancesWarning": response.get("warning"),
        },
    }
    remove_empty_elements(outputs)
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-get", permissions=["compute.instances.get"])
def gcp_compute_instance_get_command(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Returns the specified Instance resource.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'resource_name'.

    Returns:
        CommandResults: outputs, readable outputs and raw response for XSOAR.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    instance = args.get("instance")

    response = client.instances().get(project=project_id, zone=zone, instance=instance).execute()

    hr_data = {
        "id": response.get("id"),
        "name": response.get("name"),
        "kind": response.get("kind"),
        "creationTimestamp": response.get("creationTimestamp"),
        "description": response.get("description"),
        "status": response.get("status"),
        "machineType": response.get("machineType"),
        "labels": response.get("labels"),
        "labelFingerprint": response.get("labelFingerprint"),
    }
    readable_output = tableToMarkdown(
        f"GCP Instance {instance} from zone {zone}",
        hr_data,
        headers=["id", "name", "kind", "creationTimestamp", "description", "status", "machineType", "labels", "labelFingerprint"],
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Instances",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-labels-set", permissions=["compute.instances.setLabels"])
def gcp_compute_instance_label_set_command(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Sets labels on an instance.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'resource_name'.

    Returns:
        CommandResults: outputs, readable outputs and raw response for XSOAR.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    instance = args.get("instance")
    label_fingerprint = args.get("label_fingerprint", "")
    add_labels = argToBoolean(args.get("add_labels", False))
    labels = parse_labels(args.get("labels", ""))
    demisto.debug(f"The parsed {labels=}")

    current_labels = {}
    if add_labels:
        instance_info = gcp_compute_instance_get_command(client, args).outputs
        if isinstance(instance_info, dict):
            current_labels = instance_info.get("labels", {})
            demisto.debug(f"Adding the new labels {labels=} to the current ones {current_labels}")

    body = {"labels": current_labels | labels, "labelFingerprint": label_fingerprint}

    response = client.instances().setLabels(project=project_id, zone=zone, instance=instance, body=body).execute()

    data_res = {
        "status": response.get("status"),
        "kind": response.get("kind"),
        "name": response.get("name"),
        "id": response.get("id"),
        "progress": response.get("progress"),
        "operationType": response.get("operationType"),
    }

    headers = ["id", "name", "kind", "status", "progress", "operationType"]

    readable_output = tableToMarkdown(f"GCP instance {instance} labels update", data_res, headers=headers, removeNull=True)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register(
    "gcp-bq-dataset-policy-remove",
    permissions=[
        "bigquery.datasets.update",
        "bigquery.datasets.get",
        "bigquery.datasets.getIamPolicy",
        "bigquery.datasets.setIamPolicy",
    ],
)
def bq_dataset_policy_remove_command(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Removes an email from the dataset access list.

    Args:
        client (Resource): BigQuery API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'project_id' and 'dataset_id'.

    Returns:
        CommandResults: Result of the dataset patch operation.
    """
    project_id = args.get("project_id")
    dataset_id = args.get("dataset_id")
    email = args.get("email", "")
    body: dict[str, Any] = {}

    # First, get the current dataset to retrieve the access list
    current_dataset = client.datasets().get(projectId=project_id, datasetId=dataset_id).execute()
    demisto.debug(f"[GCP] {current_dataset=}")
    current_dataset_access = current_dataset.get("access", [])

    # Filter out access entries matching the email
    # Access entries can have both 'userByEmail', and 'groupByEmail'
    new_access = [
        entry for entry in current_dataset_access if entry.get("userByEmail") != email and entry.get("groupByEmail") != email
    ]

    if len(new_access) == len(current_dataset_access):
        demisto.debug(f"[GCP] Email {email} not found in access list for dataset {dataset_id}")
        return CommandResults(
            readable_output=f"The provided email {email} wasn't found in access list of the dataset {dataset_id}."
        )
    else:
        body["access"] = new_access
        demisto.debug(f"[GCP] Removed an email from access list for dataset {dataset_id}, {new_access=}")

    demisto.debug(f"BigQuery dataset policy update body for {dataset_id} in project {project_id}: {body}")
    response = client.datasets().patch(projectId=project_id, datasetId=dataset_id, body=body).execute()

    hr = tableToMarkdown(
        f"BigQuery Dataset {dataset_id} Updated Successfully",
        response,
        headerTransform=pascalToSpace,
        removeNull=True,
        headers=["id", "datasetReference", "friendlyName", "description", "location", "lastModifiedTime"],
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.BigQuery.Datasets",
        outputs=response,
        outputs_key_field="id",
        raw_response=response,
    )


def _kms_resolve_version_name(kms_client, project_id: str, location: str, key_ring: str, crypto_key: str, version: str) -> str:
    """Resolves a CryptoKeyVersion resource name, falling back to the key's primary version.

    Mirrors the legacy behavior where the keyword ``default`` (or an omitted version) targets the
    CryptoKey's primary CryptoKeyVersion.

    Args:
        kms_client: The built Cloud KMS API client.
        project_id (str): The GCP project ID.
        location (str): The KMS location.
        key_ring (str): The KeyRing ID.
        crypto_key (str): The CryptoKey ID.
        version (str): The CryptoKeyVersion ID, or "default" to use the primary version.

    Returns:
        str: The resolved CryptoKeyVersion resource name.

    Raises:
        DemistoException: If the primary version is requested but the key has none.
    """
    key_name = f"projects/{project_id}/locations/{location}/keyRings/{key_ring}/cryptoKeys/{crypto_key}"
    if version and version != "default":
        return f"{key_name}/cryptoKeyVersions/{version}"

    # No explicit version: fall back to the CryptoKey's primary CryptoKeyVersion.
    key = kms_client.projects().locations().keyRings().cryptoKeys().get(name=key_name).execute()  # pylint: disable=E1101
    primary_name = key.get("primary", {}).get("name")
    if not primary_name:
        raise DemistoException(
            f"CryptoKey {key_name} has no primary CryptoKeyVersion. "
            "Provide the 'crypto_key_version' argument explicitly for this key."
        )
    return primary_name


def _kms_key_ring_to_context(key_ring: dict[str, Any], project_id: str, location: str) -> dict[str, Any]:
    """Enriches a KeyRing API response with the fields that identify it in the context.

    The API response is kept as-is and only the fields it does not carry are added to it, so the
    returned object unifies the raw resource with the integration's identifiers.

    Args:
        key_ring (dict[str, Any]): The KeyRing resource returned by the Cloud KMS API.
        project_id (str): The GCP project ID.
        location (str): The KMS location.

    Returns:
        dict[str, Any]: The enriched KeyRing context entry.
    """
    full_name = key_ring.get("name", "")
    context = key_ring | {
        "Name": full_name.rsplit("/", 1)[-1] if full_name else "",
        "ResourceName": full_name,
        "Project": project_id,
        "Location": location,
    }

    return remove_empty_elements(context)  # type: ignore[return-value]


def _kms_key_to_context(key: dict[str, Any], project_id: str, location: str, key_ring: str) -> dict[str, Any]:
    """Enriches a CryptoKey API response with the fields that identify it in the context.

    The API response is kept as-is and only the fields it does not carry are added to it, so the
    returned object unifies the raw resource with the integration's identifiers.

    Args:
        key (dict[str, Any]): The CryptoKey resource returned by the Cloud KMS API.
        project_id (str): The GCP project ID.
        location (str): The KMS location.
        key_ring (str): The KeyRing ID.

    Returns:
        dict[str, Any]: The enriched CryptoKey context entry.
    """
    full_name = key.get("name", "")
    context = key | {
        "Name": full_name.rsplit("/", 1)[-1] if full_name else "",
        "ResourceName": full_name,
        "Project": project_id,
        "Location": location,
        "KeyRing": key_ring,
    }

    return remove_empty_elements(context)  # type: ignore[return-value]


def _kms_parse_rotation_time(next_rotation_time: str | None) -> str | None:
    """Parses the next rotation time argument into the RFC 3339 format the API expects.

    Accepts both absolute timestamps and relative expressions such as "in 30 days".

    Args:
        next_rotation_time (str | None): The raw argument value.

    Returns:
        str | None: The parsed timestamp in RFC 3339 format, or None when no value was supplied.

    Raises:
        ValueError: If the supplied value cannot be parsed into a date.
    """
    if not next_rotation_time:
        return None

    parsed = arg_to_datetime(next_rotation_time, arg_name="next_rotation_time", required=True)
    if not parsed:
        raise ValueError(f"Could not parse the next_rotation_time value {next_rotation_time!r}.")

    # Cloud KMS expects an RFC 3339 UTC timestamp, e.g. 2024-01-15T12:34:56Z.
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _kms_read_entry_file(entry_id: str) -> bytes:
    """Reads the raw bytes of a war room file entry.

    Args:
        entry_id (str): The war room entry ID of the file to read.

    Returns:
        bytes: The raw content of the file.

    Raises:
        ValueError: If the entry ID cannot be resolved to a readable file.
    """
    try:
        file_info = demisto.getFilePath(entry_id)
        if not file_info or not file_info.get("path"):
            raise ValueError("no file path was resolved for the entry")
        with open(file_info["path"], "rb") as file_handle:
            return file_handle.read()
    except Exception as exception:
        raise ValueError(
            f"Failed to read the file of entry ID '{entry_id}': {exception}. "
            "Make sure the 'entry_id' argument points to a readable file uploaded to the War Room."
        ) from exception


def _kms_resolve_plaintext(plaintext: str | None, base64_plaintext: str | None, entry_id: str | None) -> bytes:
    """Resolves the plaintext to encrypt from the mutually exclusive input values.

    Args:
        plaintext (str | None): The raw plain text to encrypt.
        base64_plaintext (str | None): The base64-encoded plain text to encrypt.
        entry_id (str | None): The war room entry ID of the file to encrypt.

    Returns:
        bytes: The raw plaintext bytes to send to the API.

    Raises:
        DemistoException: If more than one plaintext input was provided.
        ValueError: If none of the supported plaintext inputs were provided.
    """
    if len([value for value in (plaintext, base64_plaintext, entry_id) if value]) > 1:
        raise DemistoException("Provide exactly one of 'plaintext', 'base64_plaintext' or 'entry_id'.")

    if plaintext:
        return plaintext.encode("utf-8")

    if base64_plaintext:
        return base64.b64decode(base64_plaintext)

    if entry_id:
        return _kms_read_entry_file(entry_id)

    raise ValueError("No object to encrypt. Provide one of 'plaintext', 'base64_plaintext' or 'entry_id'.")


def _kms_resolve_ciphertext(ciphertext: str | None, entry_id: str | None) -> bytes:
    """Resolves the ciphertext to decrypt from the mutually exclusive input values.

    Args:
        ciphertext (str | None): The base64-encoded cipher text to decrypt.
        entry_id (str | None): The war room entry ID of the file to decrypt. The file is
            expected to hold the raw encrypted bytes.

    Returns:
        bytes: The raw ciphertext bytes to send to the API.

    Raises:
        DemistoException: If more than one ciphertext input was provided.
        ValueError: If none of the supported ciphertext inputs were provided.
    """
    if len([value for value in (ciphertext, entry_id) if value]) > 1:
        raise DemistoException("Provide exactly one of 'ciphertext' or 'entry_id'.")

    if ciphertext:
        return base64.b64decode(ciphertext)

    if entry_id:
        # A ciphertext file holds the raw encrypted bytes (as written by, for example,
        # `gcloud kms encrypt --ciphertext-file`), so it must not be base64-decoded.
        return _kms_read_entry_file(entry_id)

    raise ValueError("No object to decrypt. Provide one of 'ciphertext' or 'entry_id'.")


def _kms_decode_plaintext(raw_plaintext: bytes) -> str | None:
    """Decodes decrypted bytes to text, detecting binary payloads.

    Args:
        raw_plaintext (bytes): The raw decrypted bytes returned by the API.

    Returns:
        str | None: The decoded text, or None when the payload is binary and therefore
            cannot be represented as text without corrupting it.
    """
    try:
        return raw_plaintext.decode("utf-8")
    except UnicodeDecodeError:
        demisto.debug("[GCP: KMS] Decrypted payload is not valid UTF-8; returning it as a file.")
        return None


def _kms_set_key_version_state(
    client: Resource,
    project_id: str,
    location: str,
    key_ring: str,
    crypto_key: str,
    crypto_key_version: str,
    state: str,
) -> CommandResults:
    """Sets the state of a CryptoKeyVersion (used by the enable and disable commands).

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        project_id (str): The GCP project ID.
        location (str): The KMS location.
        key_ring (str): The KeyRing ID.
        crypto_key (str): The CryptoKey ID.
        crypto_key_version (str): The CryptoKeyVersion ID, or "default" to use the primary version.
        state (str): The target state, either ENABLED or DISABLED.

    Returns:
        CommandResults: The updated CryptoKeyVersion.
    """
    version_name = _kms_resolve_version_name(client, project_id, location, key_ring, crypto_key, crypto_key_version)
    demisto.debug(f"[GCP: _kms_set_key_version_state] Setting {version_name} to {state}")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .keyRings()
        .cryptoKeys()
        .cryptoKeyVersions()
        .patch(name=version_name, updateMask="state", body={"state": state})
        .execute()
    )

    return CommandResults(
        readable_output=f"CryptoKeyVersion {version_name} state has been set to {response.get('state')}.",
        outputs_prefix="GCP.KMS.CryptoKeyVersions",
        outputs_key_field="name",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-kms-key-rings-list", permissions=["cloudkms.keyRings.list"])
def kms_key_rings_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Lists the KeyRings available in a location, or across every location.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, all_locations,
            limit and page_token.

    Returns:
        CommandResults: The KeyRings found.
    """
    project_id = args.get("project_id", "")
    page_token = args.get("page_token")
    limit = arg_to_number(args.get("limit")) or 50
    validate_limit(limit)

    all_locations = argToBoolean(args.get("all_locations", False))
    locations = KMS_ALL_LOCATIONS if all_locations else [args.get("location", "global")]

    key_rings: list[dict[str, Any]] = []
    next_page_token = None
    truncated = False

    for location in locations:
        request_params = {
            "parent": f"projects/{project_id}/locations/{location}",
            "pageSize": limit,
            # A page token is bound to the location that issued it, so it is only
            # forwarded for a single-location request.
            "pageToken": None if all_locations else page_token,
        }
        remove_nulls_from_dictionary(request_params)
        demisto.debug(f"[GCP: kms_key_rings_list] Request params: {request_params}")
        response = client.projects().locations().keyRings().list(**request_params).execute()  # pylint: disable=E1101
        key_rings.extend(_kms_key_ring_to_context(key_ring, project_id, location) for key_ring in response.get("keyRings", []))
        if all_locations:
            # Each location is capped at `limit` and its page token cannot be forwarded
            # across the sweep, so record that results were omitted.
            truncated = truncated or bool(response.get("nextPageToken"))
        else:
            next_page_token = response.get("nextPageToken")

    demisto.debug(f"[GCP: kms_key_rings_list] KeyRings returned: {len(key_rings)}, truncated: {truncated}")

    if not key_rings:
        return CommandResults(readable_output="No KMS key rings found.")

    # In all-locations mode a single page token cannot represent the combined position,
    # so surface truncation and point the user at the single-location form, which pages properly.
    metadata = (
        f"Some results were omitted because at least one location returned more than {limit} key rings. "
        "Increase 'limit', or run the command with a specific 'location' to page through it."
        if truncated
        else ""
    )
    hr = tableToMarkdown(
        "GCP KMS Key Rings",
        key_rings,
        headers=["Name", "Location", "createTime"],
        removeNull=True,
        headerTransform=pascalToSpace,
        metadata=metadata,
    )

    outputs = {
        "GCP.KMS.KeyRings(val.ResourceName && val.ResourceName == obj.ResourceName)": key_rings,
        "GCP.KMS(true)": {"KeyRingsNextToken": next_page_token},
    }

    return CommandResults(readable_output=hr, outputs=remove_empty_elements(outputs), raw_response=key_rings)


@GCPIntegration.register("gcp-kms-keys-list", permissions=["cloudkms.cryptoKeys.list"])
def kms_keys_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Lists the CryptoKeys of a single KeyRing.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring and key_state.

    Returns:
        CommandResults: The CryptoKeys found.
    """
    project_id = args.get("project_id", "")
    location = args.get("location", "global")
    key_ring = args.get("key_ring", "")
    limit = arg_to_number(args.get("limit")) or 50
    validate_limit(limit)

    # The KMS list filter uses dot syntax on the CryptoKey's primary version, so a
    # key state is filtered as `primary.state=<STATE>`. See
    # https://docs.cloud.google.com/kms/docs/sorting-and-filtering.
    key_state = args.get("key_state")
    request_params = {
        "parent": f"projects/{project_id}/locations/{location}/keyRings/{key_ring}",
        "pageSize": limit,
        "filter": f"primary.state={key_state}" if key_state else None,
        "pageToken": args.get("page_token"),
    }
    remove_nulls_from_dictionary(request_params)
    demisto.debug(f"[GCP: kms_keys_list] Request params: {request_params}")

    response = (
        client.projects().locations().keyRings().cryptoKeys().list(**request_params).execute()  # pylint: disable=E1101
    )

    keys = [_kms_key_to_context(key, project_id, location, key_ring) for key in response.get("cryptoKeys", [])]
    demisto.debug(f"[GCP: kms_keys_list] CryptoKeys returned: {len(keys)}")

    if not keys:
        return CommandResults(readable_output="No KMS crypto keys found.")

    hr = tableToMarkdown("GCP KMS Crypto Keys", keys, headers=KMS_KEY_TABLE, removeNull=True, headerTransform=pascalToSpace)

    outputs = {
        "GCP.KMS.CryptoKeys(val.ResourceName && val.ResourceName == obj.ResourceName)": keys,
        "GCP.KMS(true)": {"CryptoKeysNextToken": response.get("nextPageToken")},
    }

    return CommandResults(readable_output=hr, outputs=remove_empty_elements(outputs), raw_response=response)


@GCPIntegration.register("gcp-kms-keys-list-all", permissions=["cloudkms.keyRings.list", "cloudkms.cryptoKeys.list"])
def kms_keys_list_all(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Lists every CryptoKey across all KeyRings in a location, or across every location.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, all_locations,
            key_state and limit.

    Returns:
        CommandResults: The CryptoKeys found.
    """
    project_id = args.get("project_id", "")
    key_state = args.get("key_state")
    limit = arg_to_number(args.get("limit")) or 50
    validate_limit(limit)

    locations = KMS_ALL_LOCATIONS if argToBoolean(args.get("all_locations", False)) else [args.get("location", "global")]

    keys: list[dict[str, Any]] = []
    truncated = False

    for location in locations:
        key_rings_response = (
            client.projects()  # pylint: disable=E1101
            .locations()
            .keyRings()
            .list(parent=f"projects/{project_id}/locations/{location}", pageSize=limit)
            .execute()
        )
        truncated = truncated or bool(key_rings_response.get("nextPageToken"))

        for key_ring in key_rings_response.get("keyRings", []):
            key_ring_name = key_ring.get("name", "")
            key_ring_id = key_ring_name.rsplit("/", 1)[-1]
            request_params = {"parent": key_ring_name, "pageSize": limit, "filter": key_state}
            remove_nulls_from_dictionary(request_params)
            keys_response = (
                client.projects()  # pylint: disable=E1101
                .locations()
                .keyRings()
                .cryptoKeys()
                .list(**request_params)
                .execute()
            )
            truncated = truncated or bool(keys_response.get("nextPageToken"))
            keys.extend(
                _kms_key_to_context(key, project_id, location, key_ring_id) for key in keys_response.get("cryptoKeys", [])
            )

    demisto.debug(f"[GCP: kms_keys_list_all] CryptoKeys returned: {len(keys)}, truncated: {truncated}")

    if not keys:
        return CommandResults(readable_output="No KMS crypto keys found.")

    # This command aggregates across key rings (and optionally locations), so a single page
    # token cannot represent the combined position. Surface truncation instead, and point the
    # user at gcp-kms-keys-list, which paginates a single key ring properly.
    metadata = (
        "Some results were omitted because at least one key ring or location returned more than "
        f"{limit} results. Increase 'limit', or use gcp-kms-keys-list to page through a single key ring."
        if truncated
        else ""
    )
    hr = tableToMarkdown(
        "GCP KMS Crypto Keys",
        keys,
        headers=KMS_KEY_TABLE,
        removeNull=True,
        headerTransform=pascalToSpace,
        metadata=metadata,
    )

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.KMS.CryptoKeys",
        outputs_key_field="ResourceName",
        outputs=keys,
        raw_response=keys,
    )


@GCPIntegration.register("gcp-kms-key-get", permissions=["cloudkms.cryptoKeys.get"])
def kms_key_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Retrieves the metadata of a single CryptoKey.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring and crypto_key.

    Returns:
        CommandResults: The requested CryptoKey.
    """
    project_id = args.get("project_id", "")
    location = args.get("location", "global")
    key_ring = args.get("key_ring", "")
    crypto_key = args.get("crypto_key", "")

    key_name = f"projects/{project_id}/locations/{location}/keyRings/{key_ring}/cryptoKeys/{crypto_key}"
    demisto.debug(f"[GCP: kms_key_get] Fetching {key_name}")

    response = client.projects().locations().keyRings().cryptoKeys().get(name=key_name).execute()  # pylint: disable=E1101

    key_context = _kms_key_to_context(response, project_id, location, key_ring)
    hr = tableToMarkdown(
        f"GCP KMS Crypto Key: {crypto_key}", key_context, headers=KMS_KEY_TABLE, removeNull=True, headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.KMS.CryptoKeys",
        outputs_key_field="ResourceName",
        outputs=key_context,
        raw_response=response,
    )


@GCPIntegration.register("gcp-kms-key-create", permissions=["cloudkms.cryptoKeys.create"])
def kms_key_create(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Creates a new CryptoKey within a KeyRing.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring, crypto_key and purpose.

    Returns:
        CommandResults: The created CryptoKey.
    """
    project_id = args.get("project_id", "")
    location = args.get("location", "global")
    key_ring = args.get("key_ring", "")
    crypto_key = args.get("crypto_key", "")
    purpose = args.get("purpose", "ENCRYPT_DECRYPT")

    body = remove_empty_elements(
        {
            "purpose": purpose,
            "nextRotationTime": _kms_parse_rotation_time(args.get("next_rotation_time")),
            "rotationPeriod": args.get("rotation_period"),
            "labels": parse_labels(args.get("labels", "")) or None,
            "versionTemplate": {
                "algorithm": args.get("algorithm"),
                "protectionLevel": args.get("protection_level"),
            },
        }
    )

    request_params = {
        "parent": f"projects/{project_id}/locations/{location}/keyRings/{key_ring}",
        "cryptoKeyId": crypto_key,
        "body": body,
        "skipInitialVersionCreation": argToBoolean(args.get("skip_initial_version_creation", False)),
    }
    demisto.debug(f"[GCP: kms_key_create] Request params: {request_params}")

    response = (
        client.projects().locations().keyRings().cryptoKeys().create(**request_params).execute()  # pylint: disable=E1101
    )

    key_context = _kms_key_to_context(response, project_id, location, key_ring)
    hr = tableToMarkdown(
        f"GCP KMS Crypto Key {crypto_key} created successfully.",
        key_context,
        headers=KMS_KEY_TABLE,
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.KMS.CryptoKeys",
        outputs_key_field="ResourceName",
        outputs=key_context,
        raw_response=response,
    )


@GCPIntegration.register("gcp-kms-key-update", permissions=["cloudkms.cryptoKeys.update"])
def kms_key_update(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Updates the mutable fields of a CryptoKey.

    Only the fields supplied as arguments are sent, and the matching updateMask is derived from them.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring and crypto_key.

    Returns:
        CommandResults: The updated CryptoKey.

    Raises:
        DemistoException: If no updatable field was supplied.
    """
    project_id = args.get("project_id", "")
    location = args.get("location", "global")
    key_ring = args.get("key_ring", "")
    crypto_key = args.get("crypto_key", "")

    body: dict[str, Any] = remove_empty_elements(
        {
            "labels": parse_labels(args.get("labels", "")) or None,
            "nextRotationTime": _kms_parse_rotation_time(args.get("next_rotation_time")),
            "rotationPeriod": args.get("rotation_period"),
            "versionTemplate": {
                "algorithm": args.get("algorithm"),
                "protectionLevel": args.get("protection_level"),
            },
        }
    )

    update_mask: list[str] = []
    for field, value in body.items():
        if field == "versionTemplate":
            update_mask.extend(f"versionTemplate.{sub_field}" for sub_field in value)
        else:
            update_mask.append(field)

    if not update_mask:
        raise DemistoException(
            "No updatable field was provided. Supply at least one of 'labels', 'next_rotation_time', "
            "'rotation_period', 'algorithm' or 'protection_level'."
        )

    key_name = f"projects/{project_id}/locations/{location}/keyRings/{key_ring}/cryptoKeys/{crypto_key}"
    demisto.debug(f"[GCP: kms_key_update] Updating {key_name} with mask {update_mask}")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .keyRings()
        .cryptoKeys()
        .patch(name=key_name, updateMask=",".join(update_mask), body=body)
        .execute()
    )

    key_context = _kms_key_to_context(response, project_id, location, key_ring)
    hr = tableToMarkdown(
        f"GCP KMS Crypto Key {crypto_key} updated successfully.",
        key_context,
        headers=KMS_KEY_TABLE,
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.KMS.CryptoKeys",
        outputs_key_field="ResourceName",
        outputs=key_context,
        raw_response=response,
    )


@GCPIntegration.register(
    "gcp-kms-key-version-enable", permissions=["cloudkms.cryptoKeyVersions.update", "cloudkms.cryptoKeys.get"]
)
def kms_key_version_enable(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Enables a CryptoKeyVersion.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring and crypto_key.

    Returns:
        CommandResults: The enabled CryptoKeyVersion.
    """
    return _kms_set_key_version_state(
        client,
        args.get("project_id", ""),
        args.get("location", "global"),
        args.get("key_ring", ""),
        args.get("crypto_key", ""),
        args.get("crypto_key_version", "default"),
        "ENABLED",
    )


@GCPIntegration.register(
    "gcp-kms-key-version-disable", permissions=["cloudkms.cryptoKeyVersions.update", "cloudkms.cryptoKeys.get"]
)
def kms_key_version_disable(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Disables a CryptoKeyVersion.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring and crypto_key.

    Returns:
        CommandResults: The disabled CryptoKeyVersion.
    """
    return _kms_set_key_version_state(
        client,
        args.get("project_id", ""),
        args.get("location", "global"),
        args.get("key_ring", ""),
        args.get("crypto_key", ""),
        args.get("crypto_key_version", "default"),
        "DISABLED",
    )


@GCPIntegration.register(
    "gcp-kms-key-version-destroy", permissions=["cloudkms.cryptoKeyVersions.destroy", "cloudkms.cryptoKeys.get"]
)
def kms_key_version_destroy(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Schedules a CryptoKeyVersion for destruction.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring and crypto_key.

    Returns:
        CommandResults: The CryptoKeyVersion scheduled for destruction.
    """
    project_id = args.get("project_id", "")
    location = args.get("location", "global")
    key_ring = args.get("key_ring", "")
    crypto_key = args.get("crypto_key", "")
    crypto_key_version = args.get("crypto_key_version", "default")

    version_name = _kms_resolve_version_name(client, project_id, location, key_ring, crypto_key, crypto_key_version)
    demisto.debug(f"[GCP: kms_key_version_destroy] Destroying {version_name}")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .keyRings()
        .cryptoKeys()
        .cryptoKeyVersions()
        .destroy(name=version_name, body={})
        .execute()
    )

    return CommandResults(
        readable_output=(
            f"CryptoKeyVersion {version_name} state has been set to {response.get('state')}, it will be destroyed in 24h."
        ),
        outputs_prefix="GCP.KMS.CryptoKeyVersions",
        outputs_key_field="name",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register(
    "gcp-kms-key-version-restore", permissions=["cloudkms.cryptoKeyVersions.restore", "cloudkms.cryptoKeys.get"]
)
def kms_key_version_restore(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Restores a CryptoKeyVersion that is scheduled for destruction.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring and crypto_key.

    Returns:
        CommandResults: The restored CryptoKeyVersion.
    """
    project_id = args.get("project_id", "")
    location = args.get("location", "global")
    key_ring = args.get("key_ring", "")
    crypto_key = args.get("crypto_key", "")
    crypto_key_version = args.get("crypto_key_version", "default")

    version_name = _kms_resolve_version_name(client, project_id, location, key_ring, crypto_key, crypto_key_version)
    demisto.debug(f"[GCP: kms_key_version_restore] Restoring {version_name}")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .keyRings()
        .cryptoKeys()
        .cryptoKeyVersions()
        .restore(name=version_name, body={})
        .execute()
    )

    return CommandResults(
        readable_output=f"CryptoKeyVersion {version_name} state has been set to {response.get('state')}.",
        outputs_prefix="GCP.KMS.CryptoKeyVersions",
        outputs_key_field="name",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-kms-public-key-get", permissions=["cloudkms.cryptoKeyVersions.viewPublicKey"])
def kms_public_key_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Retrieves the public key of an asymmetric CryptoKeyVersion.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring, crypto_key
            and crypto_key_version.

    Returns:
        CommandResults: The public key in PEM format and its algorithm.
    """
    project_id = args.get("project_id", "")
    location = args.get("location", "global")
    key_ring = args.get("key_ring", "")
    crypto_key = args.get("crypto_key", "")
    crypto_key_version = args.get("crypto_key_version", "1")

    version_name = (
        f"projects/{project_id}/locations/{location}/keyRings/{key_ring}"
        f"/cryptoKeys/{crypto_key}/cryptoKeyVersions/{crypto_key_version}"
    )
    demisto.debug(f"[GCP: kms_public_key_get] Fetching public key of {version_name}")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .keyRings()
        .cryptoKeys()
        .cryptoKeyVersions()
        .getPublicKey(name=version_name)
        .execute()
    )

    response["CryptoKey"] = crypto_key
    response["CryptoKeyVersion"] = version_name

    return CommandResults(
        readable_output=f"The public key of CryptoKey {crypto_key} is:\n{response.get('pem')}",
        outputs_prefix="GCP.KMS.PublicKey",
        outputs_key_field="CryptoKeyVersion",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-kms-symmetric-encrypt", permissions=["cloudkms.cryptoKeyVersions.useToEncrypt"])
def kms_symmetric_encrypt(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Encrypts data using a symmetric CryptoKey.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring, crypto_key
            and one of plaintext / base64_plaintext / entry_id.

    Returns:
        CommandResults: The resulting base64-encoded ciphertext.
    """
    project_id = args.get("project_id", "")
    location = args.get("location", "global")
    key_ring = args.get("key_ring", "")
    crypto_key = args.get("crypto_key", "")

    plaintext = _kms_resolve_plaintext(args.get("plaintext"), args.get("base64_plaintext"), args.get("entry_id"))
    body = remove_empty_elements(
        {
            "plaintext": base64.b64encode(plaintext).decode(),
            "additionalAuthenticatedData": args.get("additional_authenticated_data"),
        }
    )

    key_name = f"projects/{project_id}/locations/{location}/keyRings/{key_ring}/cryptoKeys/{crypto_key}"
    demisto.debug(f"[GCP: kms_symmetric_encrypt] Encrypting with {key_name}")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .keyRings()
        .cryptoKeys()
        .encrypt(name=key_name, body=body)
        .execute()
    )

    ciphertext = response.get("ciphertext", "")
    response["CryptoKey"] = crypto_key
    response["ResourceName"] = key_name

    return CommandResults(
        readable_output=f"The text has been encrypted.\nCiphertext: {ciphertext}",
        outputs_prefix="GCP.KMS.SymmetricEncrypt",
        outputs_key_field="Ciphertext",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-kms-symmetric-decrypt", permissions=["cloudkms.cryptoKeyVersions.useToDecrypt"])
def kms_symmetric_decrypt(client: Resource, args: dict[str, Any]) -> CommandResults | list:
    """Decrypts data that was encrypted with a symmetric CryptoKey.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring, crypto_key
            and one of ciphertext / entry_id.

    Returns:
        CommandResults | list: The decrypted plaintext, or the command results together with a
            file entry when the decrypted payload is binary.
    """
    project_id = args.get("project_id", "")
    location = args.get("location", "global")
    key_ring = args.get("key_ring", "")
    crypto_key = args.get("crypto_key", "")

    ciphertext = _kms_resolve_ciphertext(args.get("ciphertext"), args.get("entry_id"))
    body = remove_empty_elements(
        {
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "additionalAuthenticatedData": args.get("additional_authenticated_data"),
        }
    )

    key_name = f"projects/{project_id}/locations/{location}/keyRings/{key_ring}/cryptoKeys/{crypto_key}"
    demisto.debug(f"[GCP: kms_symmetric_decrypt] Decrypting with {key_name}")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .keyRings()
        .cryptoKeys()
        .decrypt(name=key_name, body=body)
        .execute()
    )

    raw_plaintext = base64.b64decode(response.get("plaintext", ""))
    plaintext = _kms_decode_plaintext(raw_plaintext)
    decrypt_context = {
        "CryptoKey": crypto_key,
        "ResourceName": key_name,
        "Plaintext": plaintext,
        "FullResponse": response,
    }

    if plaintext is None:
        # The payload is binary, so it is returned as a file to keep the bytes intact.
        file_name = f"{crypto_key}_decrypted.bin"
        return [
            CommandResults(
                readable_output=f"The data has been decrypted and returned as the file {file_name}.",
                outputs_prefix="GCP.KMS.SymmetricDecrypt",
                outputs_key_field="ResourceName",
                outputs=remove_empty_elements(decrypt_context),
                raw_response=response,
            ),
            fileResult(file_name, raw_plaintext),
        ]

    return CommandResults(
        readable_output="The text has been decrypted.",
        outputs_prefix="GCP.KMS.SymmetricDecrypt",
        outputs_key_field="ResourceName",
        outputs=decrypt_context,
        raw_response=response,
    )


@GCPIntegration.register("gcp-kms-asymmetric-encrypt", permissions=["cloudkms.cryptoKeyVersions.viewPublicKey"])
def kms_asymmetric_encrypt(client: Resource, args: dict[str, Any]) -> CommandResults:
    """Encrypts data locally using the public key of an asymmetric CryptoKeyVersion.

    Cloud KMS does not expose a server-side asymmetric encrypt endpoint, so the public key is
    fetched and the RSA-OAEP encryption is performed locally, matching the legacy behavior.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring, crypto_key,
            crypto_key_version and one of plaintext / base64_plaintext / entry_id.

    Returns:
        CommandResults: The resulting base64-encoded ciphertext.

    Raises:
        ValueError: If the CryptoKeyVersion is not an asymmetric decrypt key.
    """
    project_id = args.get("project_id", "")
    location = args.get("location", "global")
    key_ring = args.get("key_ring", "")
    crypto_key = args.get("crypto_key", "")
    crypto_key_version = args.get("crypto_key_version", "1")

    plaintext = _kms_resolve_plaintext(args.get("plaintext"), args.get("base64_plaintext"), args.get("entry_id"))
    version_name = (
        f"projects/{project_id}/locations/{location}/keyRings/{key_ring}"
        f"/cryptoKeys/{crypto_key}/cryptoKeyVersions/{crypto_key_version}"
    )

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .keyRings()
        .cryptoKeys()
        .cryptoKeyVersions()
        .getPublicKey(name=version_name)
        .execute()
    )

    algorithm = response.get("algorithm", "")
    if "DECRYPT" not in algorithm:
        raise ValueError(f"{version_name} is not a valid asymmetric encryption CryptoKeyVersion. Its algorithm is {algorithm}.")

    public_key = serialization.load_pem_public_key(response.get("pem", "").encode("ascii"))
    hash_algorithm = hashes.SHA256() if "SHA256" in algorithm else hashes.SHA512()
    pad = padding.OAEP(mgf=padding.MGF1(algorithm=hash_algorithm), algorithm=hash_algorithm, label=None)
    ciphertext = base64.b64encode(public_key.encrypt(plaintext, pad)).decode()  # type: ignore[union-attr]

    response["CryptoKey"] = crypto_key
    response["CryptoKeyVersion"] = version_name
    response["Ciphertext"] = ciphertext

    return CommandResults(
        readable_output=f"The text has been encrypted.\nCiphertext: {ciphertext}",
        outputs_prefix="GCP.KMS.AsymmetricEncrypt",
        outputs_key_field="Ciphertext",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-kms-asymmetric-decrypt", permissions=["cloudkms.cryptoKeyVersions.useToDecrypt"])
def kms_asymmetric_decrypt(client: Resource, args: dict[str, Any]) -> CommandResults | list:
    """Decrypts data using an asymmetric CryptoKeyVersion.

    Args:
        client (Resource): Cloud KMS API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, location, key_ring, crypto_key,
            crypto_key_version and one of ciphertext / entry_id.

    Returns:
        CommandResults | list: The decrypted plaintext, or the command results together with a
            file entry when the decrypted payload is binary.
    """
    project_id = args.get("project_id", "")
    location = args.get("location", "global")
    key_ring = args.get("key_ring", "")
    crypto_key = args.get("crypto_key", "")
    crypto_key_version = args.get("crypto_key_version", "1")

    ciphertext = _kms_resolve_ciphertext(args.get("ciphertext"), args.get("entry_id"))
    version_name = (
        f"projects/{project_id}/locations/{location}/keyRings/{key_ring}"
        f"/cryptoKeys/{crypto_key}/cryptoKeyVersions/{crypto_key_version}"
    )
    demisto.debug(f"[GCP: kms_asymmetric_decrypt] Decrypting with {version_name}")

    response = (
        client.projects()  # pylint: disable=E1101
        .locations()
        .keyRings()
        .cryptoKeys()
        .cryptoKeyVersions()
        .asymmetricDecrypt(name=version_name, body={"ciphertext": base64.b64encode(ciphertext).decode()})
        .execute()
    )

    raw_plaintext = base64.b64decode(response.get("plaintext", ""))
    plaintext = _kms_decode_plaintext(raw_plaintext)
    response["CryptoKey"] = crypto_key
    response["CryptoKeyVersion"] = version_name
    response["Plaintext"] = plaintext

    if plaintext is None:
        # The payload is binary, so it is returned as a file to keep the bytes intact.
        file_name = f"{crypto_key}_decrypted.bin"
        return [
            CommandResults(
                readable_output=f"The data has been decrypted and returned as the file {file_name}.",
                outputs_prefix="GCP.KMS.AsymmetricDecrypt",
                outputs_key_field="CryptoKeyVersion",
                outputs=remove_empty_elements(response),
                raw_response=response,
            ),
            fileResult(file_name, raw_plaintext),
        ]

    return CommandResults(
        readable_output="The text has been decrypted.",
        outputs_prefix="GCP.KMS.AsymmetricDecrypt",
        outputs_key_field="CryptoKeyVersion",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-logging-log-entries-list", permissions=["logging.logEntries.list"])
def logging_log_entries_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists log entries from one or more parent resources (project/organization/billing account/folder).

    Args:
        client (Resource): Cloud Logging API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str, optional): The GCP project to read log entries from.
            - organization_names (str, optional): Comma-separated organization IDs to read log entries from.
            - billing_account_names (str, optional): Comma-separated billing account IDs to read log entries from.
            - folder_names (str, optional): Comma-separated folder IDs to read log entries from.
            - filter (str, optional): Advanced logs filter expression.
            - order_by (str, optional): "timestamp asc" or "timestamp desc".
            - limit (int, optional): The maximum number of entries to return (1-500).
            - next_token (str, optional): Token to retrieve the next page of results.

    Returns:
        CommandResults: The log entries under `GCP.Logging.LogEntries` and the continuation
        token under `GCP.Logging(true).LogEntriesNextToken`.

    Raises:
        DemistoException: If none of the parent resource arguments are provided.
    """
    resource_project = argToList(args.get("project_id"))
    resource_organizations = argToList(args.get("organization_names"))
    resource_billing_accounts = argToList(args.get("billing_account_names"))
    resource_folders = argToList(args.get("folder_names"))

    if not (resource_project or resource_organizations or resource_billing_accounts or resource_folders):
        raise DemistoException(
            "At least one of the following resources must be provided: "
            "project_id, organization_names, billing_account_names, or folder_names."
        )

    resource_names = [f"projects/{project}" for project in resource_project]
    resource_names += [f"organizations/{organization}" for organization in resource_organizations]
    resource_names += [f"billingAccounts/{billing_account}" for billing_account in resource_billing_accounts]
    resource_names += [f"folders/{folder}" for folder in resource_folders]

    limit = arg_to_number(args.get("limit")) or 50
    validate_limit(limit)

    request_body: dict[str, Any] = {
        "resourceNames": resource_names,
        "filter": args.get("filter"),
        "orderBy": args.get("order_by"),
        "pageSize": limit,
        "pageToken": args.get("next_token"),
    }
    remove_nulls_from_dictionary(request_body)

    response = client.entries().list(body=request_body).execute()  # pylint: disable=E1101
    entries = response.get("entries", [])
    next_token = response.get("nextPageToken")

    headers = ["timestamp", "logName", "insertId", "resource", "severity", "operation"]
    readable_output = tableToMarkdown(
        "GCP Logging Log Entries",
        entries,
        headers=headers,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    outputs: dict[str, Any] = {
        "GCP.Logging.LogEntries(val.insertId && val.insertId == obj.insertId)": entries,
        "GCP.Logging(true)": {"LogEntriesNextToken": next_token},
    }
    return CommandResults(
        outputs=outputs,
        readable_output=readable_output,
        raw_response=entries,
    )


def validate_limit(limit):
    """
    Validates that the provided limit argument is within the allowed range.

    Args:
        limit (int): The limit value to validate.

    Raises:
        DemistoException: If the limit is not set or is outside the allowed range (1-500 inclusive).
    """
    if limit is not None and (limit > 500 or limit < 1):
        raise DemistoException(
            f"The acceptable values of the argument limit are 1 to 500, inclusive. Currently the value is {limit}"
        )


@GCPIntegration.register("gcp-compute-network-get", permissions=["compute.networks.get"])
def gcp_compute_network_get_command(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Returns the specified network.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): _description_
    Returns:
        CommandResults: _description_
    """
    project = args.get("project_id")
    network = args.get("network")

    response = client.networks().get(project=project, network=network).execute()

    data_res = {
        "name": response.get("name"),
        "id": response.get("id"),
        "creationTimestamp": response.get("creationTimestamp"),
        "description": response.get("description"),
    }

    headers = ["id", "name", "creationTimestamp", "description"]

    readable_output = tableToMarkdown(
        f"GCP network {network}", data_res, headers=headers, removeNull=True, headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Networks",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-image-get", permissions=["compute.images.get"])
def gcp_compute_image_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Returns the specified image.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): _description_
    Returns:
        CommandResults: _description_
    """
    project = args.get("project_id")
    image = args.get("image")

    response = client.images().get(project=project, image=image).execute()

    data_res = {
        "id": response.get("id"),
        "name": response.get("name"),
        "creationTimestamp": response.get("creationTimestamp"),
        "description": response.get("description"),
    }
    headers = ["id", "name", "creationTimestamp", "description"]

    readable_output = tableToMarkdown(
        f"GCP image {image}", data_res, headers=headers, removeNull=True, headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Images",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-image-get-from-family", permissions=["compute.images.get"])
def gcp_compute_image_get_from_family(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Returns the latest image that is part of an image family and is not deprecated.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id' and 'family'.

    Returns:
        CommandResults: Object containing the image details under `GCP.Compute.Images`.
    """
    project_id = args.get("project_id")
    family = args.get("family")

    response = client.images().getFromFamily(project=project_id, family=family).execute()  # pylint: disable=E1101

    data_res = {
        "id": response.get("id"),
        "name": response.get("name"),
        "family": response.get("family"),
        "creationTimestamp": response.get("creationTimestamp"),
        "description": response.get("description"),
    }
    headers = ["id", "name", "family", "creationTimestamp", "description"]

    readable_output = tableToMarkdown(
        f"GCP image family {family}", data_res, headers=headers, removeNull=True, headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Images",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-images-list", permissions=["compute.images.list"])
def gcp_compute_images_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists all Compute Engine images in a specified GCP project.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - limit (int, optional): Maximum number of results to return (1-500).
            - next_token (str, optional): Token for pagination.
            - filter (str, optional): Expression for filtering listed images.
            - order_by (str, optional): Sorts list results by a certain order.

    Returns:
        CommandResults: Object containing a list of image details under `GCP.Compute.Images`
        and pagination token under `GCP.Compute.ImagesNextToken`.
    """
    project_id = args.get("project_id")
    limit = arg_to_number(args.get("limit")) or 50
    next_token = args.get("next_token")
    flt = args.get("filter")
    order_by = args.get("order_by")
    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project_id,
        "maxResults": limit,
        "pageToken": next_token,
        "filter": flt,
        "orderBy": order_by,
    }
    remove_nulls_from_dictionary(params)

    response = client.images().list(**params).execute()  # pylint: disable=E1101
    items = response.get("items", [])
    next_page_token = response.get("nextPageToken")
    headers = ["name", "id", "family", "status", "creationTimestamp"]
    readable_output = tableToMarkdown(
        "GCP Compute Images",
        items,
        headers=headers,
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    outputs = {
        "GCP.Compute.Images(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": {"ImagesNextToken": next_page_token},
    }
    return CommandResults(readable_output=readable_output, outputs=outputs, raw_response=response)


@GCPIntegration.register("gcp-compute-image-delete", permissions=["compute.images.delete"])
def gcp_compute_image_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes the specified image.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id' and 'image'.

    Returns:
        CommandResults: Object containing the human-readable status of the delete operation.
    """
    project_id = args.get("project_id")
    image = args.get("image")

    response = client.images().delete(project=project_id, image=image).execute()  # pylint: disable=E1101

    hr = tableToMarkdown(
        "Google Cloud Compute Image Delete Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-image-labels-set", permissions=["compute.images.setLabels"])
def gcp_compute_image_labels_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Sets the labels on an image.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'image', 'labels', and 'label_fingerprint'.

    Returns:
        CommandResults: Object containing the operation details of the setLabels request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    image = args.get("image")
    labels = parse_labels(args.get("labels", ""))
    label_fingerprint = args.get("label_fingerprint")
    demisto.debug(f"The parsed {labels=}")

    body = {"labels": labels, "labelFingerprint": label_fingerprint}

    response = client.images().setLabels(project=project_id, resource=image, body=body).execute()  # pylint: disable=E1101

    hr = tableToMarkdown(
        f"Google Cloud Compute Image {image} Labels Update Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-image-insert", permissions=["compute.images.create"])
def gcp_compute_image_insert(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Creates an image in the specified project using the data included in the request.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including 'project_id', 'name', and the various optional
            image source and encryption fields.

    Returns:
        CommandResults: Object containing the operation details of the insert request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    force_create = argToBoolean(args.get("force_create", False))
    name = args["name"]
    labels = args.get("labels")
    guest_os_features = argToList(args.get("guest_os_features"))

    body = remove_empty_elements(
        {
            "name": name.lower(),
            "description": args.get("description"),
            "sourceDisk": args.get("source_disk"),
            "sourceImage": args.get("source_image"),
            "sourceSnapshot": args.get("source_snapshot"),
            "family": args.get("family"),
            "archiveSizeBytes": arg_to_number(args.get("archive_size_bytes")),
            "diskSizeGb": arg_to_number(args.get("disk_size_gb")),
            "licenses": argToList(args.get("licenses")),
            "licenseCodes": argToList(args.get("license_codes")),
            "labels": parse_labels(labels) if labels else None,
            "labelFingerprint": args.get("label_fingerprint"),
            "guestOsFeatures": [{"type": feature} for feature in guest_os_features],
            "rawDisk": {
                "source": args.get("raw_disk_source"),
                "sha1Checksum": args.get("raw_disk_sha1_checksum"),
                "containerType": args.get("raw_disk_container_type"),
            },
            "deprecated": {
                "state": args.get("deprecated_state"),
                "replacement": args.get("deprecated_replacement"),
            },
            "imageEncryptionKey": {
                "rawKey": args.get("image_encryption_key_raw_key"),
                "kmsKeyName": args.get("image_encryption_key_kms_key_name"),
            },
            "sourceDiskEncryptionKey": {
                "rawKey": args.get("source_disk_encryption_key_raw_key"),
                "kmsKeyName": args.get("source_disk_encryption_key_kms_key_name"),
            },
            "sourceImageEncryptionKey": {
                "rawKey": args.get("source_image_encryption_key_raw_key"),
                "kmsKeyName": args.get("source_image_encryption_key_kms_key_name"),
            },
            "sourceSnapshotEncryptionKey": {
                "rawKey": args.get("source_snapshot_encryption_key_raw_key"),
                "kmsKeyName": args.get("source_snapshot_encryption_key_kms_key_name"),
            },
        }
    )

    demisto.debug(f"Image insert body keys for project {project_id}: {list(body.keys()) if isinstance(body, dict) else []}")
    response = (
        client.images()  # pylint: disable=E1101
        .insert(project=project_id, forceCreate=force_create, body=body)
        .execute()
    )

    hr = tableToMarkdown(
        "Google Cloud Compute Image Insert Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-region-get", permissions=["compute.regions.get"])
def gcp_compute_region_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Get a specified region resource.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): _description_
    Returns:
        CommandResults: _description_
    """
    project = args.get("project_id")
    region = args.get("region")

    response = client.regions().get(project=project, region=region).execute()

    data_res = {"id": response.get("id"), "name": response.get("name"), "status": response.get("status")}
    headers = ["id", "name", "status"]

    readable_output = tableToMarkdown(
        f"GCP region {region}", data_res, headers=headers, removeNull=True, headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Regions",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-regions-list", permissions=["compute.regions.list"])
def gcp_compute_regions_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the list of region resources available to the specified project.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - limit (int, optional): Maximum number of results to return (1-500). Defaults to 50.
            - filter (str, optional): Expression for filtering the listed resources.
            - order_by (str, optional): Sorts list results by a certain order.
            - next_token (str, optional): Token to retrieve the next page of results.

    Returns:
        CommandResults: Object containing the list of regions under `GCP.Compute.Regions`
        and the pagination token under `GCP.Compute.RegionsNextToken`.
    """
    project = args.get("project_id")
    limit = arg_to_number(args.get("limit")) or DEFAULT_LIST_LIMIT
    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project,
        "maxResults": limit,
        "filter": args.get("filter"),
        "orderBy": args.get("order_by"),
        "pageToken": args.get("next_token"),
    }
    remove_nulls_from_dictionary(params)
    demisto.debug(f"[GCP: gcp_compute_regions_list] Request params: {params}")

    response = client.regions().list(**params).execute()  # pylint: disable=E1101

    items = response.get("items", [])
    next_token = response.get("nextPageToken")
    if not items:
        return CommandResults(readable_output=f"No regions were found in project '{project}'.")

    headers = ["id", "name", "status", "creationTimestamp"]
    readable_output = tableToMarkdown(
        "GCP Compute Regions",
        items,
        headers=headers,
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    outputs: dict[str, Any] = {
        "GCP.Compute.Regions(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": {"RegionsNextToken": next_token} if next_token else None,
    }
    outputs = {context_path: value for context_path, value in outputs.items() if value}
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-group-get", permissions=["compute.instanceGroups.get"])
def gcp_compute_instance_group_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Returns the specified instance group.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): _description_
    Returns:
        CommandResults: _description_
    """
    project = args.get("project_id")
    instance_group = args.get("instance_group")
    zone = args.get("zone")

    response = client.instanceGroups().get(project=project, zone=zone, instanceGroup=instance_group).execute()

    data_res = {
        "id": response.get("id"),
        "name": response.get("name"),
        "zone": response.get("zone"),
        "network": response.get("network"),
    }
    headers = ["id", "name", "zone", "network"]

    readable_output = tableToMarkdown(
        f"GCP instanceGroups {instance_group}", data_res, headers=headers, removeNull=True, headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.InstanceGroups",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-groups-list", permissions=["compute.instanceGroups.list"])
def gcp_compute_instance_groups_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the list of instance groups that are located in the specified project and zone.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, zone, limit, filter, order_by and next_token.

    Returns:
        CommandResults: The instance groups located in the specified zone and, when the API returns one,
        the informational warning under `GCP.Compute.InstanceGroupsWarning`.
    """
    zone = extract_zone_name(args["zone"])
    limit = (arg_to_number(args.get("limit"))) or 50

    validate_limit(limit)

    request_params = remove_empty_elements(
        {
            "project": args.get("project_id"),
            "zone": zone,
            "filter": args.get("filter"),
            "maxResults": limit,
            "orderBy": args.get("order_by"),
            "pageToken": args.get("next_token"),
        }
    )
    demisto.debug(f"[GCP: gcp_compute_instance_groups_list] Request params: {request_params}")

    response = (
        client.instanceGroups()  # pylint: disable=E1101
        .list(**request_params)
        .execute()
    )

    next_page_token = response.get("nextPageToken")
    instance_groups = response.get("items", [])
    warning = response.get("warning")
    demisto.debug(
        f"[GCP: gcp_compute_instance_groups_list] Instance groups in zone {zone}: {len(instance_groups)}, "
        f"{bool(next_page_token)=}, {warning.get('code') if warning else None=}"
    )

    readable_output = tableToMarkdown(
        f"GCP Instance Groups in zone {zone}",
        instance_groups,
        headers=["id", "name", "zone", "network", "size"],
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    compute_outputs: dict[str, Any] = {
        "InstanceGroupsNextToken": next_page_token,
        "InstanceGroupsSelfLink": response.get("selfLink"),
    }
    if warning:
        compute_outputs["InstanceGroupsWarning"] = warning

    outputs = {
        "GCP.Compute.InstanceGroups(val.id && val.id == obj.id)": instance_groups,
        "GCP.Compute(true)": compute_outputs,
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-groups-aggregated-list", permissions=["compute.instanceGroups.list"])
def gcp_compute_instance_groups_aggregated_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the list of instance groups in the specified project across all zones.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, limit, filter, order_by and next_token.

    Returns:
        CommandResults: The instance groups aggregated by zone and, when the API returns one,
        the informational warning under `GCP.Compute.AggregatedInstanceGroupsWarning`.
    """
    limit = (arg_to_number(args.get("limit"))) or 50

    validate_limit(limit)

    request_params = remove_empty_elements(
        {
            "project": args.get("project_id"),
            "filter": args.get("filter"),
            "maxResults": limit,
            "orderBy": args.get("order_by"),
            "pageToken": args.get("next_token"),
        }
    )
    demisto.debug(f"[GCP: gcp_compute_instance_groups_aggregated_list] Request params: {request_params}")

    response = (
        client.instanceGroups()  # pylint: disable=E1101
        .aggregatedList(**request_params)
        .execute()
    )

    instance_groups = collect_aggregated_items(response, "instanceGroups")

    next_page_token = response.get("nextPageToken")
    warning = response.get("warning")
    demisto.debug(
        f"[GCP: gcp_compute_instance_groups_aggregated_list] Instance groups: {len(instance_groups)}, "
        f"{bool(next_page_token)=}, {warning.get('code') if warning else None=}"
    )

    readable_output = tableToMarkdown(
        "GCP Instance Groups",
        instance_groups,
        headers=["id", "name", "zone", "network", "size"],
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    compute_outputs: dict[str, Any] = {
        "AggregatedInstanceGroupsNextToken": next_page_token,
        "AggregatedInstanceGroupsSelfLink": response.get("selfLink"),
    }
    if warning:
        compute_outputs["AggregatedInstanceGroupsWarning"] = warning

    outputs = {
        "GCP.Compute.InstanceGroups(val.id && val.id == obj.id)": instance_groups,
        "GCP.Compute(true)": compute_outputs,
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-group-instances-list", permissions=["compute.instanceGroups.list"])
def gcp_compute_instance_group_instances_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists the instances in the specified instance group.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, zone, instance_group, instance_state, limit,
            filter, order_by and next_token.

    Returns:
        CommandResults: The instances that belong to the specified instance group.
    """
    zone = extract_zone_name(args["zone"])
    instance_group = args["instance_group"]
    limit = (arg_to_number(args.get("limit"))) or 50

    validate_limit(limit)

    body = remove_empty_elements({"instanceState": args.get("instance_state")})
    request_params = remove_empty_elements(
        {
            "project": args.get("project_id"),
            "zone": zone,
            "instanceGroup": instance_group,
            "filter": args.get("filter"),
            "maxResults": limit,
            "orderBy": args.get("order_by"),
            "pageToken": args.get("next_token"),
        }
    )
    demisto.debug(f"[GCP: gcp_compute_instance_group_instances_list] Request params: {request_params}, body: {body}")

    response = (
        client.instanceGroups()  # pylint: disable=E1101
        .listInstances(**request_params, body=body)
        .execute()
    )

    instances = response.get("items", [])
    next_page_token = response.get("nextPageToken")

    readable_output = tableToMarkdown(
        f"GCP Instance Group {instance_group} Instances",
        instances,
        headers=["instance", "status"],
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    outputs = {
        "GCP.Compute.InstanceGroups(val.id && val.id == obj.id)": {
            "id": instance_group,
            "Instances": _merge_context_items(
                "GCP.Compute.InstanceGroups",
                instances,
                id_key="instance",
                items_key="Instances",
                parent_id_key="id",
                parent_id_value=instance_group,
            ),
        },
        "GCP.Compute.InstanceGroups(true)": {"InstanceGroupsInstancesNextToken": next_page_token},
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-group-insert", permissions=["compute.instanceGroups.create"])
def gcp_compute_instance_group_insert(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Creates an instance group in the specified project and zone.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, zone, name, description, named_ports and network.

    Returns:
        CommandResults: The operation started for creating the instance group.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args["zone"])
    name = args["name"]

    named_ports = args.get("named_ports")
    body = remove_empty_elements(
        {
            "name": name.lower(),
            "description": args.get("description"),
            "namedPorts": parse_named_ports(named_ports) if named_ports else None,
            "network": args.get("network"),
        }
    )
    demisto.debug(f"Instance group insert body for project {project_id} in zone {zone}: {body}")

    response = (
        client.instanceGroups()  # pylint: disable=E1101
        .insert(project=project_id, zone=zone, body=body)
        .execute()
    )

    readable_output = tableToMarkdown(
        f"GCP Instance Group {name} Insert Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-group-delete", permissions=["compute.instanceGroups.delete"])
def gcp_compute_instance_group_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes the specified instance group. The instances in the group are not deleted.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, zone and instance_group.

    Returns:
        CommandResults: The operation started for deleting the instance group.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args["zone"])
    instance_group = args["instance_group"]
    demisto.debug(f"Deleting instance group {instance_group} in project {project_id} and zone {zone}")

    response = (
        client.instanceGroups()  # pylint: disable=E1101
        .delete(project=project_id, zone=zone, instanceGroup=instance_group)
        .execute()
    )

    readable_output = tableToMarkdown(
        f"GCP Instance Group {instance_group} Delete Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-group-instances-add", permissions=["compute.instanceGroups.update"])
def gcp_compute_instance_group_instances_add(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Adds a list of instances to the specified instance group.
    All of the instances in the instance group must be in the same network or subnetwork.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, zone, instance_group and instances.

    Returns:
        CommandResults: The operation started for adding the instances to the instance group.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args["zone"])
    instance_group = args["instance_group"]
    instances = argToList(args["instances"])

    body = {"instances": [{"instance": instance} for instance in instances]}
    demisto.debug(f"Instance group {instance_group} add instances body: {body}")

    response = (
        client.instanceGroups()  # pylint: disable=E1101
        .addInstances(project=project_id, zone=zone, instanceGroup=instance_group, body=body)
        .execute()
    )

    readable_output = tableToMarkdown(
        f"GCP Instance Group {instance_group} Add Instances Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-group-instances-remove", permissions=["compute.instanceGroups.update"])
def gcp_compute_instance_group_instances_remove(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Removes one or more instances from the specified instance group, but does not delete those instances.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, zone, instance_group and instances.

    Returns:
        CommandResults: The operation started for removing the instances from the instance group.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args["zone"])
    instance_group = args["instance_group"]
    instances = argToList(args["instances"])

    body = {"instances": [{"instance": instance} for instance in instances]}
    demisto.debug(f"Instance group {instance_group} remove instances body: {body}")

    response = (
        client.instanceGroups()  # pylint: disable=E1101
        .removeInstances(project=project_id, zone=zone, instanceGroup=instance_group, body=body)
        .execute()
    )

    readable_output = tableToMarkdown(
        f"GCP Instance Group {instance_group} Remove Instances Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-instance-group-named-ports-set", permissions=["compute.instanceGroups.update"])
def gcp_compute_instance_group_named_ports_set(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Sets the named ports for the specified instance group.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, zone, instance_group, named_ports and fingerprint.

    Returns:
        CommandResults: The operation started for setting the named ports on the instance group.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args["zone"])
    instance_group = args["instance_group"]
    named_ports = args["named_ports"]

    body = remove_empty_elements(
        {
            "namedPorts": parse_named_ports(named_ports),
            "fingerprint": args.get("fingerprint"),
        }
    )
    demisto.debug(f"Instance group {instance_group} set named ports body: {body}")

    response = (
        client.instanceGroups()  # pylint: disable=E1101
        .setNamedPorts(project=project_id, zone=zone, instanceGroup=instance_group, body=body)
        .execute()
    )

    readable_output = tableToMarkdown(
        f"GCP Instance Group {instance_group} Set Named Ports Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-zone-get", permissions=["compute.zones.get"])
def gcp_compute_zone_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Get a specified zone resource.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): _description_
    Returns:
        CommandResults: _description_
    """
    project = args.get("project_id")
    zone = args.get("zone")
    response = client.zones().get(project=project, zone=zone).execute()
    data_res = {
        "status": response.get("status"),
        "name": response.get("name"),
        "id": response.get("id"),
    }

    headers = ["id", "name", "status"]

    readable_output = tableToMarkdown(
        f"GCP zone {zone}", data_res, headers=headers, removeNull=True, headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Zones",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


def _validate_polling_args(args: dict[str, Any]) -> None:
    """
    Validates the polling arguments of the Compute Engine operation wait commands.

    Args:
        args (dict[str, Any]): The command arguments, optionally including 'interval_in_seconds' and 'polling_timeout'.

    Raises:
        DemistoException: If 'interval_in_seconds' or 'polling_timeout' is not a positive number.
    """
    interval = arg_to_number(args.get("interval_in_seconds")) or DEFAULT_INTERVAL_IN_SECONDS
    timeout = arg_to_number(args.get("polling_timeout")) or DEFAULT_TIMEOUT_POLLING_COMMAND

    if interval <= 0:
        raise DemistoException(f"The interval_in_seconds argument must be a positive number. Currently the value is {interval}")
    if timeout <= 0:
        raise DemistoException(f"The polling_timeout argument must be a positive number. Currently the value is {timeout}")


def _compute_operation_poll_result(
    operations_resource: Any,
    request_kwargs: dict[str, Any],
    command_name: str,
    outputs_prefix: str,
) -> PollResult:
    """
    Retrieves a Compute Engine long-running operation and keeps polling while it is not done.

    As long as the operation has not reached the ``DONE`` status, the returned PollResult instructs the
    ``polling_function`` decorator to schedule another run of the command.

    Args:
        operations_resource (Any): The Compute Engine operations resource to query
            (``zoneOperations()``, ``regionOperations()`` or ``globalOperations()``).
        request_kwargs (dict[str, Any]): The scope keyword arguments of the ``get`` request,
            including the ``operation`` name.
        command_name (str): The command name, used for debug logging.
        outputs_prefix (str): The context output prefix of the returned operation.

    Returns:
        PollResult: The completed operation, or an indication to poll again.

    Raises:
        DemistoException: If the operation completed with an error.
    """
    operation_name = request_kwargs["operation"]
    response = operations_resource.get(**request_kwargs).execute()
    status = response.get("status")
    demisto.debug(f"[GCP] {command_name}: operation {operation_name} status is {status}")

    if status != OPERATION_DONE_STATUS:
        return PollResult(
            response=None,
            continue_to_poll=True,
            partial_result=CommandResults(
                readable_output=f"Waiting for operation {operation_name} to complete. Current status: {status}."
            ),
        )

    if error := response.get("error"):
        raise DemistoException(f"Operation {operation_name} completed with an error: {error}")

    readable_output = tableToMarkdown(
        f"Operation {operation_name} completed successfully",
        response,
        headers=OPERATION_WAIT_TABLE,
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    return PollResult(
        response=CommandResults(
            readable_output=readable_output,
            outputs_prefix=outputs_prefix,
            outputs_key_field="id",
            outputs=response,
            raw_response=response,
        ),
        continue_to_poll=False,
    )


@GCPIntegration.register("gcp-compute-zone-operation-wait", polling=True, permissions=["compute.zoneOperations.get"])
@polling_function(
    name="gcp-compute-zone-operation-wait",
    interval=arg_to_number(demisto.args().get("interval_in_seconds")) or DEFAULT_INTERVAL_IN_SECONDS,
    timeout=arg_to_number(demisto.args().get("polling_timeout")) or DEFAULT_TIMEOUT_POLLING_COMMAND,
    requires_polling_arg=False,
)
def gcp_compute_zone_operation_wait(args: dict[str, Any], client: Resource) -> PollResult:
    """
    Waits for a zonal Compute Engine operation to reach the DONE status.

    Args:
        args (dict[str, Any]): Must include 'project_id', 'zone' and 'operation_name', and optionally
            'interval_in_seconds' and 'polling_timeout'.
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.

    Returns:
        PollResult: The completed operation, or an indication to poll again.
    """
    _validate_polling_args(args)

    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    operation_name = args.get("operation_name")

    return _compute_operation_poll_result(
        operations_resource=client.zoneOperations(),  # pylint: disable=E1101
        request_kwargs={"project": project_id, "zone": zone, "operation": operation_name},
        command_name="gcp-compute-zone-operation-wait",
        outputs_prefix="GCP.Compute.Operations",
    )


@GCPIntegration.register("gcp-compute-region-operation-wait", polling=True, permissions=["compute.regionOperations.get"])
@polling_function(
    name="gcp-compute-region-operation-wait",
    interval=arg_to_number(demisto.args().get("interval_in_seconds")) or DEFAULT_INTERVAL_IN_SECONDS,
    timeout=arg_to_number(demisto.args().get("polling_timeout")) or DEFAULT_TIMEOUT_POLLING_COMMAND,
    requires_polling_arg=False,
)
def gcp_compute_region_operation_wait(args: dict[str, Any], client: Resource) -> PollResult:
    """
    Waits for a regional Compute Engine operation to reach the DONE status.

    Args:
        args (dict[str, Any]): Must include 'project_id', 'region' and 'operation_name', and optionally
            'interval_in_seconds' and 'polling_timeout'.
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.

    Returns:
        PollResult: The completed operation, or an indication to poll again.
    """
    _validate_polling_args(args)

    project_id = args.get("project_id")
    region = extract_region_name(args.get("region"))
    operation_name = args.get("operation_name")

    return _compute_operation_poll_result(
        operations_resource=client.regionOperations(),  # pylint: disable=E1101
        request_kwargs={"project": project_id, "region": region, "operation": operation_name},
        command_name="gcp-compute-region-operation-wait",
        outputs_prefix="GCP.Compute.Operations",
    )


@GCPIntegration.register("gcp-compute-global-operation-wait", polling=True, permissions=["compute.globalOperations.get"])
@polling_function(
    name="gcp-compute-global-operation-wait",
    interval=arg_to_number(demisto.args().get("interval_in_seconds")) or DEFAULT_INTERVAL_IN_SECONDS,
    timeout=arg_to_number(demisto.args().get("polling_timeout")) or DEFAULT_TIMEOUT_POLLING_COMMAND,
    requires_polling_arg=False,
)
def gcp_compute_global_operation_wait(args: dict[str, Any], client: Resource) -> PollResult:
    """
    Waits for a global Compute Engine operation to reach the DONE status.

    Args:
        args (dict[str, Any]): Must include 'project_id' and 'operation_name', and optionally
            'interval_in_seconds' and 'polling_timeout'.
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.

    Returns:
        PollResult: The completed operation, or an indication to poll again.
    """
    _validate_polling_args(args)

    project_id = args.get("project_id")
    operation_name = args.get("operation_name")

    return _compute_operation_poll_result(
        operations_resource=client.globalOperations(),  # pylint: disable=E1101
        request_kwargs={"project": project_id, "operation": operation_name},
        command_name="gcp-compute-global-operation-wait",
        outputs_prefix="GCP.Compute.Operations",
    )


@GCPIntegration.register("gcp-compute-zones-list", permissions=["compute.zones.list"])
def gcp_compute_zones_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the list of zone resources available to the specified project.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - limit (int, optional): Maximum number of results to return (1-500). Defaults to 50.
            - filter (str, optional): Expression for filtering the listed resources.
            - order_by (str, optional): Sorts list results by a certain order.
            - next_token (str, optional): Token to retrieve the next page of results.

    Returns:
        CommandResults: Object containing the list of zones under `GCP.Compute.Zones`
        and the pagination token under `GCP.Compute.ZonesNextToken`.
    """
    project = args.get("project_id")
    limit = arg_to_number(args.get("limit")) or DEFAULT_LIST_LIMIT
    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project,
        "maxResults": limit,
        "filter": args.get("filter"),
        "orderBy": args.get("order_by"),
        "pageToken": args.get("next_token"),
    }
    remove_nulls_from_dictionary(params)
    demisto.debug(f"[GCP: gcp_compute_zones_list] Request params: {params}")

    response = client.zones().list(**params).execute()  # pylint: disable=E1101

    items = response.get("items", [])
    next_token = response.get("nextPageToken")
    if not items:
        return CommandResults(readable_output=f"No zones were found in project '{project}'.")

    headers = ["id", "name", "status", "region", "creationTimestamp"]
    readable_output = tableToMarkdown(
        "GCP Compute Zones",
        items,
        headers=headers,
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    outputs: dict[str, Any] = {
        "GCP.Compute.Zones(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": {"ZonesNextToken": next_token} if next_token else None,
    }
    outputs = {context_path: value for context_path, value in outputs.items() if value}
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-network-insert", permissions=["compute.networks.create"])
def gcp_compute_network_insert(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Creates a subnet-mode network in the specified project using the data provided.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Arguments including:
            - name: Name of the network
            - description: Optional description
            - auto_create_sub_networks: "true"/"false" (optional, defaults to True)
            - routing_config_routing_mode: "REGIONAL" or "GLOBAL" (optional)
            - project_id: GCP project ID
    Returns:
        CommandResults: The result of the network creation operation.
    """
    config = {}

    # Name (required)
    if args.get("name"):
        config["name"] = args.get("name", "")
    else:
        raise ValueError("The 'name' argument is required to create a network.")

    # Description (optional)
    if args.get("description"):
        config["description"] = args.get("description")

    # Auto-create subnets (default to True)
    auto_create_sub_networks = argToBoolean(args.get("auto_create_sub_networks", True))
    if auto_create_sub_networks is not None:
        config["autoCreateSubnetworks"] = auto_create_sub_networks
    else:
        config["autoCreateSubnetworks"] = True  # default to subnet-mode network

    # Optional routing config
    if args.get("routing_config_routing_mode"):
        config["routingConfig"] = {"routingMode": args["routing_config_routing_mode"]}

    # Project ID
    project = args.get("project_id")
    # Build the compute service

    # Execute the insert network request
    response = client.networks().insert(project=project, body=config).execute()

    # Prepare output
    data_res = {
        "status": response.get("status"),
        "kind": response.get("kind"),
        "name": response.get("name"),
        "id": response.get("id"),
        "progress": response.get("progress"),
        "operationType": response.get("operationType"),
    }

    headers = ["status", "kind", "id", "progress", "operationType", "name"]
    readable_output = tableToMarkdown(
        "Google Cloud Compute Network Insert", data_res, headers=headers, removeNull=True, headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-network-peering-add", permissions=["compute.networks.addPeering"])
def gcp_compute_network_peering_add(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Adds a peering to the specified network.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Arguments including 'network' and the peering configuration.
    Returns:
        CommandResults: The result of the add peering operation.
    """
    project = args.get("project_id")
    network = args.get("network")

    config = remove_empty_elements(
        {
            "networkPeering": {
                "name": args.get("name"),
                "network": args.get("peer_network"),
                "exchangeSubnetRoutes": arg_to_bool_or_none(args.get("exchange_subnet_routes")),
            }
        }
    )

    demisto.debug(f"[GCP] Add peering config for network {network} in project {project}: {config}")
    response = client.networks().addPeering(project=project, network=network, body=config).execute()  # pylint: disable=E1101

    readable_output = tableToMarkdown(
        "Google Cloud Compute Operations", response, headers=OPERATION_TABLE, removeNull=True, headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-network-delete", permissions=["compute.networks.delete"])
def gcp_compute_network_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes the specified network.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Arguments including 'network', the name of the network to delete.
    Returns:
        CommandResults: The result of the delete network operation.
    """
    project = args.get("project_id")
    network = args.get("network")

    demisto.debug(f"[GCP] Deleting network {network} in project {project}")
    response = client.networks().delete(project=project, network=network).execute()  # pylint: disable=E1101

    readable_output = tableToMarkdown(
        "Google Cloud Compute Operations", response, headers=OPERATION_TABLE, removeNull=True, headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-network-peering-remove", permissions=["compute.networks.removePeering"])
def gcp_compute_network_peering_remove(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Removes a peering from the specified network.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Arguments including 'network' and 'name', the name of the peering to remove.
    Returns:
        CommandResults: The result of the remove peering operation.
    """
    project = args.get("project_id")
    network = args.get("network")

    config: dict[str, Any] = {"name": args.get("name")}

    demisto.debug(f"[GCP] Remove peering config for network {network} in project {project}: {config}")
    response = client.networks().removePeering(project=project, network=network, body=config).execute()  # pylint: disable=E1101

    readable_output = tableToMarkdown(
        "Google Cloud Compute Operations", response, headers=OPERATION_TABLE, removeNull=True, headerTransform=pascalToSpace
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Operations",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-networks-list", permissions=["compute.networks.list"])
def gcp_compute_networks_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the list of networks available to the specified project.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Command arguments including project_id, limit, filters, order_by and page_token.

    Returns:
        CommandResults: The networks under `GCP.Compute.Networks` and the pagination token in `GCP.Compute`.
    """
    project = args.get("project_id")
    limit = (arg_to_number(args.get("limit")) or 50) if args.get("limit", "50") != "0" else 0
    filters = args.get("filters")
    order_by = args.get("order_by")
    page_token = args.get("page_token")

    validate_limit(limit)

    data_res = []
    response = (
        client.networks()
        .list(
            project=project,
            filter=filters,
            maxResults=limit,
            orderBy=order_by,
            pageToken=page_token,
        )
        .execute()
    )

    next_page_token = response.get("nextPageToken")

    metadata = (
        "Run the following command to retrieve the next batch of networks:\n"
        f"!gcp-compute-networks-list project_id={project} page_token={next_page_token}"
        if next_page_token
        else None
    )

    if limit != 50:
        metadata = f"{metadata} {limit=}"

    if next_page_token:
        response["NetworksNextPageToken"] = response.pop("nextPageToken")

    if response.get("items"):
        response["Networks"] = response.pop("items")

    for item in response.get("Networks", [{}]):
        data_res_item = {
            "name": item.get("name"),
            "id": item.get("id"),
            "creationTimestamp": item.get("creationTimestamp"),
            "status": item.get("status"),
        }
        data_res.append(data_res_item)

    headers = ["name", "id", "creationTimestamp", "status"]
    readable_output = tableToMarkdown(
        "Google Cloud Compute Networks",
        data_res,
        headers=headers,
        removeNull=True,
        metadata=metadata,
        headerTransform=pascalToSpace,
    )

    outputs = {
        "GCP.Compute.Networks(val.id && val.id == obj.id)": response.get("Networks", []),
        "GCP.Compute(true)": {
            "NetworksNextPageToken": response.get("NetworksNextPageToken"),
            "NetworksSelfLink": response.get("selfLink"),
            "outputsWarning": response.get("warning"),
        },
    }
    remove_empty_elements(outputs)
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.Networks",
        outputs_key_field="id",
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-address-get", permissions=["compute.addresses.get"])
def compute_address_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Returns the specified regional address resource.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - region (str): Name of the region for this request.
            - address (str): Name of the address resource to return.

    Returns:
        CommandResults: Object containing the address details under `GCP.Compute.Addresses`.
    """
    project_id = args.get("project_id")
    region = extract_region_name(args.get("region"))
    address = args.get("address")

    demisto.debug(f"[GCP: compute_address_get] Request params: {project_id=}, {region=}, {address=}")
    response = client.addresses().get(project=project_id, region=region, address=address).execute()  # pylint: disable=E1101

    hr = tableToMarkdown(
        f"GCP Compute Address: {address}",
        response,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Addresses",
        outputs=response,
        outputs_key_field="id",
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-address-list", permissions=["compute.addresses.list"])
def compute_address_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the list of regional address resources in the specified region.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - region (str): Name of the region for this request.
            - limit (int, optional): Maximum number of results to return (1-500). Defaults to 50.
            - next_token (str, optional): Token to retrieve the next page of results.
            - filter (str, optional): Expression for filtering the listed resources.
            - order_by (str, optional): Sorts list results by a certain order.

    Returns:
        CommandResults: Object containing the list of addresses,
        with `GCP.Compute.Addresses` and `GCP.Compute.AddressesNextToken` context outputs.
    """
    project_id = args.get("project_id")
    region = extract_region_name(args.get("region"))
    limit = arg_to_number(args.get("limit")) or 50
    next_token_arg = args.get("next_token")
    filter_expression = args.get("filter")
    order_by = args.get("order_by")
    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project_id,
        "region": region,
        "maxResults": limit,
        "pageToken": next_token_arg,
        "filter": filter_expression,
        "orderBy": order_by,
    }
    remove_nulls_from_dictionary(params)

    demisto.debug(f"[GCP: compute_address_list] Request params: {params}")
    response = client.addresses().list(**params).execute()  # pylint: disable=E1101
    items = response.get("items", [])
    next_token = response.get("nextPageToken")

    if warning := response.get("warning"):
        demisto.debug(f"[GCP: compute_address_list] Warning: {warning}")

    if not items:
        return CommandResults(readable_output="No addresses found.", raw_response=response)

    headers = ["name", "id", "address", "addressType", "status", "region", "creationTimestamp"]
    readable_output = tableToMarkdown(
        "GCP Compute Addresses",
        items,
        headers=headers,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    outputs = {
        "GCP.Compute.Addresses(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": {"AddressesNextToken": next_token},
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-address-aggregated-list", permissions=["compute.addresses.list"])
def compute_address_aggregated_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves an aggregated list of regional address resources across all regions.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - limit (int, optional): Maximum number of results to return (1-500). Defaults to 50.
            - next_token (str, optional): Token to retrieve the next page of results.
            - filter (str, optional): Expression for filtering the listed resources.
            - order_by (str, optional): Sorts list results by a certain order.

    Returns:
        CommandResults: Object containing the aggregated list of addresses,
        with `GCP.Compute.Addresses` and `GCP.Compute.AggregatedAddressesNextToken` context outputs.
    """
    project_id = args.get("project_id")
    limit = arg_to_number(args.get("limit")) or 50
    next_token_arg = args.get("next_token")
    filter_expression = args.get("filter")
    order_by = args.get("order_by")
    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project_id,
        "maxResults": limit,
        "pageToken": next_token_arg,
        "filter": filter_expression,
        "orderBy": order_by,
    }
    remove_nulls_from_dictionary(params)

    demisto.debug(f"[GCP: compute_address_aggregated_list] Request params: {params}")
    response = client.addresses().aggregatedList(**params).execute()  # pylint: disable=E1101
    next_token = response.get("nextPageToken")

    items: list[dict[str, Any]] = []
    for scope_name, addresses_scoped_list in response.get("items", {}).items():
        if warning := addresses_scoped_list.get("warning"):
            demisto.debug(f"[GCP: compute_address_aggregated_list] Warning for scope {scope_name}: {warning}")
            continue
        items.extend(addresses_scoped_list.get("addresses", []) or [])

    if not items:
        return CommandResults(readable_output="No addresses found.", raw_response=response)

    headers = ["name", "id", "address", "addressType", "status", "region", "creationTimestamp"]
    readable_output = tableToMarkdown(
        "GCP Compute Addresses",
        items,
        headers=headers,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    outputs = {
        "GCP.Compute.Addresses(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": {"AggregatedAddressesNextToken": next_token},
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-address-insert", permissions=["compute.addresses.create"])
def compute_address_insert(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Creates a regional address resource in the specified project using the data included in the request.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - region (str): Name of the region for this request.
            - name (str): Name of the address resource to create.
            - description (str, optional): An optional description of this resource.
            - address (str, optional): The static IP address to reserve.
            - prefix_length (int, optional): The prefix length if the resource represents an IP range.
            - network_tier (str, optional): The networking tier used for the address (PREMIUM or STANDARD).
            - address_type (str, optional): The type of address to reserve (INTERNAL or EXTERNAL).
            - purpose (str, optional): The purpose of the resource.
            - subnetwork (str, optional): The URL of the subnetwork in which to reserve the address.
            - network (str, optional): The URL of the network in which to reserve the address.

    Returns:
        CommandResults: Object containing the operation details of the address insert request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    region = extract_region_name(args.get("region"))
    name = args.get("name")

    body: dict[str, Any] = {
        "name": name.lower() if name else None,
        "description": args.get("description"),
        "address": args.get("address"),
        "prefixLength": arg_to_number(args.get("prefix_length")),
        "networkTier": args.get("network_tier"),
        "addressType": args.get("address_type"),
        "purpose": args.get("purpose"),
        "subnetwork": args.get("subnetwork"),
        "network": args.get("network"),
    }
    remove_nulls_from_dictionary(body)

    demisto.debug(f"Address insert body for {name} in project {project_id}: {body}")
    response = client.addresses().insert(project=project_id, region=region, body=body).execute()  # pylint: disable=E1101

    hr = tableToMarkdown(
        "Google Cloud Compute Address Insert Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs=response,
        outputs_key_field="id",
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-address-delete", permissions=["compute.addresses.delete"])
def compute_address_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes the specified regional address resource.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - region (str): Name of the region for this request.
            - address (str): Name of the address resource to delete.

    Returns:
        CommandResults: Object containing the operation details of the address delete request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    region = extract_region_name(args.get("region"))
    address = args.get("address")

    demisto.debug(f"[GCP: compute_address_delete] Request params: {project_id=}, {region=}, {address=}")
    response = client.addresses().delete(project=project_id, region=region, address=address).execute()  # pylint: disable=E1101

    hr = tableToMarkdown(
        "Google Cloud Compute Address Delete Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs=response,
        outputs_key_field="id",
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-global-address-get", permissions=["compute.globalAddresses.get"])
def compute_global_address_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Returns the specified global address resource.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - address (str): Name of the address resource to return.

    Returns:
        CommandResults: Object containing the address details under `GCP.Compute.Addresses`.
    """
    project_id = args.get("project_id")
    address = args.get("address")

    demisto.debug(f"[GCP: compute_global_address_get] Request params: {project_id=}, {address=}")
    response = client.globalAddresses().get(project=project_id, address=address).execute()  # pylint: disable=E1101

    hr = tableToMarkdown(
        f"GCP Compute Global Address: {address}",
        response,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Addresses",
        outputs=response,
        outputs_key_field="id",
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-global-address-list", permissions=["compute.globalAddresses.list"])
def compute_global_address_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the list of global address resources.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - limit (int, optional): Maximum number of results to return (1-500). Defaults to 50.
            - next_token (str, optional): Token to retrieve the next page of results.
            - filter (str, optional): Expression for filtering the listed resources.
            - order_by (str, optional): Sorts list results by a certain order.

    Returns:
        CommandResults: Object containing the list of global addresses,
        with `GCP.Compute.Addresses` and `GCP.Compute.GlobalAddressesNextToken` context outputs.
    """
    project_id = args.get("project_id")
    limit = arg_to_number(args.get("limit")) or 50
    next_token_arg = args.get("next_token")
    filter_expression = args.get("filter")
    order_by = args.get("order_by")
    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project_id,
        "maxResults": limit,
        "pageToken": next_token_arg,
        "filter": filter_expression,
        "orderBy": order_by,
    }
    remove_nulls_from_dictionary(params)

    demisto.debug(f"[GCP: compute_global_address_list] Request params: {params}")
    response = client.globalAddresses().list(**params).execute()  # pylint: disable=E1101
    items = response.get("items", [])
    next_token = response.get("nextPageToken")

    if warning := response.get("warning"):
        demisto.debug(f"[GCP: compute_global_address_list] Warning: {warning}")

    if not items:
        return CommandResults(readable_output="No global addresses found.", raw_response=response)

    headers = ["name", "id", "address", "addressType", "status", "creationTimestamp"]
    readable_output = tableToMarkdown(
        "GCP Compute Global Addresses",
        items,
        headers=headers,
        headerTransform=pascalToSpace,
        removeNull=True,
    )

    outputs = {
        "GCP.Compute.Addresses(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": {"GlobalAddressesNextToken": next_token},
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-global-address-insert", permissions=["compute.globalAddresses.create"])
def compute_global_address_insert(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Creates a global address resource in the specified project using the data included in the request.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - name (str): Name of the address resource to create.
            - description (str, optional): An optional description of this resource.
            - address (str, optional): The static IP address to reserve.
            - prefix_length (int, optional): The prefix length if the resource represents an IP range.
            - network_tier (str, optional): The networking tier used for the address (PREMIUM or STANDARD).
            - ip_version (str, optional): The IP version that will be used by this address (IPV4 or IPV6).
            - address_type (str, optional): The type of address to reserve (INTERNAL or EXTERNAL).
            - purpose (str, optional): The purpose of the resource.
            - subnetwork (str, optional): The URL of the subnetwork in which to reserve the address.
            - network (str, optional): The URL of the network in which to reserve the address.

    Returns:
        CommandResults: Object containing the operation details of the global address insert request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    name = args.get("name")

    body: dict[str, Any] = {
        "name": name.lower() if name else None,
        "description": args.get("description"),
        "address": args.get("address"),
        "prefixLength": arg_to_number(args.get("prefix_length")),
        "networkTier": args.get("network_tier"),
        "ipVersion": args.get("ip_version"),
        "addressType": args.get("address_type"),
        "purpose": args.get("purpose"),
        "subnetwork": args.get("subnetwork"),
        "network": args.get("network"),
    }
    remove_nulls_from_dictionary(body)

    demisto.debug(f"Global address insert body for {name} in project {project_id}: {body}")
    response = client.globalAddresses().insert(project=project_id, body=body).execute()  # pylint: disable=E1101

    hr = tableToMarkdown(
        "Google Cloud Compute Global Address Insert Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs=response,
        outputs_key_field="id",
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-global-address-delete", permissions=["compute.globalAddresses.delete"])
def compute_global_address_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes the specified global address resource.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - address (str): Name of the address resource to delete.

    Returns:
        CommandResults: Object containing the operation details of the global address delete request,
        with `GCP.Compute.Operations` context output.
    """
    project_id = args.get("project_id")
    address = args.get("address")

    demisto.debug(f"[GCP: compute_global_address_delete] Request params: {project_id=}, {address=}")
    response = client.globalAddresses().delete(project=project_id, address=address).execute()  # pylint: disable=E1101

    hr = tableToMarkdown(
        "Google Cloud Compute Global Address Delete Operation Started Successfully",
        t=response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs=response,
        outputs_key_field="id",
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-machine-type-get", permissions=["compute.machineTypes.get"])
def gcp_compute_machine_type_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Returns the specified machine type.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'machine_type' and 'zone'.

    Returns:
        CommandResults: outputs, readable outputs and raw response for XSOAR.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    machine_type = args.get("machine_type")

    response = (
        client.machineTypes().get(project=project_id, zone=zone, machineType=machine_type).execute()  # pylint: disable=E1101
    )
    demisto.debug(f"GCP Compute machine type get response for {project_id}: retrieved machine type {response.get('name')}")

    readable_output = tableToMarkdown(
        f"GCP Compute Machine Type {machine_type}",
        response,
        headers=["id", "name", "memoryMb", "guestCpus"],
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.Compute.MachineTypes",
        outputs_key_field="id",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-machine-types-list", permissions=["compute.machineTypes.list"])
def gcp_compute_machine_types_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves a list of machine types available in the specified zone.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): Must include 'zone'. May include 'limit', 'filter', 'order_by' and 'next_token'.

    Returns:
        CommandResults: outputs, readable outputs and raw response for XSOAR.
    """
    limit = arg_to_number(args.get("limit")) or 50
    validate_limit(limit)

    kwargs = remove_empty_elements(
        {
            "project": args.get("project_id"),
            "zone": extract_zone_name(args.get("zone")),
            "filter": args.get("filter"),
            "maxResults": limit,
            "orderBy": args.get("order_by"),
            "pageToken": args.get("next_token"),
        }
    )
    demisto.debug(f"GCP Compute machine types list request arguments: {kwargs}")

    response = client.machineTypes().list(**kwargs).execute()  # pylint: disable=E1101
    machine_types = response.get("items", [])
    next_page_token = response.get("nextPageToken")
    demisto.debug(
        f"GCP Compute machine types list response for {kwargs.get('project')}: "
        f"{len(machine_types)} machine types returned, {next_page_token=}"
    )

    readable_output = tableToMarkdown(
        "GCP Compute Machine Types",
        machine_types,
        headers=["id", "name", "memoryMb", "guestCpus"],
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    outputs = {
        "GCP.Compute.MachineTypes(val.id && val.id == obj.id)": machine_types,
        "GCP.Compute(true)": {"MachineTypesNextToken": next_page_token},
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-machine-types-aggregated-list", permissions=["compute.machineTypes.list"])
def gcp_compute_machine_types_aggregated_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves an aggregated list of machine types across all zones of the specified project.
    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict[str, Any]): May include 'limit', 'filter', 'order_by' and 'next_token'.

    Returns:
        CommandResults: outputs, readable outputs and raw response for XSOAR.
    """
    limit = arg_to_number(args.get("limit")) or 50
    validate_limit(limit)

    kwargs = remove_empty_elements(
        {
            "project": args.get("project_id"),
            "filter": args.get("filter"),
            "maxResults": limit,
            "orderBy": args.get("order_by"),
            "pageToken": args.get("next_token"),
        }
    )
    demisto.debug(f"GCP Compute machine types aggregated list request arguments: {kwargs}")

    response = client.machineTypes().aggregatedList(**kwargs).execute()  # pylint: disable=E1101
    machine_types: list[dict[str, Any]] = []
    for scope, scoped_list in response.get("items", {}).items():
        if warning := scoped_list.get("warning"):
            demisto.debug(f"GCP Compute machine types aggregated list returned a warning for {scope}: {warning}")
        else:
            machine_types.extend(scoped_list.get("machineTypes", []))

    next_page_token = response.get("nextPageToken")
    demisto.debug(
        f"GCP Compute machine types aggregated list response for {kwargs.get('project')}: "
        f"{len(machine_types)} machine types returned, {next_page_token=}"
    )

    readable_output = tableToMarkdown(
        "GCP Compute Machine Types",
        machine_types,
        headers=["id", "name", "zone", "memoryMb", "guestCpus"],
        removeNull=True,
        headerTransform=pascalToSpace,
    )

    outputs = {
        "GCP.Compute.MachineTypes(val.id && val.id == obj.id)": machine_types,
        "GCP.Compute(true)": {"AggregatedMachineTypesNextToken": next_page_token},
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-global-operation-get", permissions=["compute.globalOperations.get"])
def compute_global_operation_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the specified global Operations resource.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - operation (str): The name of the Operations resource to return.

    Returns:
        CommandResults: Object containing the operation details under `GCP.Compute.Operations`.
    """
    project_id = args.get("project_id")
    operation = args.get("operation")
    response = client.globalOperations().get(project=project_id, operation=operation).execute()  # pylint: disable=E1101
    demisto.debug(f"[GCP] Retrieved global operation {response.get('name')} with status {response.get('status')}.")
    hr = tableToMarkdown(
        f"GCP Compute Global Operation: {operation}",
        response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs=response,
        outputs_key_field="id",
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-zone-operation-get", permissions=["compute.zoneOperations.get"])
def compute_zone_operation_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the specified zone-specific Operations resource.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - zone (str): The name of the zone for this request.
            - operation (str): The name of the Operations resource to return.

    Returns:
        CommandResults: Object containing the operation details under `GCP.Compute.Operations`.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    operation = args.get("operation")
    response = client.zoneOperations().get(project=project_id, zone=zone, operation=operation).execute()  # pylint: disable=E1101
    demisto.debug(f"[GCP] Retrieved zone operation {response.get('name')} with status {response.get('status')}.")
    hr = tableToMarkdown(
        f"GCP Compute Zone Operation: {operation}",
        response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs=response,
        outputs_key_field="id",
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-region-operation-get", permissions=["compute.regionOperations.get"])
def compute_region_operation_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the specified region-specific Operations resource.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - region (str): The name of the region for this request.
            - operation (str): The name of the Operations resource to return.

    Returns:
        CommandResults: Object containing the operation details under `GCP.Compute.Operations`.
    """
    project_id = args.get("project_id")
    region = extract_region_name(args.get("region"))
    operation = args.get("operation")
    response = client.regionOperations().get(project=project_id, region=region, operation=operation).execute()  # pylint: disable=E1101
    demisto.debug(f"[GCP] Retrieved region operation {response.get('name')} with status {response.get('status')}.")
    hr = tableToMarkdown(
        f"GCP Compute Region Operation: {operation}",
        response,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=hr,
        outputs_prefix="GCP.Compute.Operations",
        outputs=response,
        outputs_key_field="id",
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-global-operation-list", permissions=["compute.globalOperations.list"])
def compute_global_operation_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists the global Operations resources in the specified GCP project.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - limit (int, optional): Maximum number of results to return (1-500).
            - next_token (str, optional): Token for pagination.
            - filter (str, optional): Expression for filtering the listed resources.
            - order_by (str, optional): Sorts list results by a certain order.

    Returns:
        CommandResults: Object containing the list of operations under `GCP.Compute.Operations`
        and pagination token under `GCP.Compute.GlobalOperationsNextToken`.
    """
    project_id = args.get("project_id")
    limit = arg_to_number(args.get("limit")) or 50
    next_token = args.get("next_token")
    flt = args.get("filter")
    order_by = args.get("order_by")
    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project_id,
        "maxResults": limit,
        "pageToken": next_token,
        "filter": flt,
        "orderBy": order_by,
    }
    remove_nulls_from_dictionary(params)

    response = client.globalOperations().list(**params).execute()  # pylint: disable=E1101
    items = response.get("items", [])
    demisto.debug(f"[GCP] Retrieved {len(items)} global operations for project {project_id}.")
    if not items:
        return CommandResults(readable_output="No global operations were found.")
    next_page_token = response.get("nextPageToken")
    hr = tableToMarkdown(
        "GCP Compute Global Operations",
        items,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    outputs = {
        "GCP.Compute.Operations(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": {"GlobalOperationsNextToken": next_page_token},
    }
    return CommandResults(
        readable_output=hr,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-zone-operation-list", permissions=["compute.zoneOperations.list"])
def compute_zone_operation_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists the zone-specific Operations resources in the specified GCP project and zone.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - zone (str): The name of the zone for this request.
            - limit (int, optional): Maximum number of results to return (1-500).
            - next_token (str, optional): Token for pagination.
            - filter (str, optional): Expression for filtering the listed resources.
            - order_by (str, optional): Sorts list results by a certain order.

    Returns:
        CommandResults: Object containing the list of operations under `GCP.Compute.Operations`
        and pagination token under `GCP.Compute.ZoneOperationsNextToken`.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    limit = arg_to_number(args.get("limit")) or 50
    next_token = args.get("next_token")
    flt = args.get("filter")
    order_by = args.get("order_by")
    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project_id,
        "zone": zone,
        "maxResults": limit,
        "pageToken": next_token,
        "filter": flt,
        "orderBy": order_by,
    }
    remove_nulls_from_dictionary(params)

    response = client.zoneOperations().list(**params).execute()  # pylint: disable=E1101
    items = response.get("items", [])
    demisto.debug(f"[GCP] Retrieved {len(items)} zone operations for project {project_id} in zone {zone}.")
    if not items:
        return CommandResults(readable_output="No zone operations were found.")
    next_page_token = response.get("nextPageToken")
    hr = tableToMarkdown(
        "GCP Compute Zone Operations",
        items,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    outputs = {
        "GCP.Compute.Operations(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": {"ZoneOperationsNextToken": next_page_token},
    }
    return CommandResults(
        readable_output=hr,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-region-operation-list", permissions=["compute.regionOperations.list"])
def compute_region_operation_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists the region-specific Operations resources in the specified GCP project and region.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - region (str): The name of the region for this request.
            - limit (int, optional): Maximum number of results to return (1-500).
            - next_token (str, optional): Token for pagination.
            - filter (str, optional): Expression for filtering the listed resources.
            - order_by (str, optional): Sorts list results by a certain order.

    Returns:
        CommandResults: Object containing the list of operations under `GCP.Compute.Operations`
        and pagination token under `GCP.Compute.RegionOperationsNextToken`.
    """
    project_id = args.get("project_id")
    region = extract_region_name(args.get("region"))
    limit = arg_to_number(args.get("limit")) or 50
    next_token = args.get("next_token")
    flt = args.get("filter")
    order_by = args.get("order_by")
    validate_limit(limit)

    params: dict[str, Any] = {
        "project": project_id,
        "region": region,
        "maxResults": limit,
        "pageToken": next_token,
        "filter": flt,
        "orderBy": order_by,
    }
    remove_nulls_from_dictionary(params)

    response = client.regionOperations().list(**params).execute()  # pylint: disable=E1101
    items = response.get("items", [])
    demisto.debug(f"[GCP] Retrieved {len(items)} region operations for project {project_id} in region {region}.")
    if not items:
        return CommandResults(readable_output="No region operations were found.")
    next_page_token = response.get("nextPageToken")
    hr = tableToMarkdown(
        "GCP Compute Region Operations",
        items,
        headers=OPERATION_TABLE,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    outputs = {
        "GCP.Compute.Operations(val.id && val.id == obj.id)": items,
        "GCP.Compute(true)": {"RegionOperationsNextToken": next_page_token},
    }
    return CommandResults(
        readable_output=hr,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-compute-global-operation-delete", permissions=["compute.globalOperations.delete"])
def compute_global_operation_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes the specified global Operations resource.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - operation (str): The name of the Operations resource to delete.

    Returns:
        CommandResults: A human-readable confirmation that the operation was deleted.
    """
    project_id = args.get("project_id")
    operation = args.get("operation")
    client.globalOperations().delete(project=project_id, operation=operation).execute()  # pylint: disable=E1101
    return CommandResults(readable_output=f"Global operation '{operation}' was successfully deleted from project '{project_id}'.")


@GCPIntegration.register("gcp-compute-zone-operation-delete", permissions=["compute.zoneOperations.delete"])
def compute_zone_operation_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes the specified zone-specific Operations resource.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - zone (str): The name of the zone for this request.
            - operation (str): The name of the Operations resource to delete.

    Returns:
        CommandResults: A human-readable confirmation that the operation was deleted.
    """
    project_id = args.get("project_id")
    zone = extract_zone_name(args.get("zone"))
    operation = args.get("operation")
    client.zoneOperations().delete(project=project_id, zone=zone, operation=operation).execute()  # pylint: disable=E1101
    return CommandResults(readable_output=f"Zone operation '{operation}' was successfully deleted from project '{project_id}'.")


@GCPIntegration.register("gcp-compute-region-operation-delete", permissions=["compute.regionOperations.delete"])
def compute_region_operation_delete(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Deletes the specified region-specific Operations resource.

    Args:
        client (Resource): Compute Engine API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - region (str): The name of the region for this request.
            - operation (str): The name of the Operations resource to delete.

    Returns:
        CommandResults: A human-readable confirmation that the operation was deleted.
    """
    project_id = args.get("project_id")
    region = extract_region_name(args.get("region"))
    operation = args.get("operation")
    client.regionOperations().delete(project=project_id, region=region, operation=operation).execute()  # pylint: disable=E1101
    return CommandResults(readable_output=f"Region operation '{operation}' was successfully deleted from project '{project_id}'.")


@GCPIntegration.register("gcp-cloudrun-functions-list", permissions=["cloudfunctions.functions.list"])
def cloud_run_function_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists Google Cloud Run functions in the specified project and region.

    Args:
        client (Resource): Cloud Functions API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - region (str, optional): The region of the functions. Defaults to all regions ("-").
            - limit (int, optional): Maximum number of results to return (1-500).
            - next_token (str, optional): Token to retrieve the next page of results.
            - filter (str, optional): Expression for filtering the listed functions.
            - order_by (str, optional): The sort order of the returned functions.

    Returns:
        CommandResults: Object containing the list of Cloud Functions under `GCP.CloudRun.Functions`,
        with the continuation token under `GCP.CloudRun.FunctionsNextToken`.
    """
    project_id = args.get("project_id")
    # "-" is the API's wildcard for "every location".
    region = args.get("region") or "-"
    limit = arg_to_number(args.get("limit"))
    next_token = args.get("next_token")
    validate_limit(limit)

    params: dict[str, Any] = {
        "parent": f"projects/{project_id}/locations/{region}",
        "pageSize": limit,
        "pageToken": next_token,
        "filter": args.get("filter"),
        "orderBy": args.get("order_by"),
    }
    remove_nulls_from_dictionary(params)
    demisto.debug(f"[GCP: cloud_run_function_list] Listing functions with params: {params}")

    response = client.projects().locations().functions().list(**params).execute()  # pylint: disable=E1101
    functions = response.get("functions", [])
    if not functions:
        return CommandResults(readable_output="No functions found.", raw_response=response)

    next_page_token = response.get("nextPageToken")
    display_region = "All" if region == "-" else region

    # When listing across all locations, the API reports any locations it could not reach.
    if unreachable := response.get("unreachable"):
        demisto.debug(f"[GCP: cloud_run_function_list] Unreachable locations: {unreachable}")

    headers = ["name", "state", "environment", "updateTime", "url", "labels"]
    readable_output = tableToMarkdown(
        f'GCP Cloud Functions in project "{project_id}" and region "{display_region}"',
        functions,
        headers=headers,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    outputs = {
        "GCP.CloudRun.Functions(val.name && val.name == obj.name)": functions,
        "GCP.CloudRun(true)": {"FunctionsNextToken": next_page_token},
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-cloudrun-locations-list", permissions=["cloudfunctions.locations.list"])
def cloud_run_location_list(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Lists all locations (regions) available for Google Cloud Run functions in the project.

    Args:
        client (Resource): Cloud Functions API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - limit (int, optional): Maximum number of results to return (1-500).
            - next_token (str, optional): Token to retrieve the next page of results.

    Returns:
        CommandResults: Object containing the list of locations under `GCP.CloudRun.Locations`,
        with the continuation token under `GCP.CloudRun.LocationsNextToken`.
    """
    project_id = args.get("project_id")
    limit = arg_to_number(args.get("limit"))
    next_token = args.get("next_token")
    validate_limit(limit)

    params: dict[str, Any] = {
        "name": f"projects/{project_id}",
        "pageSize": limit,
        "pageToken": next_token,
    }
    remove_nulls_from_dictionary(params)
    demisto.debug(f"[GCP: cloud_run_location_list] Listing locations with params: {params}")

    response = client.projects().locations().list(**params).execute()  # pylint: disable=E1101
    locations = response.get("locations", [])
    if not locations:
        return CommandResults(readable_output="No locations found.", raw_response=response)

    next_page_token = response.get("nextPageToken")
    readable_output = tableToMarkdown(
        f'GCP Cloud Function Locations in project "{project_id}"',
        locations,
        headers=["locationId", "name", "labels"],
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    outputs = {
        "GCP.CloudRun.Locations(val.locationId && val.locationId == obj.locationId)": locations,
        "GCP.CloudRun(true)": {"LocationsNextToken": next_page_token},
    }
    return CommandResults(
        readable_output=readable_output,
        outputs=outputs,
        raw_response=response,
    )


@GCPIntegration.register("gcp-cloudrun-function-get", permissions=["cloudfunctions.functions.get"])
def cloud_run_function_get(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Retrieves the details of a specific Google Cloud Run function.

    Args:
        client (Resource): Cloud Functions API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - region (str): The region of the function.
            - function_name (str): The name of the function to retrieve.

    Returns:
        CommandResults: Object containing the function details under `GCP.CloudRun.Functions`.
    """
    project_id = args.get("project_id")
    region = args.get("region")
    function_name = args.get("function_name")
    name = f"projects/{project_id}/locations/{region}/functions/{function_name}"
    demisto.debug(f"[GCP: cloud_run_function_get] Getting function: {name}")

    response = client.projects().locations().functions().get(name=name).execute()  # pylint: disable=E1101
    readable_output = tableToMarkdown(
        f"GCP Cloud Function: {function_name}",
        response,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.CloudRun.Functions",
        outputs_key_field="name",
        outputs=response,
        raw_response=response,
    )


@GCPIntegration.register("gcp-cloudfunctions-function-execute", permissions=["cloudfunctions.functions.call"])
def cloud_function_execute(client: Resource, args: dict[str, Any]) -> CommandResults:
    """
    Synchronously invokes a deployed Google Cloud (1st Gen) function and returns its execution result.

    Args:
        client (Resource): Cloud Functions (v1) API client, built by ``GCPIntegration.get_client``.
        args (dict): Command arguments including:
            - project_id (str): The GCP project ID.
            - region (str): The region of the function.
            - function_name (str): The name of the function to invoke.
            - data (str, optional): The input data passed to the function, as a JSON-encoded string.

    Returns:
        CommandResults: Object containing the execution result under `GCP.CloudFunctions.Execution`.
    """
    project_id = args.get("project_id")
    region = args.get("region")
    function_name = args.get("function_name")
    data = args.get("data") or ""
    name = f"projects/{project_id}/locations/{region}/functions/{function_name}"
    demisto.debug(f"[GCP: cloud_function_execute] Executing function: {name}")

    # functions().call (synchronous invocation) is only exposed by the v1 Cloud Functions API.
    response = client.projects().locations().functions().call(name=name, body={"data": data}).execute()  # pylint: disable=E1101
    readable_output = tableToMarkdown(
        f"GCP Cloud Function Execution: {function_name}",
        response,
        headerTransform=pascalToSpace,
        removeNull=True,
    )
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="GCP.CloudFunctions.Execution",
        outputs_key_field="executionId",
        outputs=response,
        raw_response=response,
    )


# Existing handlers take (creds, args), except polling handlers (see POLLING_COMMANDS) which take (args, creds).
# New commands should register with @GCPIntegration.register instead of being added here.
COMMANDS_MAPPING: dict[str, Callable] = {
    # Compute Engine commands
    # Storage commands
    # Container (GKE) commands
    # IAM commands
    # Resource Manager commands
    # BigQuery commands
    # Cloud Run functions commands
    # KMS commands
    # Logging commands
    # Quick Actions - Firewall
    # Quick Actions - Subnet Update
    # Quick Actions - Container Cluster Security
    # Quick Actions - Storage Bucket Metadata
    # The following commands are currently unsupported:
    # # Compute Engine commands
    # "gcp-compute-instance-metadata-add": compute_instance_metadata_add,
    # "gcp-iam-project-deny-policy-create": iam_project_deny_policy_create,
    # "gcp-iam-service-account-delete": iam_service_account_delete,
    # "gcp-iam-group-membership-delete": iam_group_membership_delete,
    # # Admin Directory commands
    # "gcp-admin-user-update": admin_user_update,
    # "gcp-admin-user-password-reset": admin_user_password_reset,
    # "gcp-admin-user-signout": admin_user_signout,
}


def main():  # pragma: no cover
    try:
        GCPIntegration(demisto.command(), demisto.args(), demisto.params()).run(COMMANDS_MAPPING)
    except Exception as e:
        demisto.error(traceback.format_exc())
        return_error(f"Failed to execute {demisto.command()} command.\nError:\n{e!s}", error=e)


if __name__ in ("__main__", "__builtin__", "builtins"):  # pragma: no cover
    main()
