import csv
import os
import tempfile
import time
import traceback
from datetime import datetime

from CommonServerPython import *
from greynoise.api import GreyNoise, APIConfig, FileResult
from greynoise import exceptions, util  # type: ignore

INTEGRATION_NAME = "GreyNoise Indicator Feed"
API_SERVER = util.DEFAULT_CONFIG.get("api_server")
TIMEOUT = 300

# Feed profile that sets the layout of the CSV served by GET /v3/files/gnql, pinned to a version
# so a later edit of the profile cannot change the columns this parser reads.
FEED_PROFILE = "xsoar@2"
FEED_FILE_FORMAT = "csv"

# CSV headers the xsoar@2 profile writes. Each maps to the GNQL field the feed used before.
CSV_IP = "ip"
CSV_CLASSIFICATION = "classification"
CSV_FIRST_SEEN = "first_seen"
CSV_LAST_SEEN = "last_seen"  # gnql.last_seen_timestamp
CSV_TAGS = "tags"
CSV_COUNTRY = "source_country"
CSV_LATITUDE = "latitude"
CSV_LONGITUDE = "longitude"
REQUIRED_CSV_COLUMNS = {CSV_IP, CSV_CLASSIFICATION, CSV_FIRST_SEEN, CSV_LAST_SEEN, CSV_TAGS}
# Separator the profile's tags_names transform joins tag names with (the profile default).
TAG_SEPARATOR = ";"

# A query's first file request subscribes to it and answers 202 until the file is built.
PROVISIONING_MAX_WAIT_SECONDS = 240
PROVISIONING_DEFAULT_RETRY_SECONDS = 30
PROVISIONING_MAX_ATTEMPTS = 8
TEST_MODULE_ROW_LIMIT = 1
GET_INDICATORS_LIMIT = 25

# GreyNoise datasets a query can cover, in the order they are written into the query. Selecting only the
# default leaves the query unchanged, any other selection adds a workspace_label clause.
DEFAULT_FEED_SCOPE = "greynoise"
FEED_SCOPE_ORDER = (DEFAULT_FEED_SCOPE, "community", "personal")

EXCEPTION_MESSAGES = {
    "API_RATE_LIMIT": "API Rate limit hit. Try after sometime.",
    "UNAUTHENTICATED": "Unauthenticated. Check the configured API Key.",
    "COMMAND_FAIL": "Failed to execute {} command.\n Error: {}",
    "SERVER_ERROR": "The server encountered an internal error for GreyNoise and was unable to complete your request.",
    "CONNECTION_TIMEOUT": "Connection timed out. Check your network connectivity.",
    "PROXY": "Proxy Error - cannot connect to proxy. Either try clearing the 'Use system proxy' check-box or check "
    "the host, authentication details and connection details for the proxy.",
    "INVALID_RESPONSE": "Invalid response from GreyNoise. Response: {}",
    "QUERY_STATS_RESPONSE": "GreyNoise request failed. Reason: {}",
    "FILE_PROVISIONING": "GreyNoise is still building the feed file after {} seconds (feed status: {}). "
    "The file will be ready on a later fetch.",
    "FILE_MISSING_COLUMNS": "The GreyNoise feed file (profile {}) is missing the columns: {}.",
    "INVALID_FEED_SCOPE": "Invalid Query Scope value(s): {}. Valid options are: {}.",
}


class Client(GreyNoise):
    """
    Client to use in the GreyNoise Feed integration. Overrides BaseClient.
    """

    def authenticate(self):
        """
        Used to authenticate GreyNoise credentials.
        """
        try:
            self.test_connection()

            return "ok"

        except Exception as err:
            raise_api_error(err)

    def request_feed_file(self, query: str, output: str, limit: Optional[int] = None) -> FileResult:
        """Make a single request for the pre-built GNQL feed file for ``query``, written to the path ``output``.

        The result is ``ok`` when the file was downloaded, or ``provisioning`` when GreyNoise accepted the
        query and is still building the file.
        """
        try:
            return self.gnql_file(
                query,
                output,
                limit=limit,
                format=FEED_FILE_FORMAT,
                profile=FEED_PROFILE,
                integration=self.config.integration_name,
            )
        except Exception as err:
            raise_api_error(err)
            raise  # raise_api_error always raises, this keeps the return type checkers happy

    def download_feed_file(self, query: str, output: str, limit: Optional[int] = None) -> FileResult:
        """Download the pre-built GNQL feed file for ``query`` to the path ``output``.

        The first request for a query subscribes to it, and the server answers
        ``provisioning`` until the file is built. This waits for the build, for at most
        PROVISIONING_MAX_ATTEMPTS requests and PROVISIONING_MAX_WAIT_SECONDS, and raises
        if the file is still not ready. fetch-indicators cannot use ScheduledCommand
        polling, and without this wait the first import of a new query would be delayed
        by a whole Feed Fetch Interval (one day by default).
        """
        deadline = time.monotonic() + PROVISIONING_MAX_WAIT_SECONDS
        result = None
        for attempt in range(1, PROVISIONING_MAX_ATTEMPTS + 1):
            result = self.request_feed_file(query, output, limit=limit)

            if result.status == FileResult.STATUS_OK:
                demisto.debug(
                    f"GreyNoise feed file ready: profile={result.file_profile} generated_at={result.generated_at} "
                    f"rows={result.row_count} total={result.total_count} truncated={result.truncated}"
                )
                return result

            wait = result.retry_after or PROVISIONING_DEFAULT_RETRY_SECONDS
            if attempt == PROVISIONING_MAX_ATTEMPTS or time.monotonic() + wait > deadline:
                break
            demisto.debug(f"GreyNoise feed file is provisioning, retrying in {wait}s (attempt {attempt})")
            time.sleep(wait)  # xsoar-lint: disable=E9003  # bounded wait while GreyNoise builds the feed file

        raise DemistoException(
            EXCEPTION_MESSAGES["FILE_PROVISIONING"].format(
                PROVISIONING_MAX_WAIT_SECONDS, result.feed_status if result else "unknown"
            )
        )


def raise_api_error(err: Exception):
    """Translate a GreyNoise SDK or requests error into a DemistoException with a readable message."""
    if isinstance(err, DemistoException):
        raise err
    if isinstance(err, exceptions.RateLimitError):
        raise DemistoException(EXCEPTION_MESSAGES["API_RATE_LIMIT"])
    if isinstance(err, exceptions.RequestFailure):
        status_code = err.args[0]
        body = str(err.args[1])

        if status_code == 401:
            raise DemistoException(EXCEPTION_MESSAGES["UNAUTHENTICATED"])
        elif status_code == 429:
            raise DemistoException(EXCEPTION_MESSAGES["API_RATE_LIMIT"])
        elif 400 <= status_code < 500:
            raise DemistoException(EXCEPTION_MESSAGES["COMMAND_FAIL"].format(demisto.command(), body))
        elif status_code >= 500:
            raise DemistoException(EXCEPTION_MESSAGES["SERVER_ERROR"])
        else:
            raise DemistoException(str(err))
    if isinstance(err, requests.exceptions.ConnectTimeout):
        raise DemistoException(EXCEPTION_MESSAGES["CONNECTION_TIMEOUT"])
    if isinstance(err, requests.exceptions.ProxyError):
        raise DemistoException(EXCEPTION_MESSAGES["PROXY"])
    raise err


def get_ip_reputation_score(classification: str) -> int:
    """Get DBot score and human-readable of score.

    :type classification: ``str``
    :param classification: classification of ip provided from GreyNoise.

    :return: int for score.
    :rtype: ``int``
    """
    if classification == "suspicious":
        return 2
    elif classification == "benign":
        return 1
    elif classification == "malicious":
        return 3
    else:
        return 0


# Timestamp layouts GreyNoise writes: RFC 3339 in UTC (the xsoar@2 profile's first_seen and
# last_seen) and a date only (the GNQL API's first_seen and last_seen).
TIMESTAMP_FORMATS = ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d")


def format_timestamp(date: str) -> str:
    """Format a GreyNoise UTC timestamp or date as an ISO 8601 UTC timestamp, or "" when it is empty."""
    if not date:
        return ""
    for layout in TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(date, layout).isoformat() + "Z"
        except ValueError:
            continue
    raise ValueError(f"Unrecognized GreyNoise timestamp: {date!r}")


def get_ip_tag_names(tags: list) -> list:
    """Get the tag names from tags list.

    :type tags: ``list``
    :param tags: list of tags.

    :return: list of tag names.
    :rtype: ``list``
    """
    tag_names = []
    if tags != []:
        for tag in tags:
            tag_name = tag.get("name")
            tag_names.append(tag_name)

    return tag_names


def format_indicator(indicator, tlp_color: str):
    tag_names = get_ip_tag_names(indicator.get("internet_scanner_intelligence", {}).get("tags", []))
    tag_string = ",".join(tag_names)
    if tag_string == "":
        tags = "INTERNET SCANNER"
    else:
        tags = "INTERNET SCANNER," + tag_string
    if "metadata" in indicator.get("internet_scanner_intelligence", {}):
        country_code = indicator.get("internet_scanner_intelligence", {}).get("metadata", {}).get("source_country", "")
        if "latitude" in indicator.get("internet_scanner_intelligence", {}).get("metadata", {}) and "longitude" in indicator.get(
            "internet_scanner_intelligence", {}
        ).get("metadata", {}):
            lat_long = (
                str(indicator.get("internet_scanner_intelligence", {}).get("metadata", {}).get("latitude", ""))
                + ","
                + str(indicator.get("internet_scanner_intelligence", {}).get("metadata", {}).get("longitude", ""))
            )
        else:
            lat_long = ""
    else:
        country_code = ""
        lat_long = ""
    formatted_indicator = {
        "Value": indicator["ip"],
        "Type": FeedIndicatorType.IP,
        "rawJSON": indicator,
        "score": get_ip_reputation_score(indicator.get("internet_scanner_intelligence", {}).get("classification", "")),
        "fields": {
            "firstseenbysource": format_timestamp(indicator.get("internet_scanner_intelligence", {}).get("first_seen", "")),
            "lastseenbysource": format_timestamp(indicator.get("internet_scanner_intelligence", {}).get("last_seen", "")),
            "geocountry": country_code,
            "geolocation": lat_long,
            "tags": tags,
            "trafficlightprotocol": tlp_color,
        },
    }

    return formatted_indicator


def format_csv_indicator(row: dict, tlp_color: str) -> dict:
    """Format one row of the GreyNoise feed file as an XSOAR indicator.

    Produces the same indicator fields as format_indicator does for a GNQL API record.
    """
    tag_names = [name.strip() for name in (row.get(CSV_TAGS) or "").split(TAG_SEPARATOR) if name.strip()]
    tags = ",".join(["INTERNET SCANNER", *tag_names])
    latitude = row.get(CSV_LATITUDE) or ""
    longitude = row.get(CSV_LONGITUDE) or ""
    lat_long = f"{latitude},{longitude}" if latitude and longitude else ""

    return {
        "Value": row[CSV_IP],
        "Type": FeedIndicatorType.IP,
        "rawJSON": row,
        "score": get_ip_reputation_score(row.get(CSV_CLASSIFICATION) or ""),
        "fields": {
            "firstseenbysource": format_timestamp(row.get(CSV_FIRST_SEEN) or ""),
            "lastseenbysource": format_timestamp(row.get(CSV_LAST_SEEN) or ""),
            "geocountry": row.get(CSV_COUNTRY) or "",
            "geolocation": lat_long,
            "tags": tags,
            "trafficlightprotocol": tlp_color,
        },
    }


def read_feed_file(path: str, tlp_color: str) -> list[dict]:
    """Read a downloaded GreyNoise feed file and format each row as an indicator."""
    indicators: list[dict] = []
    with open(path, newline="", encoding="utf-8") as feed_file:
        reader = csv.DictReader(feed_file)
        missing = REQUIRED_CSV_COLUMNS - set(reader.fieldnames or [])
        if missing:
            raise DemistoException(EXCEPTION_MESSAGES["FILE_MISSING_COLUMNS"].format(FEED_PROFILE, ", ".join(sorted(missing))))
        for row in reader:
            if row.get(CSV_IP):
                indicators.append(format_csv_indicator(row, tlp_color))
    return indicators


def download_indicators(client: Client, feed_query: str, tlp_color: str, limit: Optional[int] = None) -> list[dict]:
    """Download the feed file for ``feed_query`` to a temporary directory and return its indicators."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        path = os.path.join(tmp_dir, "greynoise_feed.csv")
        client.download_feed_file(feed_query, path, limit=limit)
        return read_feed_file(path, tlp_color)


def build_feed_query(query: str) -> str:
    if query == "All":
        query_string = "last_seen:1d"
    elif query == "Malicious":
        query_string = "last_seen_malicious:1d classification:malicious"
    elif query == "Suspicious":
        query_string = "last_seen_suspicious:1d classification:suspicious"
    elif query == "Malicious + Suspicious":
        query_string = "(last_seen_malicious:1d classification:malicious) OR (last_seen_suspicious:1d classification:suspicious)"
    elif query == "Benign + Malicious":
        query_string = "(last_seen_benign:1d classification:benign) OR (last_seen_malicious:1d classification:malicious)"
    elif query == "Benign + Malicious + Suspicious":
        query_string = (
            "(last_seen_benign:1d classification:benign) OR "
            "(last_seen_malicious:1d classification:malicious) OR "
            "(last_seen_suspicious:1d classification:suspicious)"
        )
    elif query == "Benign":
        query_string = "last_seen_benign:1d classification:benign"
    else:
        query_string = ""

    return query_string


def parse_feed_scope(scope: list[str] | str | None) -> list[str]:
    """Normalize the feed scope parameter to a list of scopes in the order of FEED_SCOPE_ORDER.

    The parameter is a multi-select, so it is a list, but a comma separated string is accepted too.
    An empty value selects the default scope, greynoise.

    Raises:
        DemistoException: when a scope is not one of FEED_SCOPE_ORDER.
    """
    if not scope:
        return [DEFAULT_FEED_SCOPE]
    scope = argToList(scope)

    selected = {str(item).strip().lower() for item in scope if str(item).strip()}
    invalid = sorted(selected - set(FEED_SCOPE_ORDER))
    if invalid:
        raise DemistoException(EXCEPTION_MESSAGES["INVALID_FEED_SCOPE"].format(", ".join(invalid), ", ".join(FEED_SCOPE_ORDER)))
    return [item for item in FEED_SCOPE_ORDER if item in selected] or [DEFAULT_FEED_SCOPE]


def apply_feed_scope(query: str, scope: list[str] | str | None) -> str:
    """Restrict a feed query to the selected GreyNoise datasets.

    The default scope, greynoise alone, leaves the query unchanged. Any other selection ANDs a
    workspace_label clause onto the query, for example ``(query AND (workspace_label:community))``.
    """
    selected = parse_feed_scope(scope)
    if not query or selected == [DEFAULT_FEED_SCOPE]:
        return query

    labels = " OR ".join(f"workspace_label:{item}" for item in selected)
    grouped_query = f"({query})" if re.search(r"\sOR\s", query, re.IGNORECASE) else query
    return f"({grouped_query} AND ({labels}))"


def get_feed_query(params: dict) -> str:
    """Build the GNQL query for the feed from the integration parameters.

    A custom query is used exactly as entered: it replaces the pre-built query chosen by the feed type,
    and the query scope is ignored as well. The scope only applies to the pre-built query.
    """
    custom_query = (params.get("greynoiseCustomQuery") or "").strip()
    if custom_query:
        return custom_query
    return apply_feed_scope(build_feed_query(params.get("greynoiseFeedType") or ""), params.get("greynoiseFeedScope"))


def fetch_indicators(client: Client, params) -> list[dict]:
    """Retrieves all entries from the feed.
    Returns:
        A list of objects, containing the indicators.
    """

    tlp_color = params.get("tlp_color")
    feed_query = get_feed_query(params)

    try:
        indicators = download_indicators(client, feed_query, tlp_color)
    except Exception as err:
        demisto.debug(str(err))
        raise Exception(f"{err}")

    return indicators


def test_module(client: Client, params: dict) -> str:
    """Tests API connectivity, authentication and the feed file download.

    Checks the API key, then makes a single request for one row of the feed file for the configured
    query, custom query and scope included. The API returns the file, or answers ``provisioning`` when
    it accepted the query and is still building the file, and both count as a pass. Any other answer,
    such as an API error for a rejected query, fails the test. The test does not wait for the file.

    Returning 'ok' indicates that the integration works like it is supposed to.
    Raises exceptions if something goes wrong.

    :type client: ``Client``
    :param client: Client object for interaction with GreyNoise.

    :type params: ``dict``
    :param params: The integration parameters.

    :return: 'ok' if test passed, anything else will fail the test.
    :rtype: ``str``
    """
    client.authenticate()

    feed_query = get_feed_query(params)
    with tempfile.TemporaryDirectory() as tmp_dir:
        path = os.path.join(tmp_dir, "greynoise_feed_test.csv")
        result = client.request_feed_file(feed_query, path, limit=TEST_MODULE_ROW_LIMIT)

    if result.status not in (FileResult.STATUS_OK, FileResult.STATUS_PROVISIONING):
        raise DemistoException(EXCEPTION_MESSAGES["INVALID_RESPONSE"].format(result.status))
    demisto.debug(f"GreyNoise test feed file request returned status {result.status}")
    return "ok"


def get_indicators_command(client: Client, params) -> CommandResults:
    """Wrapper for retrieving indicators from the feed to the war-room.
    Args:
        client: Client object with request.
    Returns:
        CommandResults object containing the indicators retrieved.
    """

    tlp_color = params.get("tlp_color")
    feed_query = get_feed_query(params)

    try:
        hr_indicators = download_indicators(client, feed_query, tlp_color, limit=GET_INDICATORS_LIMIT)
        output_list: list = [
            {"Type": hr.get("Type"), "Value": hr.get("Value"), "Tags": hr.get("fields", {}).get("tags")} for hr in hr_indicators
        ]

    except Exception as err:
        demisto.debug(str(err))
        raise Exception(f"{err}")

    human_readable = tableToMarkdown(
        "Indicators from GreyNoise:", hr_indicators, headers=["Value", "Type", "rawJSON", "fields"], removeNull=True
    )
    human_readable += "Note: This display is limited to the first 25 indicators returned by the feed.\n"

    return CommandResults(
        outputs=output_list,
        readable_output=human_readable,
        outputs_prefix="GreyNoiseFeed.Indicators",
        outputs_key_field="value",
        raw_response=hr_indicators,
    )


def fetch_indicators_command(client: Client, params) -> list[dict]:
    """Wrapper for fetching indicators from the feed to the Indicators tab.
    Args:
        client: Client object with request.
    Returns:
        Indicators.
    """
    indicators = fetch_indicators(client, params)
    return indicators


def main():
    """
    PARSE AND VALIDATE INTEGRATION PARAMS
    """
    params = demisto.params()

    command = demisto.command()
    demisto.info(f"Command being called is {command}")

    # get pack version - use default if any step fails
    pack_version = "2.1.0"
    try:
        pack_version = get_pack_version()
    except Exception as e:
        demisto.debug(traceback.format_exc())
        demisto.debug(f"Failed to retrieve pack version, using default: {str(e)}")

    api_key = params.get("credentials", {}).get("password") or params.get("apikey")
    if not api_key:
        return_error("Please provide a valid API token")
    proxy = params.get("proxy", False)

    demisto.debug(f"Command being called is {command}")
    try:
        api_config = APIConfig(
            api_key=api_key,
            api_server=API_SERVER,
            timeout=TIMEOUT,
            proxy=handle_proxy("proxy", proxy).get("https", ""),
            use_cache=False,
            integration_name=f"xsoar-feed-v{pack_version}",
        )
        client = Client(api_config)

        if command == "test-module":
            return_results(test_module(client, params))
        elif command == "greynoise-get-indicators":
            return_results(get_indicators_command(client, params))
        elif command == "fetch-indicators":
            indicators = fetch_indicators_command(client, params)
            for iter_ in batch(indicators, batch_size=2000):
                demisto.createIndicators(iter_)
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")

    except Exception as err:
        err_msg = f"Error in {INTEGRATION_NAME} Integration. [{err}]"
        return_error(err_msg)


if __name__ in ["__main__", "builtin", "builtins"]:
    main()
