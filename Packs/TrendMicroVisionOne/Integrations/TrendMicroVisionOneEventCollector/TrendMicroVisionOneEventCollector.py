import hashlib
import traceback
from enum import Enum
from typing import Any

import dateparser
import demistomock as demisto
import urllib3
from CommonServerPython import *  # noqa # pylint: disable=unused-wildcard-import

from CommonServerUserPython import *  # noqa

# Disable insecure warnings
urllib3.disable_warnings()


""" CONSTANTS """

DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"  # ISO8601 format with UTC
DEFAULT_MAX_LIMIT = 1000
DEFAULT_URL = "https://api.xdr.trendmicro.com"
PRODUCT = "vision_one"
VENDOR = "trend_micro"
USER_AGENT = "TMV1CortexXSOAREventCollector/4.6.0"
ONE_YEAR = 365
# per the public API schema, /v3.0/oat/detections only accepts top values of 50, 100 or 200 (default 50).
OAT_TOP_VALID_VALUES = (50, 100, 200)
OAT_MAX_TOP = max(OAT_TOP_VALID_VALUES)
# per the public API schema, /v3.0/search/detections (ase-top) only accepts 50, 100, 500, 1000 or 5000 (default 500).
SEARCH_DETECTIONS_TOP_VALID_VALUES = (50, 100, 500, 1000, 5000)

# Vision One will not page past 100,000 records in a single /v3.0/search/detections query. The page after the
# 100,000th record returns 400 "Unsupported" (6000408, "The specified query string is invalid"), and since the
# stored nextLink never changes, every following fetch fails the same way. To stay below that limit, each query
# covers a bounded time window that is sized from the record density of the previous window.
SEARCH_DETECTIONS_MAX_RECORDS_PER_QUERY = 100_000
SEARCH_DETECTIONS_TARGET_RECORDS_PER_WINDOW = SEARCH_DETECTIONS_MAX_RECORDS_PER_QUERY // 2
SEARCH_DETECTIONS_DEFAULT_WINDOW_MINUTES = 60
SEARCH_DETECTIONS_MIN_WINDOW_MINUTES = 1
SEARCH_DETECTIONS_MAX_WINDOW_MINUTES = 24 * 60
SEARCH_QUERY_LIMIT_ERROR_CODE = "6000408"
# last run fields for the Search Detections window sizing: the time span of the next new query, and the number of
# records received so far in the current pagination chain
LAST_RUN_SEARCH_DETECTIONS_WINDOW_MINUTES = "search_detection_window_minutes"
LAST_RUN_SEARCH_DETECTIONS_WINDOW_FETCHED_COUNT = "search_detection_window_fetched_count"


FETCH_EVENTS_TIMEOUT = 180  # 3 minutes

# Retry policy for transient Vision One API failures (502/500/503/504 gateway & internal errors,
# connection drops and read timeouts) that would otherwise abort the whole fetch and leave last_run
# unpersisted, causing the next round to re-scan the same window. Values follow the XSIAM/urllib3
# backoff convention: delay = backoff_factor * (2 ** (attempt - 1)), capped by Retry.BACKOFF_MAX (120s).
API_RETRIES = 3
API_BACKOFF_FACTOR = 2
BACKOFF_JITTER = 1.0
RETRY_STATUS_CODE_LIST = (500, 502, 503, 504)


class LastRunLogsStartTimeFields(Enum):
    OBSERVED_ATTACK_TECHNIQUES = "oat_detection_start_time"
    WORKBENCH = "workbench_start_time"
    SEARCH_DETECTIONS = "search_detection_start_time"
    AUDIT = "audit_start_time"


class LastRunLogsNextLink(Enum):
    OBSERVED_ATTACK_TECHNIQUES = "oat_detection_next_link"
    SEARCH_DETECTIONS = "search_detection_next_link"


class LastRunLogsWindowEndTime(Enum):
    """
    Stores the `detectedEndDateTime`/`endDateTime` that was fixed when a pagination chain (nextLink) was
    started, for log types returned in descending order (OAT, Search Detections). Since the API returns
    newest-first, the retrieval time range only becomes fully covered once the whole chain is drained
    (nextLink is exhausted). This value is what the start-time checkpoint should advance to on completion.
    """

    OBSERVED_ATTACK_TECHNIQUES = "oat_detection_window_end_time"
    SEARCH_DETECTIONS = "search_detection_window_end_time"


class LastRunTimeCacheTimeFieldNames(Enum):
    OBSERVED_ATTACK_TECHNIQUES_DEDUP = "dedup_found_oat_logs"
    OBSERVED_ATTACK_TECHNIQUES_PAGINATION = "pagination_found_oat_logs"
    WORKBENCH = "found_workbench_logs"
    SEARCH_DETECTIONS_DEDUP = "dedup_found_search_detection_logs"
    SEARCH_DETECTIONS_PAGINATION = "pagination_found_search_detection_logs"
    AUDIT = "found_audit_logs"


class LogTypes(Enum):
    OBSERVED_ATTACK_TECHNIQUES = "observed_attack_technique"
    WORKBENCH = "workbench"
    SEARCH_DETECTIONS = "search_detection"
    AUDIT = "audit"

    @classmethod
    def values(cls) -> list[str]:
        """
        Gets the values of all enum members.

        Returns:
            list[str]: The values of the enum class members.
        """
        return [member.value for member in cls]

    @classmethod
    def get_value_from_display_name(cls, display_name: str) -> str:
        """
        Gets the value of the enum member based on the display name.

        Args:
            display_name (str): The readable name of the log type as appears in the configuration params.

        Returns:
            str: The lower snake case value of the relevant enum member.

        Raises:
            DemistoException: If no enum member is found for the given display name.

        Example:
            >>> LogTypes.from_display_name("Search Detections")
            "search_detection"
        """
        member_name = display_name.upper().replace(" ", "_")
        try:
            return cls[member_name].value
        except KeyError:
            raise DemistoException(f"Invalid log type: {display_name!r}. Valid values: {', '.join(cls.values())}.")


class UrlSuffixes(Enum):
    OBSERVED_ATTACK_TECHNIQUES = "/oat/detections"
    WORKBENCH = "/workbench/alerts"
    SEARCH_DETECTIONS = "/search/detections"
    AUDIT = "/audit/logs"


class CreatedTimeFields(Enum):
    OBSERVED_ATTACK_TECHNIQUES = "detectedDateTime"
    WORKBENCH = "createdDateTime"
    SEARCH_DETECTIONS = "eventTime"
    AUDIT = "loggedDateTime"


URL_SUFFIX_TO_EVENT_TYPE_AND_CREATED_TIME_FIELD = {
    UrlSuffixes.AUDIT.value: (LogTypes.AUDIT.value, CreatedTimeFields.AUDIT.value),
    UrlSuffixes.WORKBENCH.value: (LogTypes.WORKBENCH.value, CreatedTimeFields.WORKBENCH.value),
    UrlSuffixes.SEARCH_DETECTIONS.value: (LogTypes.SEARCH_DETECTIONS.value, CreatedTimeFields.SEARCH_DETECTIONS.value),
    UrlSuffixes.OBSERVED_ATTACK_TECHNIQUES.value: (
        LogTypes.OBSERVED_ATTACK_TECHNIQUES.value,
        CreatedTimeFields.OBSERVED_ATTACK_TECHNIQUES.value,
    ),
}

""" CLIENT CLASS """


def clamp_to_valid_top(top: int, valid_values: tuple) -> int:
    """
    Clamps a requested 'top' (page size) value to the closest value in valid_values that does not exceed it.
    This is needed since some endpoints only accept a fixed enum of 'top' values, and callers (e.g. the fetch
    timeout backoff logic, which repeatedly halves the fetch limit) may otherwise compute an invalid one.

    Args:
        top (int): the requested top value.
        valid_values (tuple): the API-accepted values for top, per the public API schema.

    Returns:
        int: the closest valid value not exceeding top, or the smallest valid value if top is below all of them.
    """
    valid_values_at_or_below_requested = [value for value in valid_values if value <= top]
    return max(valid_values_at_or_below_requested) if valid_values_at_or_below_requested else min(valid_values)


class Client(BaseClient):
    API_VERSION = "v3.0"

    def __init__(self, base_url: str, api_key: str, proxy: bool, verify: bool):
        self.base_url = base_url
        self.api_key = api_key

        super().__init__(base_url=base_url, proxy=proxy, verify=verify)

    def http_request(
        self,
        url_suffix: str | None = None,
        method: str = "GET",
        params: dict | None = None,
        headers: dict | None = None,
        next_link: str | None = None,
    ) -> Any:
        """
        Implements a generic http request to Trend Micro Vision One api.

        Args:
            url_suffix (str): The URL suffix for the api endpoint.
            method (str): the method of the api endpoint.
            params (dict): query parameters for the api request.
            headers (dict): any custom headers for the api request.
            next_link (str): the next link for the api request (used mainly for pagination)
        """
        request_headers = dict(headers or {})
        request_headers.setdefault("Authorization", f"Bearer {self.api_key}")
        request_headers["User-Agent"] = USER_AGENT

        url = next_link or f"{self.base_url}/{self.API_VERSION}{url_suffix}"
        demisto.info(f"Sending the http request to {url=} with {params=}")

        return self._http_request(
            method=method,
            full_url=url,
            params=params,
            headers=request_headers,
            retries=API_RETRIES,
            status_list_to_retry=RETRY_STATUS_CODE_LIST,
            backoff_factor=API_BACKOFF_FACTOR,
            backoff_jitter=BACKOFF_JITTER,
        )

    def get_logs(
        self,
        url_suffix: str,
        method: str = "GET",
        params: dict | None = None,
        headers: dict | None = None,
        limit: int = DEFAULT_MAX_LIMIT,
        next_link: str | None = None,
    ) -> tuple[List[dict], str | None, bool]:
        """
        Implements a generic method with pagination to retrieve logs from trend micro vision one.

        Args:
            url_suffix (str): the URL suffix for the api endpoint.
            method (str): the method of the api endpoint.
            params (dict): query parameters for the api request.
            headers (dict): any custom headers for the api request.
            limit (str): the maximum number of events to retrieve.
            next_link (str): the next link to continue pagination

        Returns:
            tuple[List[dict], str | None, bool]: List of logs, next pagination link, boolean to indicate if new query.
        """
        logs: List[dict] = []

        is_new_query: bool = False
        if next_link:
            try:
                demisto.debug(f"Sending pagination request using {next_link=}")
                response = self.http_request(method=method, headers=headers, next_link=next_link)
            except DemistoException as e:
                if "request token expired" in str(e).casefold():
                    demisto.debug(f"Generating a new query after getting error: {str(e)}")
                    response = self.http_request(url_suffix=url_suffix, method=method, params=params, headers=headers)
                    is_new_query = True
                else:
                    raise

        else:
            response = self.http_request(url_suffix=url_suffix, method=method, params=params, headers=headers)

        current_items = response.get("items") or []
        demisto.debug(f"Received {len(current_items)} items with {url_suffix=} and {params=}")
        logs.extend(current_items)

        while (new_next_link := response.get("nextLink")) and len(logs) < limit:
            response = self.http_request(method=method, headers=headers, next_link=new_next_link)
            current_items = response.get("items") or []
            demisto.debug(f"Received {len(current_items)} items via {new_next_link=}")
            logs.extend(current_items)

        log_type, created_time_field = URL_SUFFIX_TO_EVENT_TYPE_AND_CREATED_TIME_FIELD[url_suffix]

        if log_type not in (LogTypes.OBSERVED_ATTACK_TECHNIQUES.value, LogTypes.SEARCH_DETECTIONS.value) or not new_next_link:
            # only limit cases where the logs are in ascending order in order not to lose part of events of nextLink
            # if there is no next link, limit the logs as there is no chance we would lose events
            logs = logs[:limit]

        if url_suffix == UrlSuffixes.SEARCH_DETECTIONS.value:
            for log in logs:
                if log_time := log.get(created_time_field):
                    log[created_time_field] = timestamp_to_datestring(timestamp=log_time, date_format=DATE_FORMAT, is_utc=True)

        for log in logs:
            log["event_type"] = log_type
            if log_time := log.get(created_time_field):
                log["_time"] = log_time

        return logs, new_next_link, is_new_query

    def get_workbench_logs(
        self,
        start_datetime: str,
        end_datetime: str | None = None,
        order_by: str = "createdDateTime asc",
        limit: int = DEFAULT_MAX_LIMIT,
    ) -> List[dict]:
        """
        Get the workbench logs.

        docs:
        https://automation.trendmicro.com/xdr/api-v3#tag/Workbench

        Args:
            start_datetime (str): Datetime in ISO 8601 format (yyyy-MM-ddThh:mm:ssZ in UTC) that indicates the start
                                  of the data retrieval time range.
            end_datetime (str): Datetime in ISO 8601 format (yyyy-MM-ddThh:mm:ssZ in UTC) that indicates the end
                                of the data retrieval time range.
            order_by (str): Parameter to be used for sorting records. Records are returned in descending
                            order by default.
            limit (int): the maximum number of workbench events to retrieve.

        Returns:
            List[Dict]: The workbench events that were found.
        """
        # will retrieve all the events that are more or equal to start_datetime, does not support miliseconds
        params = {"startDateTime": start_datetime, "orderBy": order_by}

        if end_datetime:
            params["endDateTime"] = end_datetime

        workbench_logs, *_ = self.get_logs(url_suffix=UrlSuffixes.WORKBENCH.value, params=params, limit=limit)

        return workbench_logs

    def get_observed_attack_techniques_logs(
        self,
        detected_start_datetime: str = "",
        detected_end_datetime: str = "",
        top: int = OAT_MAX_TOP,
        limit: int = DEFAULT_MAX_LIMIT,
        next_link: str | None = None,
    ) -> tuple[List[dict], str | None, bool]:
        """
        Get the observed attack techniques logs.

        docs:
        https://automation.trendmicro.com/xdr/api-v3#tag/Observed-Attack-Techniques/paths/~1v3.0~1oat~1detections/get

        Note: The data retrieval time range cannot be greater than 365 days.

        Args:
            detected_start_datetime (str): Timestamp in ISO 8601 format that indicates the start of the event detection
                                           data retrieval time range. If no value is specified, detectedStartDateTime
                                           defaults to 1 hour before the time the request is made.
            detected_end_datetime (str): Timestamp in ISO 8601 format that indicates the end of the event
                                         detection data retrieval time range. If no value is specified,
                                         detectedEndDateTime defaults to the time the request is made.
            top (int): Number of records displayed on a single page. Per the API schema, only 50, 100 or 200
                       are accepted; values outside this set are clamped to the closest valid value.
            limit (int): the maximum number of observed attack techniques logs to retrieve.
            next_link (str): the next link for the api request (used mainly for pagination).

        Returns:
            tuple[List[dict], str | None, bool]: List of logs, next pagination link, boolean to indicate if new query.
        """
        # the API only accepts top values of 50/100/200 (see OAT_TOP_VALID_VALUES) - any other value is rejected,
        # so clamp it to the closest valid value that does not exceed the requested one (never below the minimum).
        top = clamp_to_valid_top(top, OAT_TOP_VALID_VALUES)
        # will retrieve all the events that are more or equal to detected_start_datetime, does not support milliseconds
        # returns in descending order by default and cannot be changed
        # will retrieve all the events that are less than detected_end_datetime and not less equal
        # The data retrieval time range cannot be greater than 365 days.
        return self.get_logs(
            url_suffix=UrlSuffixes.OBSERVED_ATTACK_TECHNIQUES.value,
            params={"detectedStartDateTime": detected_start_datetime, "detectedEndDateTime": detected_end_datetime, "top": top},
            limit=limit,
            next_link=next_link,
        )

    def get_search_detection_logs(
        self,
        start_datetime: str = "",
        end_datetime: str | None = None,
        top: int = DEFAULT_MAX_LIMIT,
        limit: int = DEFAULT_MAX_LIMIT,
        next_link: str | None = None,
    ) -> tuple[List[dict], str | None, bool]:
        """
        Get the search detection logs.

        docs:
        https://automation.trendmicro.com/xdr/api-v3#tag/Search/paths/~1v3.0~1search~1detections/get

        Args:
            start_datetime (str): Timestamp in ISO 8601 format that indicates the start of the data retrieval range.
            end_datetime (str): Timestamp in ISO 8601 format that indicates the end of the data retrieval time range.
                                If no value is specified, 'endDateTime' defaults to the time the request is made.
            top (int): Number of records displayed on a page. Per the API schema (ase-top), only 50, 100, 500,
                       1000 or 5000 are accepted; values outside this set are clamped to the closest valid value.
            limit (int): the maximum number of search detection logs to retrieve.
            next_link (str): the next link for the api request (used mainly for pagination).

        Returns:
            tuple[List[dict], str | None, bool]: List of logs, next pagination link, boolean to indicate if new query.
        """
        # the API only accepts specific top values (see SEARCH_DETECTIONS_TOP_VALID_VALUES) - any other value is
        # rejected. `top` here is derived from the fetch limit, which can end up as an arbitrary value (e.g. after
        # the fetch timeout backoff logic halves it repeatedly), so clamp it to stay schema-compliant.
        top = clamp_to_valid_top(top, SEARCH_DETECTIONS_TOP_VALID_VALUES)
        # will retrieve all the events that are more or equal to detected_start_datetime, does not support miliseconds
        # will retrieve all the events that are less or equal to end_datetime
        params = {"startDateTime": start_datetime, "top": top}

        if end_datetime:
            params["endDateTime"] = end_datetime

        return self.get_logs(
            url_suffix=UrlSuffixes.SEARCH_DETECTIONS.value,
            params=params,
            limit=limit,
            headers={"TMV1-Query": "*", "Authorization": f"Bearer {self.api_key}"},
            next_link=next_link,
        )

    def get_audit_logs(
        self,
        start_datetime: str,
        end_datetime: str | None = None,
        order_by: str = "loggedDateTime asc",
        top: int = 200,
        limit: int = DEFAULT_MAX_LIMIT,
    ) -> List[dict]:
        """
        Get the audit logs.

        docs:
        https://automation.trendmicro.com/xdr/api-v3#tag/Audit-Logs

        Note:
            start_datetime: You can retrieve data for response tasks that were created no later than 180 days ago.

        Args:
            start_datetime (str): Timestamp in ISO 8601 format that indicates the start of the data retrieval range.
                                  You can retrieve data for response tasks that were created no later than 180 days ago.
            end_datetime (str): Timestamp in ISO 8601 format that indicates the end of the data retrieval time range.
                                If no value is specified, 'endDateTime' defaults to the time the request is made.
            order_by (str): Parameter that allows you to sort the retrieved search results in ascending or
                            descending order. If no order is specified, the results are shown in ascending order.
            top (int): Number of records displayed on a page.
            limit (int): the maximum number of audit logs to retrieve.

        Returns:
            List[Dict]: The audit logs that were found.
        """
        # will retrieve all the events that are only more or equal than detected_start_datetime, does not support miliseconds
        # start_datetime can be maximum 180 days ago
        params = {"startDateTime": start_datetime, "top": top, "orderBy": order_by}

        if end_datetime:
            params["endDateTime"] = end_datetime

        audit_logs, *_ = self.get_logs(
            url_suffix=UrlSuffixes.AUDIT.value,
            params=params,
            limit=limit,
        )

        return audit_logs


""" HELPER FUNCTIONS """


def get_datetime_range(
    last_run_time: str | None,
    first_fetch: str,
    log_type_time_field_name: str,
    date_format: str = DATE_FORMAT,
    max_window_minutes: int | None = None,
) -> tuple[str, str]:
    """
    Get a datetime range for any log type.

    Args:
        last_run_time (str): The time that is saved in the log for a specific log.
        first_fetch (str): First fetch time.
        log_type_time_field_name (str): the name of the field in the last run for a specific log type.
        date_format (str): The date format.
        max_window_minutes (int | None): if set, the end time is capped to start time + this many minutes.

    Returns:
        Tuple[str, str]: start time and end time
    """
    demisto.info(f"Getting start and end time using {last_run_time=} and {first_fetch=} for {log_type_time_field_name=}")
    now = get_current_time()

    if last_run_time:
        last_run_time_datetime = dateparser.parse(  # type: ignore[assignment]
            last_run_time, settings={"TIMEZONE": "UTC", "RETURN_AS_TIMEZONE_AWARE": True}
        )
    else:
        last_run_time_datetime = dateparser.parse(  # type: ignore[no-redef]
            first_fetch, settings={"TIMEZONE": "UTC", "RETURN_AS_TIMEZONE_AWARE": True}
        )

    last_run_time_before_parse = last_run_time_datetime.strftime(date_format)  # type: ignore[union-attr]
    demisto.info(f"{last_run_time_before_parse=}")

    if log_type_time_field_name == LastRunLogsStartTimeFields.AUDIT.value and now - last_run_time_datetime > timedelta(days=180):
        # cannot retrieve audit logs that are older than 180 days.
        last_run_time_datetime = dateparser.parse(  # type: ignore[assignment]
            "180 days ago", settings={"TIMEZONE": "UTC", "RETURN_AS_TIMEZONE_AWARE": True}
        )

    if log_type_time_field_name == LastRunLogsStartTimeFields.OBSERVED_ATTACK_TECHNIQUES.value:
        # Note: The data retrieval time range cannot be greater than 365 days for oat logs,
        # it cannot exceed datetime.now, otherwise the api will return 400
        one_year_from_last_run_time = last_run_time_datetime + timedelta(  # type: ignore[operator]
            days=ONE_YEAR  # type: ignore[operator]
        )
        end_time_datetime = min(one_year_from_last_run_time, now)
    else:
        end_time_datetime = now

    if max_window_minutes:
        window_end_time_datetime: datetime = last_run_time_datetime + timedelta(minutes=max_window_minutes)  # type: ignore[operator,assignment]
        if window_end_time_datetime < end_time_datetime:
            demisto.debug(
                f"Capping the end time of {log_type_time_field_name=} to {max_window_minutes=} minutes after the start "
                f"time: {window_end_time_datetime.strftime(date_format)} instead of {end_time_datetime.strftime(date_format)}"
            )
            end_time_datetime = window_end_time_datetime

    start_time, end_time = (
        last_run_time_datetime.strftime(date_format),  # type: ignore[union-attr]
        end_time_datetime.strftime(date_format),  # type: ignore[union-attr]
    )
    demisto.info(f"Got {start_time=} and {end_time=} for {log_type_time_field_name=}")
    return start_time, end_time


def get_latest_log_created_time(
    logs: List[dict],
    log_type: str,
    created_time_field: str = "_time",
    date_format: str = DATE_FORMAT,
) -> str:
    """
    Get the time of the latest or earliest occurred log from a list of logs.

    Args:
        logs (list[dict]): A list of logs.
        created_time_field (str): The created time field for the logs.
        log_type (str): The log type for debugging purposes.
        date_format (str): The date format.

    Returns:
        str: The time of the latest occurred log, empty string if there aren't any logs.
    """
    if logs:
        latest_log_time = max(logs, key=lambda log: datetime.strptime(log[created_time_field], date_format))[created_time_field]
        demisto.info(f"{latest_log_time=} for {log_type=}")
        return latest_log_time

    demisto.info(f"No logs found for {log_type=}")
    return ""


def get_all_latest_logs_ids(
    logs: List[dict],
    log_type: str,
    log_id_field_name: str,
    log_created_time_field_name: str = "_time",
    date_format: str = DATE_FORMAT,
    latest_log_time: str = None,
) -> tuple[List[str], str]:
    """
    Get all the logs that their time is equal to the last or earliest log that occurred.

    Args:
        logs (list): a list of logs.
        log_type (str): the log type
        log_id_field_name (str): the id field name of the log type
        log_created_time_field_name (str): the created time field of the log
        date_format (str): the date format of the logs
        latest_log_time (str): the latest log time from the logs list

    Returns: all the logs their created time is equal to the latest created time log & latest log time

    """
    latest_occurred_time_log = latest_log_time or get_latest_log_created_time(
        logs=logs, log_type=log_type, created_time_field=log_created_time_field_name, date_format=date_format
    )

    # if there aren't any new logs, no need to cache anything
    if not latest_occurred_time_log:
        return [], latest_occurred_time_log

    latest_occurred_time_log_ids: Set[str] = set()

    for log in logs:
        if log.get(log_created_time_field_name) == latest_occurred_time_log and (log_id := log.get(log_id_field_name)):
            latest_occurred_time_log_ids.add(log_id)

    demisto.debug(f"{latest_occurred_time_log_ids=} for {log_type=}")
    return list(latest_occurred_time_log_ids), latest_occurred_time_log


def dedup_fetched_logs(
    logs: List[dict], last_run: dict, log_id_field_name: str, log_cache_last_run_name_field_name: str, log_type: str
) -> List[dict]:
    """
    Retrieve a list of all the logs that were not fetched yet.

    Args:
        logs (list): a list of logs.
        last_run (dict): the last run object.
        log_id_field_name (str): the id field name of the log type
        log_cache_last_run_name_field_name (str): the name of the field that saves IDs of the logs in the last run
        log_type (str): the log type

    Returns: all the logs that were not fetched yet (which are not in the cache of the last run)
    """
    last_run_found_logs = set(last_run.get(log_cache_last_run_name_field_name) or [])

    un_fetched_logs = []
    already_fetched_log_ids = []

    # log one summary line instead of one line per log: each demisto.debug call is a round trip to the server
    # (about 25ms), so per-log lines added about 25 seconds per 1000 logs to every fetch
    for log in logs:
        log_id = log.get(log_id_field_name)
        if log_id in last_run_found_logs:
            already_fetched_log_ids.append(log_id)
        else:
            un_fetched_logs.append(log)

    demisto.debug(
        f"{log_type=}: {len(un_fetched_logs)} new logs of {len(logs)}, skipped {len(already_fetched_log_ids)} already "
        f"fetched logs: {already_fetched_log_ids}"
    )
    return un_fetched_logs


def get_dedup_logs(
    logs: List[Dict],
    last_run: Dict,
    log_cache_last_run_name_field_name: str,
    log_type: str,
    date_format: str = DATE_FORMAT,
    latest_log_time: str = None,
) -> tuple[List[Dict], List[str], str]:
    """
    dedup the logs and returns the IDs of all the latest logs.

    Args:
        logs (list): a list of logs.
        last_run (dict): the last run object.
        log_cache_last_run_name_field_name (str): the name of the field that saves IDs of the logs in the last run
        log_type (str): the log type
        date_format (str): the date format
        latest_log_time (str): latest log time for dedup

    Returns:
        tuple: dudped logs, new log ids for next dedup, latest time of the logs
    """
    logs = dedup_fetched_logs(
        logs=logs,
        last_run=last_run,
        log_id_field_name="uuid",
        log_cache_last_run_name_field_name=log_cache_last_run_name_field_name,
        log_type=log_type,
    )

    dedup_log_ids, latest_log_time = get_all_latest_logs_ids(
        logs=logs, log_type=log_type, log_id_field_name="uuid", date_format=date_format, latest_log_time=latest_log_time
    )

    return logs, dedup_log_ids, latest_log_time


def is_search_query_limit_error(error: Exception) -> bool:
    """
    Check whether Vision One rejected a Search Detections page because the query went past its record limit.

    Args:
        error (Exception): the error raised by the http request.

    Returns:
        bool: True for the 400 "Unsupported" (6000408) error.
    """
    error_text = str(error)
    return "[400]" in error_text and SEARCH_QUERY_LIMIT_ERROR_CODE in error_text


def compute_next_search_detection_window_minutes(window_start_time: str, window_end_time: str, record_count: int) -> int:
    """
    Size the next Search Detections window from the record density of the window that just finished, so the
    next query is expected to hold about SEARCH_DETECTIONS_TARGET_RECORDS_PER_WINDOW records.
    The window can shrink without limit, but grows to at most twice the length of the finished window. A quiet
    window followed by a busy period would otherwise jump straight to a huge window, and an overshoot past
    SEARCH_DETECTIONS_MAX_RECORDS_PER_QUERY is only detected after up to 100,000 records, which are then re-fetched.

    Args:
        window_start_time (str): start of the finished window (DATE_FORMAT).
        window_end_time (str): end of the finished window (DATE_FORMAT).
        record_count (int): number of records received for the finished window.

    Returns:
        int: the next window size in minutes, between SEARCH_DETECTIONS_MIN_WINDOW_MINUTES and
             SEARCH_DETECTIONS_MAX_WINDOW_MINUTES.
    """
    window_seconds = (
        datetime.strptime(window_end_time, DATE_FORMAT) - datetime.strptime(window_start_time, DATE_FORMAT)
    ).total_seconds()
    if record_count <= 0 or window_seconds <= 0:
        next_window_minutes = SEARCH_DETECTIONS_MAX_WINDOW_MINUTES
    else:
        records_per_minute = record_count / (window_seconds / 60)
        next_window_minutes = int(SEARCH_DETECTIONS_TARGET_RECORDS_PER_WINDOW / records_per_minute)
    next_window_minutes = min(next_window_minutes, int(2 * window_seconds / 60))

    next_window_minutes = max(
        SEARCH_DETECTIONS_MIN_WINDOW_MINUTES, min(SEARCH_DETECTIONS_MAX_WINDOW_MINUTES, next_window_minutes)
    )
    demisto.info(
        f"Search detections window [{window_start_time}, {window_end_time}] ({window_seconds:.0f}s) had {record_count} "
        f"records, next window will be {next_window_minutes} minutes"
    )
    return next_window_minutes


def get_workbench_logs(
    client: Client,
    first_fetch: str,
    last_run: dict,
    limit: int = DEFAULT_MAX_LIMIT,
    date_format: str = DATE_FORMAT,
) -> tuple[List[dict], dict]:
    """
    Get the workbench logs.

    Args:
        client (Client): the client object.
        first_fetch (str): the first fetch time.
        last_run (dict): the last run object
        limit (int): the maximum number of workbench logs to return.
        date_format (str): the date format.

    Returns:
        Tuple[List[Dict], Dict]: workbench logs & updated last run
    """

    def parse_workbench_logs(_workbench_logs):
        for _log in _workbench_logs:
            for _entity in (_log.get("impactScope") or {}).get("entities") or []:
                if (related_entities := _entity.get("relatedEntities")) and isinstance(related_entities, list):
                    _entity["relatedEntities"] = ",".join(related_entities)
                if (provenance := _entity.get("provenance")) and isinstance(provenance, list):
                    _entity["provenance"] = ",".join(provenance)
                if (
                    (entity_value := _entity.get("entityValue"))
                    and isinstance(entity_value, dict)
                    and (_ips := entity_value.get("ips"))
                    and isinstance(_ips, list)
                ):
                    entity_value["ips"] = ",".join(_ips)

    workbench_cache_time_field_name = LastRunTimeCacheTimeFieldNames.WORKBENCH.value
    workbench_log_type = LogTypes.WORKBENCH.value
    workbench_log_last_run_time = LastRunLogsStartTimeFields.WORKBENCH.value

    start_time, _ = get_datetime_range(
        last_run_time=last_run.get(workbench_log_last_run_time),
        first_fetch=first_fetch,
        log_type_time_field_name=workbench_log_last_run_time,
        date_format=date_format,
    )

    workbench_logs = client.get_workbench_logs(
        start_datetime=start_time, limit=limit + len(last_run.get(workbench_cache_time_field_name, []))
    )

    workbench_logs = dedup_fetched_logs(
        logs=workbench_logs,
        last_run=last_run,
        log_id_field_name="id",
        log_cache_last_run_name_field_name=workbench_cache_time_field_name,
        log_type=workbench_log_type,
    )

    latest_occurred_workbench_log_ids, latest_log_time = get_all_latest_logs_ids(
        logs=workbench_logs, log_type=workbench_log_type, log_id_field_name="id", date_format=DATE_FORMAT
    )
    parse_workbench_logs(workbench_logs)

    latest_workbench_log_time = latest_log_time or (
        dateparser.parse(start_time) + timedelta(seconds=1)  # type: ignore
    ).strftime(DATE_FORMAT)  # type: ignore

    workbench_updated_last_run = {
        workbench_log_last_run_time: latest_workbench_log_time,
        workbench_cache_time_field_name: latest_occurred_workbench_log_ids,
    }

    fetched_workbench_log_ids = [(_log.get("id"), _log.get("_time")) for _log in workbench_logs if _log.get("id")]

    demisto.debug(f"{len(fetched_workbench_log_ids)=}")
    demisto.info(f"{workbench_updated_last_run=}")
    return workbench_logs, workbench_updated_last_run


def get_observed_attack_techniques_logs(
    client: Client,
    first_fetch: str,
    last_run: dict,
    limit: int = DEFAULT_MAX_LIMIT,
    date_format: str = DATE_FORMAT,
) -> tuple[List[dict], dict]:
    """
    Get the observed attack techniques logs.

    Args:
        client (Client): the client object
        first_fetch (str): the first fetch time
        last_run (dict): last run time object
        limit (int): the maximum number of observed attack techniques logs to return.
        date_format (str): the date format.

    Returns:
        Tuple[List[Dict], Dict]: observed attack techniques logs & updated last run.
    """

    def parse_observed_attack_techniques_logs(_observed_attack_techniques_logs):
        for log in _observed_attack_techniques_logs:
            if filters := log.get("filters") or []:
                for _filter in filters:
                    if (mitre_tactic_ids := _filter.get("mitreTacticIds")) and isinstance(mitre_tactic_ids, list):
                        _filter["mitreTacticIds"] = ",".join(mitre_tactic_ids)
                    if (mitre_technique_ids := _filter.get("mitreTechniqueIds")) and isinstance(mitre_technique_ids, list):
                        _filter["mitreTechniqueIds"] = ",".join(mitre_technique_ids)

    observed_attack_technique_log_type = LogTypes.OBSERVED_ATTACK_TECHNIQUES.value
    observed_attack_technique_start_run_time = LastRunLogsStartTimeFields.OBSERVED_ATTACK_TECHNIQUES.value
    observed_attack_technique_next_link = LastRunLogsNextLink.OBSERVED_ATTACK_TECHNIQUES.value
    observed_attack_technique_window_end_time = LastRunLogsWindowEndTime.OBSERVED_ATTACK_TECHNIQUES.value
    observed_attack_technique_dedup = LastRunTimeCacheTimeFieldNames.OBSERVED_ATTACK_TECHNIQUES_DEDUP.value
    observed_attack_technique_pagination = LastRunTimeCacheTimeFieldNames.OBSERVED_ATTACK_TECHNIQUES_PAGINATION.value

    last_run_next_link = last_run.get(observed_attack_technique_next_link)
    last_run_start_time = last_run.get(observed_attack_technique_start_run_time)
    last_run_window_end_time = last_run.get(observed_attack_technique_window_end_time)
    dedup_log_ids = last_run.get(observed_attack_technique_dedup) or []
    pagination_log_ids = last_run.get(observed_attack_technique_pagination) or []

    start_time, end_time = get_datetime_range(
        last_run_time=last_run_start_time,
        first_fetch=first_fetch,
        log_type_time_field_name=observed_attack_technique_start_run_time,
        date_format=date_format,
    )

    observed_attack_techniques_logs, new_next_link, is_new_query = client.get_observed_attack_techniques_logs(
        detected_start_datetime=start_time,
        detected_end_datetime=end_time,
        next_link=last_run_next_link,
        limit=limit,
    )
    demisto.debug(
        f"Got {len(observed_attack_techniques_logs)} {observed_attack_technique_log_type} logs before deduplication. "
        f"{is_new_query=}, {new_next_link=}"
    )
    # the API returns OAT events newest-first, so the [detected_start_datetime, detected_end_datetime] window is only
    # fully covered once its nextLink chain is completely drained. `is_pagination_continuation` distinguishes an
    # in-progress chain from a brand new (or expired-token-restarted) query.
    is_pagination_continuation = bool(last_run_next_link) and not is_new_query

    if is_pagination_continuation:
        demisto.debug(f"Running deduplication in pagination mode on {observed_attack_technique_log_type} logs")
        observed_attack_techniques_logs, subsequent_pagination_log_ids, _ = get_dedup_logs(
            logs=observed_attack_techniques_logs,
            last_run=last_run,
            log_cache_last_run_name_field_name=observed_attack_technique_pagination,
            log_type=observed_attack_technique_log_type,
            date_format=date_format,
            latest_log_time=last_run_start_time,
        )
        # save in cache logs for subsequent pagination(s) in case they have the latest log time
        # handle cases where the amount of logs that happened at the same time is larger than the page size
        if subsequent_pagination_log_ids:
            pagination_log_ids.extend(subsequent_pagination_log_ids)
        # keep the window end time anchored to when this pagination chain originally started.
        # if it wasn't tracked yet (e.g. right after upgrading mid-chain), leave it unknown rather than
        # falling back to the freshly recomputed "now" - doing so would reintroduce the very bug being fixed
        window_end_time = last_run_window_end_time
        demisto.debug(
            f"Pagination continuation for {observed_attack_technique_log_type}: carrying window_end_time={window_end_time!r}"
        )

    else:
        demisto.debug(f"Running deduplication in new query mode on {observed_attack_technique_log_type} logs")
        observed_attack_techniques_logs, dedup_log_ids, _ = get_dedup_logs(
            logs=observed_attack_techniques_logs,
            last_run=last_run,
            log_cache_last_run_name_field_name=observed_attack_technique_dedup,
            log_type=observed_attack_technique_log_type,
            date_format=date_format,
        )
        # (re)starting a new query (fresh window, or restarted after an expired pagination token):
        # anchor the window end time to the end time used for this fresh query
        window_end_time = end_time
        demisto.debug(f"New query for {observed_attack_technique_log_type}: anchoring window_end_time={window_end_time!r}")

    fetched_observed_attack_technique_logs_ids = [
        (_log.get("uuid"), _log.get("_time")) for _log in observed_attack_techniques_logs if _log.get("uuid")
    ]

    if new_next_link:
        # save in cache the latest log ids from the first page
        if not last_run_next_link:
            pagination_log_ids = dedup_log_ids
        # always update the next link
        last_run_next_link = new_next_link
        # pagination not finished yet: pin the checkpoint to this (possibly just-started) window's own
        # start time. Do NOT advance it based on a log timestamp - an interrupted or expired-token-restarted
        # continuation could otherwise skip over older, not-yet-fetched backlog events.
        last_run_start_time = start_time
        demisto.debug(
            f"Pagination unfinished for {observed_attack_technique_log_type}: "
            f"keeping checkpoint at start_time={last_run_start_time!r}"
        )
    else:
        if last_run_next_link:
            # pagination is over
            dedup_log_ids = pagination_log_ids
            demisto.info(
                f"pagination is over, received in the last page "
                f"the following log ids: {fetched_observed_attack_technique_logs_ids}"
            )
        last_run_next_link = ""
        if window_end_time:
            # the whole [start_time, window_end_time] range has now been fully fetched, safe to advance the
            # checkpoint to the window's real end time (rather than to a log timestamp, which is unreliable
            # since the log source is returned newest-first)
            last_run_start_time = window_end_time
        # else: the window's true end time is unknown (e.g. right after upgrading mid-chain) - keep the
        # checkpoint frozen; it will safely advance once a window's end time is tracked end-to-end
        demisto.debug(
            f"Pagination finished for {observed_attack_technique_log_type}: "
            f"advancing checkpoint to window_end_time={window_end_time!r} -> {last_run_start_time!r}"
        )
        window_end_time = ""

    parse_observed_attack_techniques_logs(observed_attack_techniques_logs)

    observed_attack_techniques_updated_last_run = {
        observed_attack_technique_start_run_time: last_run_start_time,
        observed_attack_technique_dedup: dedup_log_ids,
        observed_attack_technique_pagination: pagination_log_ids,
        observed_attack_technique_next_link: last_run_next_link,
        observed_attack_technique_window_end_time: window_end_time,
    }

    demisto.debug(f"{len(fetched_observed_attack_technique_logs_ids)=}")
    demisto.info(f"{observed_attack_techniques_updated_last_run=}")
    return observed_attack_techniques_logs, observed_attack_techniques_updated_last_run


def _restart_search_detection_query(
    client: Client, first_fetch: str, date_format: str, limit: int, checkpoint: str | None, window_minutes: int
) -> tuple[list[dict], str | None, str, str, int]:
    """
    Start a new Search Detections query from the checkpoint over half the previous window, after the stored
    nextLink went past the API's per-query record limit (it can never succeed).
    Events already fetched from the dropped chain will be re-fetched (duplicates), never lost.

    Returns:
        tuple: the logs and nextLink of the new query, its start and end time, and the new window size in minutes.
    """
    new_window_minutes = max(SEARCH_DETECTIONS_MIN_WINDOW_MINUTES, window_minutes // 2)
    start_time, end_time = get_datetime_range(
        last_run_time=checkpoint,
        first_fetch=first_fetch,
        log_type_time_field_name=LastRunLogsStartTimeFields.SEARCH_DETECTIONS.value,
        date_format=date_format,
        max_window_minutes=new_window_minutes,
    )
    demisto.info(
        f"Restarting search detections from checkpoint {checkpoint!r} with the window reduced from {window_minutes} to "
        f"{new_window_minutes} minutes: [{start_time}, {end_time}]."
    )
    search_detection_logs, new_next_link, _ = client.get_search_detection_logs(
        start_datetime=start_time, end_datetime=end_time, top=limit, limit=limit
    )
    return search_detection_logs, new_next_link, start_time, end_time, new_window_minutes


def get_search_detection_logs(
    client: Client,
    first_fetch: str,
    last_run: dict,
    limit: int = DEFAULT_MAX_LIMIT,
    date_format: str = DATE_FORMAT,
) -> tuple[List[dict], dict]:
    """
    Get the search detection logs.

    Args:
        client (Client): the client object
        first_fetch (str): the first fetch time
        last_run (dict): last run time object
        limit (int): the maximum number of search detection logs to return.
        date_format (str): the date format.

    Returns:
        Tuple[List[Dict], Dict]: search detection logs & updated last run time
    """

    def parse_search_detection_logs(_search_detection_logs):
        for _log in _search_detection_logs:
            # add the None to any field that does not exist because of a bug in xsiam.
            for field in [
                "actResult",
                "app",
                "blocking",
                "cat",
                "component",
                "deviceProcessName",
                "processName",
                "deviceMacAddress",
                "endpointMacAddress",
                "interestedMacAddress",
                "dhost",
                "domainName",
                "endpointHostName",
                "hostName",
                "endpointIp",
                "fileName",
                "filePath",
                "fileSize",
                "httpReferer",
                "malType",
                "mitreMapping",
                "objectCmd",
                "processCmd",
                "objectFileName",
                "objectName",
                "processSigner",
                "request",
                "requestClientApplication",
                "threatName",
                "mDevice",
                "src",
            ]:
                if field not in _log:
                    _log[field] = None

    search_detections_log_type = LogTypes.SEARCH_DETECTIONS.value
    search_detection_start_run_time = LastRunLogsStartTimeFields.SEARCH_DETECTIONS.value
    search_detection_next_link = LastRunLogsNextLink.SEARCH_DETECTIONS.value
    search_detection_window_end_time = LastRunLogsWindowEndTime.SEARCH_DETECTIONS.value
    search_detection_dedup = LastRunTimeCacheTimeFieldNames.SEARCH_DETECTIONS_DEDUP.value
    search_detection_pagination = LastRunTimeCacheTimeFieldNames.SEARCH_DETECTIONS_PAGINATION.value

    search_detection_window_minutes = LAST_RUN_SEARCH_DETECTIONS_WINDOW_MINUTES
    search_detection_window_fetched_count = LAST_RUN_SEARCH_DETECTIONS_WINDOW_FETCHED_COUNT

    last_run_next_link = last_run.get(search_detection_next_link)
    last_run_start_time = last_run.get(search_detection_start_run_time)
    last_run_window_end_time = last_run.get(search_detection_window_end_time)
    dedup_log_ids = last_run.get(search_detection_dedup) or []
    pagination_log_ids = last_run.get(search_detection_pagination) or []
    window_minutes = last_run.get(search_detection_window_minutes) or SEARCH_DETECTIONS_DEFAULT_WINDOW_MINUTES
    window_fetched_count = last_run.get(search_detection_window_fetched_count) or 0
    demisto.debug(
        f"{search_detections_log_type} state: checkpoint={last_run_start_time!r}, {window_minutes=}, "
        f"{window_fetched_count=}, window_end_time={last_run_window_end_time!r}, has_next_link={bool(last_run_next_link)}"
    )

    start_time, end_time = get_datetime_range(
        last_run_time=last_run_start_time,
        first_fetch=first_fetch,
        log_type_time_field_name=LastRunLogsStartTimeFields.SEARCH_DETECTIONS.value,
        date_format=date_format,
        max_window_minutes=window_minutes,
    )

    try:
        search_detection_logs, new_next_link, is_new_query = client.get_search_detection_logs(
            start_datetime=start_time,
            end_datetime=end_time,
            top=limit,
            next_link=last_run_next_link,
            limit=limit,
        )
    except DemistoException as error:
        if not (last_run_next_link and is_search_query_limit_error(error)):
            raise
        demisto.info(
            f"{search_detections_log_type} pagination hit the API limit of {SEARCH_DETECTIONS_MAX_RECORDS_PER_QUERY} records "
            f"per query after {window_fetched_count} records ({error}). Dropping the next link {last_run_next_link!r}."
        )
        # the dropped chain can never succeed; restart from the checkpoint over a smaller window. Events already
        # fetched from the dropped chain will be re-fetched (duplicates), never lost.
        search_detection_logs, new_next_link, start_time, end_time, window_minutes = _restart_search_detection_query(
            client=client,
            first_fetch=first_fetch,
            date_format=date_format,
            limit=limit,
            checkpoint=last_run_start_time,
            window_minutes=window_minutes,
        )
        last_run_next_link = ""
        is_new_query = True

    demisto.debug(
        f"Got {len(search_detection_logs)} {search_detections_log_type} logs before deduplication. "
        f"{is_new_query=}, {new_next_link=}"
    )
    # the API returns detections newest-first, so the retrieval window is only fully covered once its
    # nextLink chain is completely drained. `is_pagination_continuation` distinguishes an in-progress
    # chain from a brand new (or expired-token-restarted) query.
    is_pagination_continuation = bool(last_run_next_link) and not is_new_query
    # count the records the API returned for the current window, before dedup, to size the next window
    window_fetched_count = (window_fetched_count if is_pagination_continuation else 0) + len(search_detection_logs)
    demisto.debug(
        f"{search_detections_log_type}: {window_fetched_count} records received so far for window "
        f"[{start_time}, {last_run_window_end_time if is_pagination_continuation else end_time}]"
    )

    if is_pagination_continuation:
        demisto.debug(f"Running deduplication in pagination mode on {search_detections_log_type} logs")
        search_detection_logs, subsequent_pagination_log_ids, _ = get_dedup_logs(
            logs=search_detection_logs,
            last_run=last_run,
            log_cache_last_run_name_field_name=search_detection_pagination,
            log_type=search_detections_log_type,
            date_format=date_format,
            latest_log_time=last_run_start_time,
        )
        # save in cache logs for subsequent pagination(s) in case they have the latest log time
        if subsequent_pagination_log_ids:
            pagination_log_ids.extend(subsequent_pagination_log_ids)
        # keep the window end time anchored to when this pagination chain originally started.
        # if it wasn't tracked yet (e.g. right after upgrading mid-chain), leave it unknown rather than
        # falling back to the freshly recomputed "now" - doing so would reintroduce the very bug being fixed
        window_end_time = last_run_window_end_time
        demisto.debug(f"Pagination continuation for {search_detections_log_type}: carrying window_end_time={window_end_time!r}")

    else:
        demisto.debug(f"Running deduplication in new query mode on {search_detections_log_type} logs")
        search_detection_logs, dedup_log_ids, _ = get_dedup_logs(
            logs=search_detection_logs,
            last_run=last_run,
            log_cache_last_run_name_field_name=search_detection_dedup,
            log_type=search_detections_log_type,
            date_format=date_format,
        )
        # (re)starting a new query (fresh window, or restarted after an expired pagination token):
        # anchor the window end time to the end time used for this fresh query
        window_end_time = end_time
        demisto.debug(f"New query for {search_detections_log_type}: anchoring window_end_time={window_end_time!r}")

    fetched_search_detection_logs_ids = [
        (_log.get("uuid"), _log.get("_time")) for _log in search_detection_logs if _log.get("uuid")
    ]

    if new_next_link:
        # save in cache the latest log ids from first pagination
        if not last_run_next_link:
            pagination_log_ids = dedup_log_ids
        # always update the next link
        last_run_next_link = new_next_link
        # pagination not finished yet: pin the checkpoint to this (possibly just-started) window's own
        # start time. Do NOT advance it based on a log timestamp - an interrupted or expired-token-restarted
        # continuation could otherwise skip over older, not-yet-fetched backlog events.
        last_run_start_time = start_time
        demisto.debug(
            f"Pagination unfinished for {search_detections_log_type}: keeping checkpoint at start_time={last_run_start_time!r}"
        )
    else:
        if last_run_next_link:
            # pagination is over
            dedup_log_ids = pagination_log_ids
            demisto.info(
                f"pagination is over, received in the last page the following log ids: {fetched_search_detection_logs_ids}"
            )
        last_run_next_link = ""
        if window_end_time:
            # the whole [start_time, window_end_time] range has now been fully fetched, safe to advance the
            # checkpoint to the window's real end time (rather than to a log timestamp, which is unreliable
            # since the log source is returned newest-first)
            window_minutes = compute_next_search_detection_window_minutes(
                window_start_time=start_time, window_end_time=window_end_time, record_count=window_fetched_count
            )
            last_run_start_time = window_end_time
        # else: the window's true end time is unknown (e.g. right after upgrading mid-chain) - keep the
        # checkpoint frozen; it will safely advance once a window's end time is tracked end-to-end
        demisto.debug(
            f"Pagination finished for {search_detections_log_type}: "
            f"advancing checkpoint to window_end_time={window_end_time!r} -> {last_run_start_time!r}"
        )
        window_end_time = ""
        window_fetched_count = 0

    parse_search_detection_logs(search_detection_logs)

    search_detections_updated_last_run = {
        search_detection_start_run_time: last_run_start_time,
        search_detection_dedup: dedup_log_ids,
        search_detection_pagination: pagination_log_ids,
        search_detection_next_link: last_run_next_link,
        search_detection_window_end_time: window_end_time,
        search_detection_window_minutes: window_minutes,
        search_detection_window_fetched_count: window_fetched_count,
    }

    demisto.debug(f"{len(fetched_search_detection_logs_ids)=}")
    demisto.info(f"{search_detections_updated_last_run=}")
    return search_detection_logs, search_detections_updated_last_run


def get_audit_logs(
    client: Client,
    first_fetch: str,
    last_run: dict,
    limit: int = DEFAULT_MAX_LIMIT,
    date_format: str = DATE_FORMAT,
) -> tuple[List[dict], dict]:
    """
    Get the audit logs.

    Args:
        client (Client): the client object
        first_fetch (str): the first fetch time
        last_run (dict): the last run object
        limit (int): the maximum number of search detection logs to return.
        date_format (str): the date format.

    Returns:
        Tuple[List[Dict], Dict]: audit logs & last updated run
    """
    audit_cache_time_field_name = LastRunTimeCacheTimeFieldNames.AUDIT.value
    audit_log_type = LogTypes.AUDIT.value
    audit_log_last_run_time = LastRunLogsStartTimeFields.AUDIT.value

    start_time, end_time = get_datetime_range(
        last_run_time=last_run.get(audit_log_last_run_time),
        first_fetch=first_fetch,
        log_type_time_field_name=audit_log_last_run_time,
        date_format=date_format,
    )
    audit_logs = client.get_audit_logs(start_datetime=start_time, end_datetime=end_time, limit=limit)

    for log in audit_logs:
        # since there isn't real uuid in audit logs, we hash the entire audit log to create a unique id
        encoded_audit_log = json.dumps(log, sort_keys=True).encode()
        log["id"] = hashlib.sha256(encoded_audit_log).hexdigest()

    audit_logs = dedup_fetched_logs(
        logs=audit_logs,
        last_run=last_run,
        log_id_field_name="id",
        log_cache_last_run_name_field_name=audit_cache_time_field_name,
        log_type=audit_log_type,
    )

    latest_audit_log_ids, latest_log_time = get_all_latest_logs_ids(
        logs=audit_logs, log_type=audit_log_type, log_id_field_name="id", date_format=DATE_FORMAT
    )

    latest_audit_log_time = latest_log_time or (
        dateparser.parse(start_time) + timedelta(seconds=1)  # type: ignore
    ).strftime(DATE_FORMAT)  # type: ignore

    fetched_audit_logs_ids = [(_log.get("id"), _log.get("_time")) for _log in audit_logs if _log.get("id")]

    for log in audit_logs:
        # pop all the hashes used to find duplicates
        log.pop("id", None)

    audit_updated_last_run = {audit_log_last_run_time: latest_audit_log_time, audit_cache_time_field_name: latest_audit_log_ids}

    demisto.debug(f"{len(fetched_audit_logs_ids)=}")
    demisto.info(f"{audit_updated_last_run=}")
    return audit_logs, audit_updated_last_run


""" COMMAND FUNCTIONS """


def _commit_log_type(logs: list[dict], updated_last_run: dict, last_run: dict, log_type: str, persist: bool) -> None:
    """
    Push a fetched log type to XSIAM and immediately persist its checkpoint. Doing this per log type
    (instead of merging all types and sending once at the end) gives true partial progress: if one type
    fails, the others are already sent and their checkpoints saved, and memory only ever holds one type's
    events at a time (send_events_to_xsiam chunks internally).

    When persist is False (test-module), neither the events nor the checkpoint are committed, so running
    test-module does not mutate the fetch state.
    """
    if not persist:
        return
    if logs:
        send_events_to_xsiam(events=logs, vendor=VENDOR, product=PRODUCT)
        demisto.info(f"Pushed {len(logs)} {log_type} events to XSIAM")
    last_run.update(updated_last_run)
    demisto.setLastRun(last_run)


def get_backlog_reasons(
    last_run: dict,
    updated_observed_attack_technique_last_run: dict,
    updated_search_detection_last_run: dict,
    fetch_start_time: str,
) -> list[str]:
    """
    Get the reasons there are more events waiting to be fetched right away. Only OAT and Search Detections are
    checked, and only when this fetch committed their new state (their events were sent and their checkpoint saved),
    so a failing type never causes back-to-back fetches. Workbench and Audit are not checked: their checkpoint is the
    time of the latest log, so a quiet period would look like a backlog.

    Args:
        last_run (dict): the last run after this fetch, holding only committed state.
        updated_observed_attack_technique_last_run (dict): the OAT last run produced in this fetch.
        updated_search_detection_last_run (dict): the Search Detections last run produced in this fetch.
        fetch_start_time (str): the time this fetch started (DATE_FORMAT).

    Returns:
        list[str]: the reasons for triggering the next fetch immediately, empty if there is no backlog.
    """

    def is_committed(updated_last_run: dict) -> bool:
        return bool(updated_last_run) and all(last_run.get(key) == value for key, value in updated_last_run.items())

    reasons = []
    oat_committed = is_committed(updated_observed_attack_technique_last_run)
    search_detection_committed = is_committed(updated_search_detection_last_run)
    demisto.debug(f"Backlog check: {oat_committed=}, {search_detection_committed=}, {fetch_start_time=}")

    if oat_committed and updated_observed_attack_technique_last_run.get(LastRunLogsNextLink.OBSERVED_ATTACK_TECHNIQUES.value):
        reasons.append(f"{LogTypes.OBSERVED_ATTACK_TECHNIQUES.value} has more pages")

    if not search_detection_committed:
        return reasons
    if updated_search_detection_last_run.get(LastRunLogsNextLink.SEARCH_DETECTIONS.value):
        reasons.append(f"{LogTypes.SEARCH_DETECTIONS.value} has more pages")
    elif (
        search_detection_checkpoint := updated_search_detection_last_run.get(LastRunLogsStartTimeFields.SEARCH_DETECTIONS.value)
    ) and search_detection_checkpoint < fetch_start_time:
        # when caught up, a window ends at the query time, which is after the fetch started. A checkpoint before the
        # fetch start means the window was capped and more data is waiting.
        reasons.append(
            f"{LogTypes.SEARCH_DETECTIONS.value} checkpoint {search_detection_checkpoint} is behind the fetch start "
            f"{fetch_start_time}"
        )
    return reasons


def fetch_events(
    client: Client,
    first_fetch: str,
    limit: int = DEFAULT_MAX_LIMIT,
    log_types: list[str] = LogTypes.values(),
    push_to_xsiam: bool = True,
) -> tuple[List[dict], dict]:
    """
    Get all the logs.

    Args:
        client (Client): The client object.
        first_fetch (str): The first fetch time.
        limit (int): The maximum number of logs to fetch from each type.
        log_types (list[str]): The list of supported log types to fetch.
        push_to_xsiam (bool): Whether to send fetched events to XSIAM and persist checkpoints.
            False for test-module, which must not mutate the fetch state.

    Returns:
        Tuple[List[Dict], Dict]: events & updated last run for all the log types.
    """
    last_run = demisto.getLastRun()
    demisto.info(f"Last run in the start of the fetch: {last_run}")

    fetch_start_time = get_current_time().strftime(DATE_FORMAT)
    # nextTrigger is decided again at the end of every fetch, never carried over from a previous one
    if (previous_next_trigger := last_run.pop("nextTrigger", None)) is not None:
        demisto.debug(f"Dropping nextTrigger={previous_next_trigger!r} from the previous fetch")

    had_degraded_fetch_limit = "max_fetch" in last_run
    fetch_limit = last_run.pop("max_fetch", limit)
    demisto.debug(f"Using {'degraded' if had_degraded_fetch_limit else 'configured'} fetch_limit={fetch_limit}")
    is_finished = False

    with ExecutionTimeout(seconds=FETCH_EVENTS_TIMEOUT):
        demisto.debug(f"Starting to fetch up to {fetch_limit} events per type: {', '.join(log_types)}")
        get_logs_kwargs = {"client": client, "first_fetch": first_fetch, "last_run": last_run, "limit": fetch_limit}

        workbench_logs: list[dict] = []
        updated_workbench_last_run: dict = {}
        if LogTypes.WORKBENCH.value in log_types:
            demisto.info(f"Starting to fetch {LogTypes.WORKBENCH} logs")
            try:
                workbench_logs, updated_workbench_last_run = get_workbench_logs(
                    **get_logs_kwargs,
                )
                _commit_log_type(workbench_logs, updated_workbench_last_run, last_run, LogTypes.WORKBENCH.value, push_to_xsiam)
            except SignalTimeoutError:
                raise
            except Exception as e:
                demisto.error(f"Failed fetching {LogTypes.WORKBENCH} logs, keeping checkpoint: {e}\n{traceback.format_exc()}")
            demisto.info(f"Fetched amount of {LogTypes.WORKBENCH} logs: {len(workbench_logs)}")

        observed_attack_techniques_logs: list[dict] = []
        updated_observed_attack_technique_last_run: dict = {}
        if LogTypes.OBSERVED_ATTACK_TECHNIQUES.value in log_types:
            demisto.info(f"Starting to fetch {LogTypes.OBSERVED_ATTACK_TECHNIQUES} logs")
            try:
                observed_attack_techniques_logs, updated_observed_attack_technique_last_run = get_observed_attack_techniques_logs(
                    **get_logs_kwargs,
                )
                _commit_log_type(
                    observed_attack_techniques_logs,
                    updated_observed_attack_technique_last_run,
                    last_run,
                    LogTypes.OBSERVED_ATTACK_TECHNIQUES.value,
                    push_to_xsiam,
                )
            except SignalTimeoutError:
                raise
            except Exception as e:
                error_message = f"Failed fetching {LogTypes.OBSERVED_ATTACK_TECHNIQUES} logs, keeping checkpoint: {e}"
                demisto.error(f"{error_message}\n{traceback.format_exc()}")
            demisto.info(f"Fetched amount of {LogTypes.OBSERVED_ATTACK_TECHNIQUES} logs: {len(observed_attack_techniques_logs)}")

        search_detection_logs: list[dict] = []
        updated_search_detection_last_run: dict = {}
        if LogTypes.SEARCH_DETECTIONS.value in log_types:
            demisto.info(f"Starting to fetch {LogTypes.SEARCH_DETECTIONS} logs")
            try:
                search_detection_logs, updated_search_detection_last_run = get_search_detection_logs(
                    **get_logs_kwargs,
                )
                _commit_log_type(
                    search_detection_logs,
                    updated_search_detection_last_run,
                    last_run,
                    LogTypes.SEARCH_DETECTIONS.value,
                    push_to_xsiam,
                )
            except SignalTimeoutError:
                raise
            except Exception as e:
                demisto.error(
                    f"Failed fetching {LogTypes.SEARCH_DETECTIONS} logs, keeping checkpoint: {e}\n{traceback.format_exc()}"
                )
            demisto.info(f"Fetched amount of {LogTypes.SEARCH_DETECTIONS} logs: {len(search_detection_logs)}")

        audit_logs: list[dict] = []
        updated_audit_last_run: dict = {}
        if LogTypes.AUDIT.value in log_types:
            demisto.info(f"Starting to fetch {LogTypes.AUDIT} logs")
            try:
                audit_logs, updated_audit_last_run = get_audit_logs(
                    **get_logs_kwargs,
                )
                _commit_log_type(audit_logs, updated_audit_last_run, last_run, LogTypes.AUDIT.value, push_to_xsiam)
            except SignalTimeoutError:
                raise
            except Exception as e:
                demisto.error(f"Failed fetching {LogTypes.AUDIT} logs, keeping checkpoint: {e}\n{traceback.format_exc()}")
            demisto.info(f"Fetched amount of {LogTypes.AUDIT} logs: {len(audit_logs)}")

        is_finished = True  # Indicates code block inside `ExecutionTimeout` context manager finished executing in time

    if not push_to_xsiam:
        # test-module must not mutate the fetch state (no events sent, no checkpoint persisted).
        demisto.debug("push_to_xsiam=False (test-module): skipping checkpoint persistence")
        return [], last_run

    if is_finished:
        demisto.debug(
            f"Completed fetching up to {fetch_limit} events within timeout. "
            f"fetch_limit will reset to configured value on the next round."
        )
        if backlog_reasons := get_backlog_reasons(
            last_run, updated_observed_attack_technique_last_run, updated_search_detection_last_run, fetch_start_time
        ):
            demisto.info(f"Setting nextTrigger=0 to fetch again right away: {'; '.join(backlog_reasons)}")
            last_run["nextTrigger"] = "0"
        else:
            demisto.debug("No backlog, the next fetch will run at the configured interval")
        demisto.setLastRun(last_run)  # ensure final state persisted (each type already committed)

    else:
        demisto.debug(
            f"Timed out fetching up to {fetch_limit} events. Halving to {max(fetch_limit // 2, 1)} for next round. "
            f"partial: workbench={len(locals().get('workbench_logs', []))}, "
            f"oat={len(locals().get('observed_attack_techniques_logs', []))}, "
            f"search={len(locals().get('search_detection_logs', []))}, "
            f"audit={len(locals().get('audit_logs', []))}"
        )
        last_run.update({"max_fetch": max(fetch_limit // 2, 1), "nextTrigger": "30"})  # Reduce size of API calls in next fetch
        demisto.setLastRun(last_run)

    demisto.info(f"Last run after fetching all logs: {last_run}")
    return [], last_run


def test_module(client: Client, first_fetch: str, log_types: list[str]) -> str:
    """
    Tests that the collector is able to retrieve all logs without any error.

    Args:
        client (Client): The client object
        first_fetch (str): The first fetch time.
        log_types (list[str]): The list of supported log types to fetch.

    Returns:
        str: 'ok' in case of success, exception in case of an error.
    """
    fetch_events(client=client, first_fetch=first_fetch, limit=1, log_types=log_types, push_to_xsiam=False)
    return "ok"


def get_events_command(client: Client, args: dict) -> CommandResults:
    """
    implements the trend-micro-vision-one-get-events command, mainly used for debugging.

    Args:
        client (Client): the client object.
        args (dict): the command arguments.

    Returns:
        CommandResults: command results object.
    """
    limit = arg_to_number(args.get("limit")) or DEFAULT_MAX_LIMIT
    should_push_events = argToBoolean(args.get("should_push_events", False))
    log_types = argToList(args.get("log_type")) or []
    from_time = args.get("from_time")
    to_time = args.get("to_time") or datetime.now().strftime(DATE_FORMAT)

    def parse_workbench_logs() -> List[dict]:
        workbench_logs = client.get_workbench_logs(
            start_datetime=from_time,  # type: ignore[arg-type]
            end_datetime=to_time,
            limit=limit,
        )
        return [
            {
                "Id": log.get("id"),
                "Time": log.get(CreatedTimeFields.WORKBENCH.value),
                "Type": "Workbench",
            }
            for log in workbench_logs
        ]

    def parse_observed_attack_techniques_logs() -> List[dict]:
        observed_attack_techniques_logs, *_ = client.get_observed_attack_techniques_logs(
            detected_start_datetime=from_time,  # type: ignore[arg-type]
            detected_end_datetime=to_time,  # type: ignore[arg-type]
            top=limit,
            limit=limit,
        )
        return [
            {
                "Id": log.get("uuid"),
                "Time": log.get(CreatedTimeFields.OBSERVED_ATTACK_TECHNIQUES.value),
                "Type": "Observed Attack Technique",
            }
            for log in observed_attack_techniques_logs
        ]

    def parse_search_detection_logs() -> List[dict]:
        search_detection_logs, *_ = client.get_search_detection_logs(
            start_datetime=from_time,  # type: ignore[arg-type]
            end_datetime=to_time,
            top=limit,
            limit=limit,
        )
        return [
            {"Id": log.get("uuid"), "Time": log.get(CreatedTimeFields.SEARCH_DETECTIONS.value), "Type": "Search Detection"}
            for log in search_detection_logs
        ]

    def parse_audit_logs() -> List[dict]:
        audit_logs = client.get_audit_logs(
            start_datetime=from_time,  # type: ignore[arg-type]
            end_datetime=to_time,
            limit=limit,
        )
        return [
            {"Id": log.get("loggedUser"), "Time": log.get(CreatedTimeFields.AUDIT.value), "Type": "Audit"} for log in audit_logs
        ]

    events = []

    if LogTypes.WORKBENCH.value in log_types:
        events.extend(parse_workbench_logs())
    if LogTypes.OBSERVED_ATTACK_TECHNIQUES.value in log_types:
        events.extend(parse_observed_attack_techniques_logs())
    if LogTypes.SEARCH_DETECTIONS.value in log_types:
        events.extend(parse_search_detection_logs())
    if LogTypes.AUDIT.value in log_types:
        events.extend(parse_audit_logs())

    if should_push_events:
        send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT)

    return CommandResults(
        outputs=events,
        outputs_prefix="TrendMicroVisionOne.Events",
        readable_output=tableToMarkdown(f"events for {log_types=}", events, removeNull=True),
    )


""" MAIN FUNCTION """


def main() -> None:
    params = demisto.params()

    base_url = params.get("url") or DEFAULT_URL
    api_key = params.get("credentials", {}).get("password")
    verify_certificate = not argToBoolean(params.get("insecure", False))
    proxy = params.get("proxy", False)
    first_fetch = params.get("first_fetch") or "3 days"
    limit = arg_to_number(params.get("max_fetch")) or DEFAULT_MAX_LIMIT
    log_types = argToList(params.get("log_types"), transform=LogTypes.get_value_from_display_name) or LogTypes.values()

    command = demisto.command()

    demisto.info(f"Command being called is {command}")
    try:
        client = Client(
            base_url=base_url,
            api_key=api_key,
            proxy=proxy,
            verify=verify_certificate,
        )

        if command == "test-module":
            return_results(test_module(client=client, first_fetch=first_fetch, log_types=log_types))
        elif command == "fetch-events":
            events, updated_last_run = fetch_events(client=client, first_fetch=first_fetch, limit=limit, log_types=log_types)
            demisto.setLastRun(updated_last_run)
        elif command == "trend-micro-vision-one-get-events":
            return_results(get_events_command(client=client, args=demisto.args()))
        else:
            raise NotImplementedError(f"{command} command is not implemented")

    # Log exceptions and return errors
    except Exception as e:
        return_error(f"Failed to execute {command} command.\nError:\n{e!s}")


""" ENTRY POINT """


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
