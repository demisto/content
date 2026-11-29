import itertools
import time
from xml.sax.saxutils import escape

import demistomock as demisto
import urllib3
from CommonServerPython import *  # noqa # pylint: disable=unused-wildcard-import

# Disable insecure warnings
urllib3.disable_warnings()

VENDOR = "workday"
PRODUCT = "signon"
REQUEST_DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"  # Old format for making requests
TIMEDELTA = 1
VERSION_PATTERN = re.compile(r"^v\d+\.\d+$")
# Workday WWS rejects Count >= 1000 ("WWS Count, 1000, must be less than 1000").
# Page/Count paging is page-number based (offset = (Page - 1) * Count), so the Count must be the same on every page.
PAGE_SIZE = 999
# Workday does not return sign-ons sorted by Signon_DateTime, so a fetch window must be read to the end before the
# checkpoint can move. When a window holds more than max_fetch events, it is shrunk until it fits.
MAX_WINDOW_SHRINK_ATTEMPTS = 10
MIN_WINDOW_SECONDS = 1
WINDOW_SHRINK_SAFETY_FACTOR = 0.9
# When a window has no new events, the next run still re-reads this many seconds, in case Workday indexes events late.
LATE_EVENTS_BUFFER_SECONDS = 60
MAX_IDS_IN_DEBUG_LOG = 20

# To preserve the XML template, we are ignoring the long line ruff validation
# ruff: noqa: E501


def get_api_version(params, default="v40.0"):
    """
    Retrieve and validate the API version from the parameters dictionary.

    Parameters:
        params (dict): Dictionary containing parameters, potentially including 'api_version'.
        default (str): The default API version to use if 'api_version' is not provided or invalid.

    Returns:
        str: The validated API version.
    """
    api_version = params.get("api_version", default)
    if VERSION_PATTERN.match(api_version):
        return api_version
    return default


def get_from_time(seconds_ago: int) -> str:
    current_time = datetime.now(tz=timezone.utc)
    from_time = current_time - timedelta(seconds=seconds_ago)
    return from_time.strftime(REQUEST_DATE_FORMAT)


def parse_event_time(time_str: str) -> datetime:
    """
    Parse a Workday or request timestamp into a timezone-aware datetime, keeping the real UTC offset.

    Supports "2026-11-18T12:40:00.123-08:00", "2026-11-18T20:40:00Z" and timestamps without an offset (treated as UTC).
    """
    parsed = datetime.fromisoformat(time_str.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def get_event_time(event: dict) -> datetime:
    return parse_event_time(event["Signon_DateTime"])


def get_pseudo_id_time(pseudo_id: str) -> Optional[datetime]:
    """Extract the Signon_DateTime part of a pseudo ID ("<checksum>_<Signon_DateTime>")."""
    try:
        return parse_event_time(pseudo_id.split("_", 1)[1])
    except (IndexError, ValueError):
        return None


def describe_events_time_range(events: list) -> str:
    """Build a short debug description of the time range and ordering of a list of events."""
    if not events:
        return "no events"
    event_times = [get_event_time(event) for event in events]
    is_sorted = all(earlier <= later for earlier, later in itertools.pairwise(event_times))
    oldest_event = events[event_times.index(min(event_times))]["Signon_DateTime"]
    newest_event = events[event_times.index(max(event_times))]["Signon_DateTime"]
    return (
        f"oldest={oldest_event}, newest={newest_event}, first={events[0]['Signon_DateTime']}, "
        f"last={events[-1]['Signon_DateTime']}, sorted_ascending={is_sorted}"
    )


def fletcher16(data: bytes) -> int:
    """
    Compute the Fletcher-16 checksum for the given data.

    The Fletcher-16 checksum is a simple and fast checksum algorithm that provides
    a checksum value based on the input data. It's not as collision-resistant as
    cryptographic hashes but is faster and can be suitable for non-security-critical
    applications.

    Parameters:
    - data (bytes): The input data for which the checksum is to be computed.

    Returns:
    - int: The computed Fletcher-16 checksum value.
    """
    sum1, sum2 = 0, 0
    for byte in data:
        sum1 = (sum1 + byte) % 256
        sum2 = (sum2 + sum1) % 256
    return (sum2 << 8) | sum1


def generate_pseudo_id(event: dict) -> str:
    """
    Compute a checksum for the given event using the Fletcher-16 algorithm.

    This function takes the entire event, serializes it to a JSON string,
    converts that string to bytes, and then computes a Fletcher-16 checksum
    for the byte data.

    Parameters:
    - event (dict): The entire event dictionary.

    Returns:
    - str: The unique ID, which is the computed Fletcher-16 checksum value concatenated with the event's Signon_DateTime.
    """
    # Serialize the entire event to a JSON string and encode that to bytes
    event_str = json.dumps(event, sort_keys=True)
    data = event_str.encode()

    # Calculate the checksum
    checksum = fletcher16(data)

    # Create a unique ID by concatenating the checksum with the Signon_DateTime
    try:
        unique_id = f"{checksum}_{event['Signon_DateTime']}"
    except KeyError as e:
        raise DemistoException(
            f"While calculating the pseudo ID for an event, an event without a Signon_DateTime was found.\nError: {e}"
        )

    return unique_id


""" CLIENT CLASS """


class Client(BaseClient):
    """
    Client will implement the service API and should not contain any Demisto logic.
    Should only do requests and return data.
    """

    def __init__(self, params: dict):
        base_url = params.get("base_url", "invalid")
        tenant_name = params.get("tenant_name")
        api_version = get_api_version(params)
        username = params.get("credentials", {}).get("identifier")
        password = params.get("credentials", {}).get("password")
        verify_certificate = not params.get("insecure", False)
        proxy = params.get("proxy", False)

        if not base_url.startswith("https://"):
            raise ValueError("Invalid base URL. Should begin with https://")

        base_api_url = f"{base_url}/ccx/service/{tenant_name}/Identity_Management/{api_version}"

        headers = {"content-type": "text/xml;charset=UTF-8"}

        super().__init__(base_url=base_api_url, verify=verify_certificate, proxy=proxy, headers=headers)

        self.tenant_name = tenant_name
        self.username = escape(username)
        self.password = escape(password)
        self.api_version = api_version
        self.request_count = 0

    def generate_workday_account_signons_body(
        self,
        page: int,
        count: int,
        to_time: Optional[str] = None,
        from_time: Optional[str] = None,
    ) -> str:
        """
        Generates XML body for Workday Account Signons Request.

        :type page: ``int``
        :param page: Page number.

        :type count: ``int``
        :param count: Number of results per page.

        :type to_time: ``Optional[str]``
        :param to_time: End time for fetching events.

        :type from_time: ``Optional[str]``
        :param from_time: Start time for fetching events.

        :return: XML body as string.
        :rtype: ``str``
        """

        return f"""
            <soapenv:Envelope xmlns:bsvc="urn:com.workday/bsvc" xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
                <soapenv:Header>
                    <wsse:Security soapenv:mustUnderstand="1" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
                        <wsse:UsernameToken>
                            <wsse:Username>{self.username}</wsse:Username>
                            <wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText">{self.password}</wsse:Password>
                        </wsse:UsernameToken>
                    </wsse:Security>
                </soapenv:Header>
                <soapenv:Body>
                    <bsvc:Get_Workday_Account_Signons_Request xmlns:bsvc="urn:com.workday/bsvc" bsvc:version="{self.api_version}">
                        <bsvc:Request_Criteria>
                            <!-- Optional: -->
                            <bsvc:From_DateTime>{from_time}</bsvc:From_DateTime>
                            <!-- Optional: -->
                            <bsvc:To_DateTime>{to_time}</bsvc:To_DateTime>
                        </bsvc:Request_Criteria>
                        <!-- Optional: -->
                        <bsvc:Response_Filter>
                            <bsvc:Page>{page}</bsvc:Page>
                            <!-- Optional: -->
                            <bsvc:Count>{count}</bsvc:Count>
                            <bsvc:As_Of_Entry_DateTime>{from_time}</bsvc:As_Of_Entry_DateTime>
                        </bsvc:Response_Filter>
                    </bsvc:Get_Workday_Account_Signons_Request>
                </soapenv:Body>
            </soapenv:Envelope>
            """  # noqa:E501

    def generate_test_payload(self, from_time: str, to_time: str) -> str:
        return f"""
            <soapenv:Envelope xmlns:bsvc="urn:com.workday/bsvc" xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
                <soapenv:Header>
                    <wsse:Security soapenv:mustUnderstand="1" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
                        <wsse:UsernameToken wsu:Id="UsernameToken-BF23D830F28697AA1614674076904673">
                            <wsse:Username>{self.username}</wsse:Username>
                            <wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText">{self.password}</wsse:Password>
                        </wsse:UsernameToken>
                    </wsse:Security>
                </soapenv:Header>
                <soapenv:Body>
                    <bsvc:Get_Workday_Account_Signons_Request xmlns:bsvc="urn:com.workday/bsvc" bsvc:version="{self.api_version}">
                        <bsvc:Request_Criteria>
                            <!-- Optional: -->
                            <bsvc:From_DateTime>{from_time}</bsvc:From_DateTime>
                            <!-- Optional: -->
                            <bsvc:To_DateTime>{to_time}</bsvc:To_DateTime>
                        </bsvc:Request_Criteria>
                        <!-- Optional: -->
                        <bsvc:Response_Filter>
                            <bsvc:Page>1</bsvc:Page>
                            <!-- Optional: -->
                            <bsvc:Count>1</bsvc:Count>
                        </bsvc:Response_Filter>
                    </bsvc:Get_Workday_Account_Signons_Request>
                </soapenv:Body>
            </soapenv:Envelope>
            """  # noqa:E501

    def retrieve_events(
        self,
        page: int,
        count: int,
        to_time: Optional[str] = None,
        from_time: Optional[str] = None,
    ) -> tuple:
        """
        Retrieves events from Workday.

        :type page: ``int``
        :param page: Page number.

        :type count: ``int``
        :param count: Number of results per page.

        :type to_time: ``Optional[str]``
        :param to_time: End time for fetching events.

        :type from_time: ``Optional[str]``
        :param from_time: Start time for fetching events.

        :return: Tuple containing the account sign-on data, the total number of pages and the total number of results.
        :rtype: ``Tuple``
        """
        if count >= 1000:
            raise DemistoException(f"Workday does not accept a page size (Count) of 1000 or more, got {count}.")

        self.request_count += 1
        demisto.debug(f"[Request] Requesting page {page} with Count={count}, From_DateTime={from_time}, To_DateTime={to_time}.")
        request_start = time.monotonic()
        # Make the HTTP request.
        raw_response = self._http_request(
            method="POST",
            url_suffix="",
            data=self.generate_workday_account_signons_body(page, count, to_time, from_time),
            resp_type="text",
            timeout=120,
        )
        demisto.debug(f"[Request] Page {page} answered in {time.monotonic() - request_start:.2f}s.")

        raw_json_response, account_signon_data = convert_to_json(raw_response)

        response_results = demisto.get(
            obj=raw_json_response,
            field="Envelope.Body.Get_Workday_Account_Signons_Response.Response_Results",
            defaultParam={},
        )
        total_pages = int(response_results.get("Total_Pages", "1"))
        page_events_count = len(account_signon_data.get("Workday_Account_Signon") or [])
        estimated_total_results = page_events_count if total_pages <= 1 else total_pages * count
        total_results = int(response_results.get("Total_Results") or estimated_total_results)
        demisto.debug(
            f"[Request] Page {page} returned {page_events_count} events. Response_Results: {response_results}, "
            f"using Total_Pages={total_pages}, Total_Results={total_results}."
        )

        return account_signon_data, total_pages, total_results

    def test_connectivity(self) -> str:
        """
        Tests API connectivity and authentication.

        :return: 'ok' if test passed, else exception.
        :rtype: ``str``
        """
        seconds_ago = 5
        from_time = get_from_time(seconds_ago)
        to_time = datetime.now(tz=timezone.utc).strftime(REQUEST_DATE_FORMAT)

        payload = self.generate_test_payload(from_time=from_time, to_time=to_time)

        self._http_request(method="POST", url_suffix="", data=payload, resp_type="text", timeout=120)

        return "ok"


""" HELPER FUNCTIONS """


def convert_to_json(response: str | dict) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Convert an XML response to a JSON object and extract the 'Workday_Account_Signons' data.

    :param response: XML response to be converted
    :return: Tuple containing the full converted response and the extracted 'Workday_Account_Signons' data.
    :raises ValueError: If the expected data cannot be found in the response.
    """
    if type(response) is dict:
        raw_json_response = response
    else:
        try:
            raw_json_response = json.loads(xml2json(response))
        except Exception as e:
            raise ValueError(f"Error parsing XML to JSON: {e}")

    # Get the 'Get_Workday_Account_Signons_Response' dictionary safely
    response_data = demisto.get(raw_json_response, "Envelope.Body.Get_Workday_Account_Signons_Response")

    if not response_data:
        response_data = raw_json_response.get("Get_Workday_Account_Signons_Response", {})

    account_signon_data = response_data.get("Response_Data", {})

    # Ensure 'Workday_Account_Signon' is a list
    workday_account_signons = account_signon_data.get("Workday_Account_Signon")
    if isinstance(workday_account_signons, dict):
        account_signon_data["Workday_Account_Signon"] = [workday_account_signons]

    return raw_json_response, account_signon_data


def process_and_filter_events(
    events: list,
    previous_run_pseudo_ids: set,
    checkpoint_time: datetime,
    window_start: Optional[datetime] = None,
    window_end: Optional[datetime] = None,
) -> tuple[list, set]:
    """
    Remove events already sent in the previous run (or repeated in this batch), add '_time', and sort by Signon_DateTime.

    Args:
        events: Events fetched from Workday (in any order).
        previous_run_pseudo_ids: Pseudo IDs saved by the previous run.
        checkpoint_time: The checkpoint saved for the next run. Pseudo IDs of events from one second before it onwards
            are saved, so the next run (which starts at the checkpoint) can drop them.
        window_start: Start of the requested window. Workday can return events outside the window, and can return
            the same ones again in the next run, so their pseudo IDs are saved too.
        window_end: End of the requested window.

    Returns:
        The sorted non-duplicate events and the pseudo IDs to save for the next run.
    """
    non_duplicates = []
    duplicates_from_previous_run = []
    duplicates_in_batch = 0
    seen_pseudo_ids: set = set()
    last_second_start_time = checkpoint_time - timedelta(seconds=TIMEDELTA)
    lower_bound = window_start - timedelta(seconds=TIMEDELTA) if window_start else None
    pseudo_ids_for_next_iteration: set = set()
    outside_window_count = 0

    for event in events:
        # Add '_time' key to each event (before the pseudo ID, to stay compatible with IDs saved by older versions)
        event["_time"] = event.get("Signon_DateTime")
        event_pseudo_id = generate_pseudo_id(event)
        event_time = get_event_time(event)
        is_outside_window = bool((lower_bound and event_time < lower_bound) or (window_end and event_time > window_end))
        if event_pseudo_id in previous_run_pseudo_ids:
            duplicates_from_previous_run.append(event_pseudo_id)
            # Workday returned it again, so it may return it in the next run as well.
            pseudo_ids_for_next_iteration.add(event_pseudo_id)
            continue
        if event_pseudo_id in seen_pseudo_ids:
            duplicates_in_batch += 1
            continue
        seen_pseudo_ids.add(event_pseudo_id)
        non_duplicates.append(event)
        if event_time >= last_second_start_time or is_outside_window:
            outside_window_count += int(is_outside_window)
            pseudo_ids_for_next_iteration.add(event_pseudo_id)

    non_duplicates.sort(key=get_event_time)

    # Keep the previous IDs that are still at or after the checkpoint second (the checkpoint did not move past them).
    pseudo_ids_for_next_iteration.update(
        pseudo_id
        for pseudo_id in previous_run_pseudo_ids
        if (pseudo_id_time := get_pseudo_id_time(pseudo_id)) and pseudo_id_time >= last_second_start_time
    )

    demisto.debug(
        f"[Dedup] Received {len(events)} events: {len(duplicates_from_previous_run)} already sent in the previous run, "
        f"{duplicates_in_batch} repeated in this batch, {len(non_duplicates)} new ({outside_window_count} new outside the "
        f"window). Saving {len(pseudo_ids_for_next_iteration)} pseudo IDs (events at or after "
        f"{last_second_start_time.isoformat()}, outside the window, or returned again)."
    )
    if duplicates_from_previous_run:
        demisto.debug(
            f"[Dedup] Duplicates from the previous run (first {MAX_IDS_IN_DEBUG_LOG}): "
            f"{duplicates_from_previous_run[:MAX_IDS_IN_DEBUG_LOG]}"
        )

    return non_duplicates, pseudo_ids_for_next_iteration


def retrieve_page(client: Client, page: int, count: int, from_date: str, to_date: str) -> tuple[list, int, int]:
    """Retrieve one page and return its events (as a list), the total number of pages and the total number of results."""
    res, total_pages, total_results = client.retrieve_events(page=page, count=count, from_time=from_date, to_time=to_date)
    return list((res or {}).get("Workday_Account_Signon") or []), total_pages, total_results


def paginate_sign_on_events(
    client: Client,
    from_date: str,
    to_date: str,
    page_size: int,
    limit: Optional[int] = None,
    first_page: Optional[tuple[list, int, int]] = None,
) -> list:
    """
    Read all pages of a time window with the same page size on every page, optionally stopping at a limit.

    Args:
        client: Client object.
        from_date: Window start (request format).
        to_date: Window end (request format).
        page_size: Count to send on every page (must be below 1000 and the same on all pages).
        limit: Maximum number of events to return. None reads the whole window.
        first_page: Page 1 if it was already retrieved.

    Returns:
        The events of the window, in the order Workday returned them.
    """
    sign_on_logs, total_pages, total_results = first_page or retrieve_page(client, 1, page_size, from_date, to_date)
    page = 1
    demisto.debug(
        f"[Pagination] Window {from_date} -> {to_date}: Total_Pages={total_pages}, Total_Results={total_results}, "
        f"page_size={page_size}, limit={limit}. Page 1 returned {len(sign_on_logs)} events."
    )

    while page < total_pages and (limit is None or len(sign_on_logs) < limit):
        page += 1
        page_events, _, _ = retrieve_page(client, page, page_size, from_date, to_date)
        sign_on_logs.extend(page_events)
        demisto.debug(f"[Pagination] Page {page}/{total_pages} returned {len(page_events)} events, total {len(sign_on_logs)}.")
        if not page_events:
            demisto.debug(f"[Pagination] Page {page} was empty, stopping pagination.")
            break

    if limit is not None and len(sign_on_logs) > limit:
        demisto.debug(f"[Pagination] Truncating {len(sign_on_logs)} events to the limit of {limit}.")
        sign_on_logs = sign_on_logs[:limit]
    elif page < total_pages:
        demisto.debug(f"[Pagination] Stopped after page {page} of {total_pages} (limit {limit}).")
    return sign_on_logs


def fetch_sign_on_logs(client: Client, limit_to_fetch: int, from_date: str, to_date: str) -> list:
    """
    Fetches Sign On logs from workday.
    Args:
        client: Client object.
        limit_to_fetch: limit of logs to fetch from Workday.
        from_date: Events from time.
        to_date: Events to time.

    Returns:
        Sign On Events fetched from Workday.
    """
    page_size = max(1, min(PAGE_SIZE, limit_to_fetch))
    return paginate_sign_on_events(client, from_date, to_date, page_size=page_size, limit=limit_to_fetch)


def fetch_complete_window(client: Client, max_fetch: int, from_time: datetime, to_time: datetime) -> tuple[list, datetime, bool]:
    """
    Fetch every event of a window, shrinking the window end until the window holds no more than max_fetch events.

    Workday does not return sign-ons sorted by Signon_DateTime, so reading only part of a window and moving the
    checkpoint would skip the events on the unread pages. The window is therefore always read to the end.

    Args:
        client: Client object.
        max_fetch: Maximum number of events per fetch.
        from_time: Window start (whole seconds, UTC).
        to_time: Latest window end (whole seconds, UTC).

    Returns:
        The events of the window, the window end that was used, and whether the window was shrunk.
    """
    window_end = to_time
    from_date = from_time.strftime(REQUEST_DATE_FORMAT)
    for attempt in range(1, MAX_WINDOW_SHRINK_ATTEMPTS + 1):
        to_date = window_end.strftime(REQUEST_DATE_FORMAT)
        first_page = retrieve_page(client, 1, PAGE_SIZE, from_date, to_date)
        _, total_pages, total_results = first_page
        window_seconds = int((window_end - from_time).total_seconds())
        demisto.debug(
            f"[Window] Attempt {attempt}: {from_date} -> {to_date} ({window_seconds}s) holds Total_Results={total_results} "
            f"in Total_Pages={total_pages} (max_fetch={max_fetch})."
        )

        fits = total_results <= max_fetch
        cannot_shrink = window_seconds <= MIN_WINDOW_SECONDS or attempt == MAX_WINDOW_SHRINK_ATTEMPTS
        if fits or cannot_shrink:
            if not fits:
                demisto.debug(
                    f"[Window] Window still holds {total_results} events (> max_fetch {max_fetch}) after {attempt} attempts. "
                    "Reading the whole window anyway so no events are skipped."
                )
            events = paginate_sign_on_events(client, from_date, to_date, page_size=PAGE_SIZE, first_page=first_page)
            return events, window_end, window_end < to_time

        new_window_seconds = max(
            MIN_WINDOW_SECONDS, int(window_seconds * max_fetch / total_results * WINDOW_SHRINK_SAFETY_FACTOR)
        )
        window_end = from_time + timedelta(seconds=new_window_seconds)
        demisto.debug(f"[Window] Too many events, shrinking the window from {window_seconds}s to {new_window_seconds}s.")

    raise DemistoException("Failed to find a fetch window that fits max_fetch.")  # pragma: no cover


""" COMMAND FUNCTIONS """


def get_sign_on_events_command(client: Client, from_date: str, to_date: str, limit: int) -> tuple[list, CommandResults]:
    """

    Args:
        limit: The maximum number of logs to return.
        to_date: date to fetch events from.
        from_date: date to fetch events to.
        client: Client object.

    Returns:
        Sign on logs from Workday.
    """

    sign_on_events = fetch_sign_on_logs(client=client, limit_to_fetch=limit, from_date=from_date, to_date=to_date)

    [_event.update({"_time": _event.get("Signon_DateTime")}) for _event in sign_on_events]

    demisto.info(f"[Get Events] Got a total of {len(sign_on_events)} events between the time {from_date} to {to_date}")
    readable_output = tableToMarkdown(
        "Sign On Events List:",
        sign_on_events,
        removeNull=True,
        headerTransform=lambda x: string_to_table_header(camel_case_to_underscore(x)),
    )

    return sign_on_events, CommandResults(readable_output=readable_output)


def get_next_checkpoint(events: list, from_time: datetime, window_end: datetime, window_was_shrunk: bool) -> tuple[datetime, str]:
    """
    Pick the checkpoint for the next run from a completely read window, independent of the order of the events.

    Returns:
        The checkpoint as a datetime and as the string to save in the last run.
    """
    events_in_window = [event for event in events if get_event_time(event) <= window_end]
    if events_in_window:
        newest_event = max(events_in_window, key=get_event_time)
        newest_time = get_event_time(newest_event)
        if newest_time > from_time:
            demisto.debug(
                f"[Checkpoint] Newest event in the window is {newest_event['Signon_DateTime']} "
                f"(the last element returned was {events[-1]['Signon_DateTime']})."
            )
            return newest_time, newest_event["Signon_DateTime"]
    if window_was_shrunk:
        # The window was read to the end but all its events are at its start: move to the window end to make progress.
        demisto.debug(f"[Checkpoint] No event after the window start in a shrunk window, moving to the window end {window_end}.")
        return window_end, window_end.strftime(REQUEST_DATE_FORMAT)
    # No new events: move forward, but keep a buffer so events that Workday indexes late are still fetched.
    next_start = max(from_time, window_end - timedelta(seconds=LATE_EVENTS_BUFFER_SECONDS))
    demisto.debug(f"[Checkpoint] No new events, moving to {next_start} ({LATE_EVENTS_BUFFER_SECONDS}s before the window end).")
    return next_start, next_start.strftime(REQUEST_DATE_FORMAT)


def log_window_boundaries(events: list, from_time: datetime, window_end: datetime) -> None:
    """Debug how many events Workday returned outside the requested window (tells which timestamp Workday filters on)."""
    before_window = [
        event["Signon_DateTime"] for event in events if get_event_time(event) < from_time - timedelta(seconds=TIMEDELTA)
    ]
    after_window = [event["Signon_DateTime"] for event in events if get_event_time(event) > window_end]
    demisto.debug(f"[Fetch] Events received: {describe_events_time_range(events)}.")
    if before_window or after_window:
        demisto.debug(
            f"[Fetch] Events outside the requested window: {len(before_window)} before the start "
            f"(e.g. {before_window[:5]}), {len(after_window)} after the end (e.g. {after_window[:5]})."
        )


def fetch_sign_on_events_command(client: Client, max_fetch: int, last_run: dict) -> tuple[list, dict]:
    """
    Fetches sign on logs from Workday.
    Args:
        client: Client object.
        max_fetch: max logs to fetch set by customer.
        last_run: last run object.

    Returns:
        Sign on logs from Workday and the next last run.

    """
    run_start = time.monotonic()
    current_time = datetime.now(tz=timezone.utc).replace(microsecond=0)
    if last_run.get("last_fetch_time"):
        from_time = parse_event_time(last_run["last_fetch_time"])
    else:
        from_time = current_time - timedelta(minutes=1)
    # Requests use whole seconds. Rounding the start down re-reads less than a second, which dedup removes.
    from_time = from_time.astimezone(timezone.utc).replace(microsecond=0)
    # Checksums in this context is used as an ID since none is provided directly from Workday.
    # This is to prevent duplicates.
    previous_run_pseudo_ids = set(last_run.get("previous_run_pseudo_ids") or [])
    demisto.debug(
        f"[Fetch] last_fetch_time={last_run.get('last_fetch_time')}, window start {from_time.isoformat()} "
        f"(lag {int((current_time - from_time).total_seconds())}s), {len(previous_run_pseudo_ids)} previous pseudo IDs, "
        f"{max_fetch=}."
    )

    # Guard against a checkpoint in the future (clock skew): always request a non-empty window.
    to_time = max(current_time, from_time + timedelta(seconds=MIN_WINDOW_SECONDS))
    sign_on_events, window_end, window_was_shrunk = fetch_complete_window(client, max_fetch, from_time, to_time)
    log_window_boundaries(sign_on_events, from_time, window_end)

    checkpoint_time, checkpoint_str = get_next_checkpoint(sign_on_events, from_time, window_end, window_was_shrunk)
    non_duplicates, pseudo_ids_for_next_iteration = process_and_filter_events(
        events=sign_on_events,
        previous_run_pseudo_ids=previous_run_pseudo_ids,
        checkpoint_time=checkpoint_time,
        window_start=from_time,
        window_end=window_end,
    )
    next_last_run = {
        "last_fetch_time": checkpoint_str,
        "previous_run_pseudo_ids": list(pseudo_ids_for_next_iteration),
    }

    demisto.info(
        f"[Fetch][Summary] Window {from_time.strftime(REQUEST_DATE_FORMAT)} -> {window_end.strftime(REQUEST_DATE_FORMAT)} "
        f"(shrunk={window_was_shrunk}): received {len(sign_on_events)}, sending {len(non_duplicates)} new events "
        f"({len(sign_on_events) - len(non_duplicates)} duplicates dropped). "
        f"Checkpoint {last_run.get('last_fetch_time')} -> {checkpoint_str} "
        f"(lag {int((current_time - checkpoint_time).total_seconds())}s). "
        f"{client.request_count} requests in {time.monotonic() - run_start:.1f}s."
    )
    demisto.debug(f"[Fetch] Saving last run as {next_last_run}")
    return non_duplicates, next_last_run


def module_of_testing(client: Client) -> str:  # pragma: no cover
    """Tests API connectivity and authentication

    Returning 'ok' indicates that the integration works like it is supposed to.
    Connection to the service is successful.
    Raises exceptions if something goes wrong.

    :type client: ``Client``
    :param Client: client to use

    :return: 'ok' if test passed, anything else will fail the test.
    :rtype: ``str``
    """
    return client.test_connectivity()


""" MAIN FUNCTION """


def main() -> None:  # pragma: no cover
    """main function, parses params and runs command functions"""
    command = demisto.command()
    args = demisto.args()
    params = demisto.params()

    max_fetch = arg_to_number(params.get("max_fetch")) or 10000

    demisto.debug(f"[Main] Command being called is {command}")
    try:
        client = Client(params=params)

        if command == "test-module":
            return_results(module_of_testing(client))
        elif command == "workday-get-sign-on-events":
            if args.get("relative_from_date", None):
                from_time = arg_to_datetime(  # type:ignore
                    arg=args.get("relative_from_date"), arg_name="Relative datetime", required=False
                ).strftime(REQUEST_DATE_FORMAT)
                to_time = datetime.utcnow().strftime(REQUEST_DATE_FORMAT)
            else:
                from_time = args.get("from_date")
                to_time = args.get("to_date")

            sign_on_events, results = get_sign_on_events_command(
                client=client,
                from_date=from_time,
                to_date=to_time,
                limit=arg_to_number(args.get("limit", "100"), required=True),  # type: ignore
            )
            return_results(results)
            if argToBoolean(args.get("should_push_events", "true")):
                send_events_to_xsiam(sign_on_events, vendor=VENDOR, product=PRODUCT)
        elif command == "fetch-events":
            last_run = demisto.getLastRun()
            demisto.debug(f"[Main] Starting new fetch with last_run as {last_run}")
            sign_on_events, new_last_run = fetch_sign_on_events_command(client=client, max_fetch=max_fetch, last_run=last_run)
            demisto.debug(f"[Main] Done fetching events, sending to XSIAM {len(sign_on_events)} events.")
            send_events_to_xsiam(sign_on_events, vendor=VENDOR, product=PRODUCT)
            if new_last_run:
                # saves next_run for the time fetch-events is invoked
                demisto.info(f"[Main] Setting new last_run to {new_last_run}")
                demisto.setLastRun(new_last_run)
        else:
            raise NotImplementedError(f"command {command} is not implemented.")

    # Log exceptions and return errors
    except Exception as e:
        return_error(f"Failed to execute {demisto.command()} command.\nError:\n{str(e)}\nTraceback:\n{traceback.format_exc()}")


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
