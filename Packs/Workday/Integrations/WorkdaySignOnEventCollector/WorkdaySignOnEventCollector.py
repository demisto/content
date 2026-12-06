import itertools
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
# Workday accepts Count 1-999, and paging is page-number based, so the Count must be the same on every page.
PAGE_SIZE = 999
# Workday rejects Sign On requests whose start and end are 24 hours or more apart ("The range for Signon request criteria
# must be 0-24 hours"). Older events can still be requested, as long as each request covers less than 24 hours.
MAX_REQUEST_RANGE = timedelta(hours=23, minutes=55)
# Upper bound on window-shrinking attempts per fetch (each attempt is one request). The window shrinks every attempt,
# so this is only a safety net.
MAX_WINDOW_ATTEMPTS = 20
DEFAULT_COMMAND_RANGE = timedelta(hours=1)
VERSION_PATTERN = re.compile(r"^v\d+\.\d+$")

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
    """Parse a Workday ("...-08:00") or request ("...Z") timestamp, keeping its real UTC offset."""
    parsed = datetime.fromisoformat(time_str.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def limit_fetch_start(from_date: str, from_time: datetime, current_time: datetime) -> tuple[str, datetime]:
    """
    Workday rejects Sign On requests whose start and end are 24 hours or more apart, and a fetch always ends at the
    current time, so a fetch that fell that far behind would fail on every run. Move the start forward to keep the
    request under 24 hours. The sign-ons in between are not fetched.

    Returns:
        The (possibly moved) start of the fetch as a request string and as a UTC datetime.
    """
    earliest_start = current_time - MAX_REQUEST_RANGE
    if from_time >= earliest_start:
        return from_date, from_time
    new_from_date = earliest_start.strftime(REQUEST_DATE_FORMAT)
    demisto.info(
        f"[Fetch] The last fetched sign-on time {from_date} is {current_time - from_time} behind the current time. "
        f"Workday rejects requests whose start and end are 24 hours or more apart, and a fetch always ends at the current "
        f"time, so this fetch starts from {new_from_date} instead. Sign-on events between {from_date} and {new_from_date} are not fetched."
    )
    return new_from_date, parse_event_time(new_from_date)


def get_command_time_range(args: dict) -> tuple[str, str]:
    """
    Builds the request range of workday-get-sign-on-events. Defaults to the last hour, and rejects ranges of
    24 hours or more, which Workday does not accept.

    Returns:
        The from and to times in the request format (UTC).
    """
    now = datetime.now(tz=timezone.utc).replace(microsecond=0)
    from_arg = args.get("relative_from_date") or args.get("from_date")
    to_arg = None if args.get("relative_from_date") else args.get("to_date")
    from_arg_name = "relative_from_date" if args.get("relative_from_date") else "from_date"
    to_time = parse_command_time(to_arg, "to_date") or now
    from_time = parse_command_time(from_arg, from_arg_name) or to_time - DEFAULT_COMMAND_RANGE
    if from_time >= to_time:
        raise DemistoException(f"from_date ({from_time}) must be earlier than to_date ({to_time}).")
    if to_time - from_time >= timedelta(hours=24):
        raise DemistoException(
            f"The range {from_time} -> {to_time} is 24 hours or more. Workday only accepts Sign On requests with a range "
            f"of less than 24 hours. Split the range into several commands."
        )
    return from_time.strftime(REQUEST_DATE_FORMAT), to_time.strftime(REQUEST_DATE_FORMAT)


def parse_command_time(value: Optional[str], arg_name: str) -> Optional[datetime]:
    """
    Parse a command date argument (absolute or relative) to a UTC datetime. Naive times are treated as UTC.
    Microseconds are dropped, since requests are sent with second precision and the 24-hour check must see the same range.
    """
    if not value:
        return None
    parsed = arg_to_datetime(value, arg_name=arg_name, required=True)
    assert parsed is not None  # required=True raises instead of returning None
    parsed = parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return parsed.replace(microsecond=0)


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

        :return: Tuple containing raw JSON response and account sign-on data.
        :rtype: ``Tuple``
        """

        # Make the HTTP request.
        raw_response = self._http_request(
            method="POST",
            url_suffix="",
            data=self.generate_workday_account_signons_body(page, count, to_time, from_time),
            resp_type="text",
            timeout=120,
        )

        raw_json_response, account_signon_data = convert_to_json(raw_response)

        response_results = (
            demisto.get(
                obj=raw_json_response,
                field="Envelope.Body.Get_Workday_Account_Signons_Response.Response_Results",
                defaultParam={},
            )
            or {}
        )
        total_pages = int(response_results.get("Total_Pages", "1"))
        demisto.debug(
            f"[Request] {from_time} -> {to_time}, page {page}, count {count}: Total_Results="
            f"{response_results.get('Total_Results')}, Total_Pages={total_pages}, Page_Results={response_results.get('Page_Results')}."
        )

        return account_signon_data, total_pages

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


def process_and_filter_events(events: list, previous_run_pseudo_ids: set, checkpoint_time: datetime) -> tuple:
    """
    Drop events already sent (by the previous run or earlier in this batch) and sort the rest by Signon_DateTime.
    Returns the new events and the pseudo IDs of every event from one second before the checkpoint onwards,
    since the next run starts at the checkpoint and gets them again.
    """
    non_duplicates = []
    duplicates_count = 0
    seen_pseudo_ids: set = set()
    pseudo_ids_for_next_iteration = set()
    last_second_start_time = checkpoint_time - timedelta(seconds=TIMEDELTA)

    for event in events:
        # Add '_time' key to each event (before the pseudo ID, to match the IDs saved by previous versions)
        event["_time"] = event.get("Signon_DateTime")
        event_pseudo_id = generate_pseudo_id(event)
        if parse_event_time(event["Signon_DateTime"]) >= last_second_start_time:
            pseudo_ids_for_next_iteration.add(event_pseudo_id)
        if event_pseudo_id in previous_run_pseudo_ids or event_pseudo_id in seen_pseudo_ids:
            duplicates_count += 1
            continue
        seen_pseudo_ids.add(event_pseudo_id)
        non_duplicates.append(event)

    non_duplicates.sort(key=lambda event: parse_event_time(event["Signon_DateTime"]))
    demisto.debug(
        f"[Dedup] {len(events)} events: {duplicates_count} duplicates dropped, {len(non_duplicates)} new. "
        f"Saving {len(pseudo_ids_for_next_iteration)} pseudo IDs for the next run."
    )
    return non_duplicates, pseudo_ids_for_next_iteration


def fetch_sign_on_logs(
    client: Client, limit_to_fetch: int, from_date: str, to_date: str, first_page: Optional[tuple] = None
) -> list:
    """
    Fetches Sign On logs from workday, using the same page size on every page.
    Args:
        client: Client object.
        limit_to_fetch: limit of logs to fetch from Workday.
        from_date: Events from time.
        to_date: Events to time.
        first_page: The response of page 1 (with Count=PAGE_SIZE), if it was already retrieved.

    Returns:
        Sign On Events fetched from Workday.
    """
    page_size = max(1, min(PAGE_SIZE, limit_to_fetch))
    res, total_pages = first_page or client.retrieve_events(from_time=from_date, to_time=to_date, page=1, count=page_size)
    sign_on_logs = list(res.get("Workday_Account_Signon") or [])
    demisto.debug(
        f"[Pagination] {from_date} -> {to_date}: {total_pages} pages of up to {page_size} events. "
        f"Page 1 returned {len(sign_on_logs)} events."
    )
    page = 1
    while page < total_pages and len(sign_on_logs) < limit_to_fetch:
        page += 1
        res, _ = client.retrieve_events(from_time=from_date, to_time=to_date, page=page, count=page_size)
        page_events = res.get("Workday_Account_Signon") or []
        sign_on_logs.extend(page_events)
        demisto.debug(f"[Pagination] Page {page}/{total_pages} returned {len(page_events)} events, total {len(sign_on_logs)}.")
        if not page_events:
            break
    return sign_on_logs[:limit_to_fetch]


def get_fetch_window(client: Client, max_fetch: int, from_date: str, from_time: datetime, to_time: datetime) -> tuple:
    """
    Workday does not return sign-ons sorted by Signon_DateTime, so the fetch must read every page of its window.
    Shrink the window end until the window fits in max_fetch (at least one page).

    Returns:
        The window end and the response of page 1 for that window.
    """
    max_pages = max(1, max_fetch // PAGE_SIZE)
    for attempt in range(1, MAX_WINDOW_ATTEMPTS + 1):
        to_date = to_time.strftime(REQUEST_DATE_FORMAT)
        first_page = client.retrieve_events(from_time=from_date, to_time=to_date, page=1, count=PAGE_SIZE)
        total_pages = first_page[1]
        window_seconds = int((to_time - from_time).total_seconds())
        if total_pages <= max_pages or window_seconds <= 1 or attempt == MAX_WINDOW_ATTEMPTS:
            return to_time, first_page
        new_window_seconds = max(1, int(window_seconds * max_pages / total_pages * 0.9))
        demisto.debug(
            f"[Window] {from_date} -> {to_date} has {total_pages} pages (max {max_pages} for {max_fetch=}). "
            f"Shrinking the window from {window_seconds}s to {new_window_seconds}s."
        )
        to_time = from_time + timedelta(seconds=new_window_seconds)
    raise DemistoException("Unreachable: the window loop always returns on its last attempt.")  # pragma: no cover


def get_next_checkpoint(events: list, from_time: datetime, to_time: datetime, default: str, previous_run_pseudo_ids: set) -> str:
    """
    The checkpoint is the newest new event inside the window, whatever order Workday returned the events in.
    Events already sent by the previous run are ignored: the window start is inclusive, so the event at the previous
    checkpoint comes back on every run, and counting it would keep the checkpoint from moving in quiet periods.

    Returns:
        The Signon_DateTime of the newest new event in [from_time, to_time], or default if there is none.
    """
    events_in_window = [
        event
        for event in events
        if from_time <= parse_event_time(event["Signon_DateTime"]) <= to_time
        # pseudo IDs are computed with '_time' set, like process_and_filter_events and the saved IDs
        and generate_pseudo_id({**event, "_time": event["Signon_DateTime"]}) not in previous_run_pseudo_ids
    ]
    if not events_in_window:
        return default
    return max(events_in_window, key=lambda event: parse_event_time(event["Signon_DateTime"]))["Signon_DateTime"]


def log_events_order(events: list, from_time: datetime, to_time: datetime) -> None:
    """Debug whether Workday returned the events sorted, and how many fall outside the requested window."""
    if not events:
        return
    times = [parse_event_time(event["Signon_DateTime"]) for event in events]
    before_window = sum(event_time < from_time - timedelta(seconds=TIMEDELTA) for event_time in times)
    after_window = sum(event_time > to_time for event_time in times)
    demisto.debug(
        f"[Fetch] Received {len(events)} events: sorted_ascending={all(a <= b for a, b in itertools.pairwise(times))}, "
        f"oldest={min(times).isoformat()}, newest={max(times).isoformat()}, first={events[0]['Signon_DateTime']}, "
        f"last={events[-1]['Signon_DateTime']}, {before_window} before the window start, {after_window} after the window end."
    )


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


def fetch_sign_on_events_command(client: Client, max_fetch: int, last_run: dict):
    """
    Fetches sign on logs from Workday.
    Args:
        client: Client object.
        max_fetch: max logs to fetch set by customer.
        last_run: last run object.

    Returns:
        Sign on logs from Workday.

    """
    current_time = datetime.now(tz=timezone.utc).replace(microsecond=0)
    first_fetch_str = (current_time - timedelta(minutes=1)).strftime(REQUEST_DATE_FORMAT)
    from_date = last_run.get("last_fetch_time") or first_fetch_str
    # Workday returns times in the tenant timezone (e.g. -08:00); work in UTC, since requests are sent with a "Z" suffix.
    from_time = parse_event_time(from_date).astimezone(timezone.utc)
    from_date, from_time = limit_fetch_start(from_date, from_time, current_time)
    # Checksums in this context is used as an ID since none is provided directly from Workday.
    # This is to prevent duplicates.
    previous_run_pseudo_ids = set(last_run.get("previous_run_pseudo_ids") or [])
    demisto.debug(f"[Fetch] Getting Sign On Events from {from_date} (lag {int((current_time - from_time).total_seconds())}s).")

    # Never request a window that ends before it starts (e.g. clock skew), so the checkpoint never moves back.
    to_time, first_page = get_fetch_window(client, max_fetch, from_date, from_time, max(current_time, from_time))
    to_date = to_time.strftime(REQUEST_DATE_FORMAT)
    sign_on_events = fetch_sign_on_logs(client, first_page[1] * PAGE_SIZE, from_date, to_date, first_page=first_page)
    log_events_order(sign_on_events, from_time, to_time)

    checkpoint = get_next_checkpoint(sign_on_events, from_time, to_time, to_date, previous_run_pseudo_ids)
    non_duplicates, pseudo_ids_for_next_iteration = process_and_filter_events(
        events=sign_on_events, previous_run_pseudo_ids=previous_run_pseudo_ids, checkpoint_time=parse_event_time(checkpoint)
    )
    last_run = {"last_fetch_time": checkpoint, "previous_run_pseudo_ids": list(pseudo_ids_for_next_iteration)}
    demisto.info(
        f"[Fetch] Window {from_date} -> {to_date}: received {len(sign_on_events)}, sending {len(non_duplicates)} new events. "
        f"Next checkpoint {checkpoint} (lag {int((current_time - parse_event_time(checkpoint)).total_seconds())}s)."
    )
    demisto.debug(f"[Fetch] Saving last run as {last_run}")
    return non_duplicates, last_run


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
            from_time, to_time = get_command_time_range(args)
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
