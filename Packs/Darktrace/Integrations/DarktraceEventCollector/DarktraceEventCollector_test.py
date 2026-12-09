from freezegun import freeze_time
import demistomock as demisto
import json
import pytest


def util_load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.loads(f.read())


def mock_params(mocker, params=None):
    if params is None:
        params = {
            "first_fetch": "3 days",
            "max_fetch": "2",
            "insecure": True,
            "proxy": False,
            "base_url": '"https://mock.darktrace.com"',
            "public_creds": {"password": "example_pub"},
            "private_creds": {"password": "example_pri"},
        }
    mocker.patch.object(demisto, "params", return_value=params)


@pytest.fixture(autouse=True)
def client(mocker):
    from DarktraceEventCollector import Client

    mocker.patch.object(Client, "_http_request", return_value=None)
    mocker.patch.object(Client, "parse_respone", return_value=util_load_json("test_data/mocked_get_events.json"))
    return Client(base_url="https://mock.darktrace.com", verify=False, proxy=False, auth=("example_pub", "example_pri"))


"""*****COMMAND FUNCTIONS****"""


def test_fetch_events_max_fetch(client):
    """
    Given: A mock Darktrace client.
    When: Running fetch-events with a max_fetch of 2, while there are three events.
    Then: Ensure only two events is returned.
    """
    from DarktraceEventCollector import fetch_events

    mock_start_time = 1
    mock_end_time = 2
    max_fetch = 2
    events, _ = fetch_events(client=client, max_fetch=max_fetch, last_run={}, start_time=mock_start_time, end_time=mock_end_time)
    assert len(events) == 2


def test_fetch_events_with_last_run(client):
    """
    Given: A mock Darktrace client.
    When: Running fetch-events with a max_fetch of 2 and last run, while there are three events.
    Then: Ensure only last two events is returned.
    """
    from DarktraceEventCollector import fetch_events

    mock_start_time = 1
    mock_end_time = 2
    max_fetch = 2
    last_run = {"last_fetch_time": 1686478148000, "last_fetched_pbids": {"None": 11111}}
    events, _ = fetch_events(
        client=client, max_fetch=max_fetch, last_run=last_run, start_time=mock_start_time, end_time=mock_end_time
    )
    assert len(events) == 2
    assert events == client.parse_respone.return_value[1:]


class FakeDarktraceAPI:
    """Mimics the measured /modelbreaches behaviour: filters on "time", returns newest first, mixes instances."""

    def __init__(self, breaches):
        self.breaches = breaches
        self.now = 0

    def get_events(self, start_time, end_time):
        visible = [b for b in self.breaches if b["creationTime"] <= self.now and b["time"] >= start_time]
        return sorted(visible, key=lambda b: b["time"], reverse=True)


def test_fetch_events_newest_first_multi_instance_no_duplicates_no_gaps():
    """
    Given: The API returns breaches newest first from two Darktrace instances (pbid 1xxx and 2xxx), including
           a breach whose time is after its creationTime.
    When: Running fetch-events repeatedly, saving last run like main() does.
    Then: Every breach is fetched exactly once (XSUP-82415: the same breaches were fetched every minute,
          and instance 1 breaches were not fetched while the last pbid came from instance 2).
    """
    from DarktraceEventCollector import fetch_events

    def breach(instance, pbid, time, creation):
        return {"darktraceInstanceId": instance, "pbid": pbid, "time": time, "creationTime": creation}

    api = FakeDarktraceAPI(
        [
            breach(2, 2000000001, 1_000, 1_000),
            breach(1, 1000000001, 2_000, 2_003),
            breach(1, 1000000002, 3_001, 3_000),  # time after creationTime: froze the old cursor
            breach(2, 2000000002, 9_500, 9_500),
            breach(1, 1000000004, 9_600, 9_601),
        ]
    )
    last_run: dict = {}
    fetched = []
    for now in (3_500, 4_000, 4_500, 9_000, 9_550, 10_000, 10_500):
        api.now = now
        events, new_last_run = fetch_events(api, max_fetch=1000, last_run=last_run, start_time=0, end_time=now)
        if events:
            last_run = new_last_run
        fetched.extend(event["pbid"] for event in events)

    assert sorted(fetched) == sorted(b["pbid"] for b in api.breaches)


def test_fetch_events_upgrade_from_old_last_run():
    """
    Given: A last run saved by version 4.0.10 ({"last_fetch_time", "last_fetch_pid"}).
    When: Running fetch-events.
    Then: Breaches from last_fetch_time are fetched and last run is saved in the new per-instance format.
    """
    from DarktraceEventCollector import fetch_events

    api = FakeDarktraceAPI(
        [
            {"darktraceInstanceId": 1, "pbid": 1000000002, "time": 3_001, "creationTime": 3_000},
            {"darktraceInstanceId": 2, "pbid": 2000000001, "time": 4_000, "creationTime": 4_000},
        ]
    )
    api.now = 5_000
    events, last_run = fetch_events(
        api, max_fetch=1000, last_run={"last_fetch_time": 3_000, "last_fetch_pid": 1000000002}, start_time=0, end_time=5_000
    )
    assert [event["pbid"] for event in events] == [1000000002, 2000000001]
    assert last_run == {"last_fetch_time": 4_000, "last_fetched_pbids": {"1": 1000000002, "2": 2000000001}}


def test_fetch_events_xsup_82415_production_replay():
    """
    Given: The XSUP-82415 tenant state after a last run reset on 2026-12-08: 9 instance 1 breaches, then instance 2
           breach 2000000418993, then 37 newer instance 1 breaches, spread over 3 days and returned newest first.
    When: Running fetch-events every minute, then a new instance 1 breach is created.
    Then: All 47 breaches are fetched once in the first cycle, later cycles fetch nothing, and the new instance 1
          breach is fetched although the newest instance 2 pbid is larger. Version 4.0.10 instead fetched
          47, 46, ..., 38 breaches (425 records) and then fetched 0 of 37 returned breaches on every cycle.
    """
    from DarktraceEventCollector import fetch_events

    first_fetch = 1795700000000
    minute = 60 * 1000

    def breach(instance, pbid, index):
        creation = first_fetch + index * 90 * minute
        return {"darktraceInstanceId": instance, "pbid": pbid, "time": creation, "creationTime": creation}

    breaches = [breach(1, 1000000195490 + i, i) for i in range(9)]
    breaches += [breach(2, 2000000418993, 9)]
    breaches += [breach(1, 1000000195600 + i, 10 + i) for i in range(37)]
    api = FakeDarktraceAPI(breaches)
    api.now = breaches[-1]["creationTime"] + minute

    last_run: dict = {}
    fetched_per_cycle = []
    for cycle in range(5):
        if cycle == 3:
            breaches.append(breach(1, 1000000195700, 48))
            api.now = breaches[-1]["creationTime"] + minute
        events, new_last_run = fetch_events(api, max_fetch=1000, last_run=last_run, start_time=first_fetch, end_time=api.now)
        if events:
            last_run = new_last_run
        fetched_per_cycle.append([event["pbid"] for event in events])

    assert [len(pbids) for pbids in fetched_per_cycle] == [47, 0, 0, 1, 0]
    assert fetched_per_cycle[3] == [1000000195700]
    assert last_run["last_fetched_pbids"] == {"1": 1000000195700, "2": 2000000418993}


def test_get_events_command_limit(client):
    """
    Given: A mock Darktrace client.
    When: Running get_events_command with a limit of 2, while there are three events.
    Then: Ensure only two events is returned.
    """
    from DarktraceEventCollector import get_events_command

    mock_args = {"limit": "2"}
    mock_first_fetch_time = 1687009200
    events, _ = get_events_command(client=client, args=mock_args, first_fetch_time_timestamp=mock_first_fetch_time)
    assert len(events) == 2


@freeze_time("2023-06-20 13:40:00 UTC")
@pytest.mark.parametrize(
    "mock_date,expected_res",
    [("3 days", 1687009200), ("2021-01-01T00:00:00Z", 1609459200), ("1609459200", 1609459200)],
    ids=["XSOAR_FORMAT", "ISO_FORMAT", "TIME_STAMP_FORMAT"],
)
def test_convert_to_timestamp(mock_date, expected_res):
    """
    Given: A mock Darktrace client.
    When: Running get_events_command with a limit of 2, while there are three events.
    Then: Ensure only two events is returned.
    """
    from DarktraceEventCollector import convert_to_timestamp
    from CommonServerPython import arg_to_datetime

    parsed_date = convert_to_timestamp(date=arg_to_datetime(mock_date))
    assert parsed_date == expected_res


@freeze_time("2023-06-20 13:40:00 UTC")
def test_test_module_ok(client, mocker):
    from DarktraceEventCollector import test_module, convert_to_timestamp
    from CommonServerPython import arg_to_datetime

    params = {"max_fetch": "1", "first_fetch": "3 days"}

    mock_params(mocker, params)
    assert test_module(client, convert_to_timestamp(arg_to_datetime(params.get("first_fetch"))), last_run={}) == "ok"


@pytest.mark.parametrize(
    "params,error_msg",
    [
        ({"max_fetch": "1", "first_fetch": ""}, 'Failed to execute test-module command.\nError:\n"" is not a valid date'),
        (
            {"max_fetch": "not a number", "first_fetch": "3 days"},
            'Failed to execute test-module command.\nError:\n"not a number" is not a valid number',
        ),
        (
            {"max_fetch": "1", "first_fetch": "not a date"},
            'Failed to execute test-module command.\nError:\n"not a date" is not a valid date',
        ),
    ],
    ids=["empty_str_first_fetch", "invalid_max_fetch", "invalid_first_fetch"],
)
def test_test_module_failure(mocker, params, error_msg):
    """
    Given: different assignments for integration parameters.
    When: Running test-module command.
    Then: Make sure the correct message is returned.
    """
    from DarktraceEventCollector import main

    mock_params(mocker, params)
    mocker.patch.object(demisto, "command", return_value="test-module")
    return_error = mocker.patch("DarktraceEventCollector.return_error")
    main()
    assert return_error.call_args[0][0] == error_msg
