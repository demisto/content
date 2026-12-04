"""Unit tests for the Dataminr CTTI Event Collector.

Each test docstring states the behaviour it covers.
"""

import json
import os

import pytest
from CommonServerPython import *  # noqa: F403

from DataminrCTTIEventCollector import (
    ERRORS,
    EXPECTED_SCHEMA_VERSION,
    LOG_TYPE_NEW,
    LOG_TYPE_UPDATED,
    SEVERITY_LEVEL_TO_NAME,
    SUPPORTED_ENTITY_TYPES,
    AuthError,
    DataminrCTTIClient,
    build_event,
    demisto,
    fetch_events,
    filter_entities,
    fill_args_from_issue,
    get_match_reasons_command,
    get_real_time_intelligence_command,
    parse_ctti_timestamp,
    scope_fingerprint,
    search_alerts_command,
    strip_event_context,
)
from datetime import UTC

BASE_URL = "https://ctti.example.com/api"


def util_load_json(name):
    """Load a fixture from test_data/."""
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "test_data", name)
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


@pytest.fixture
def client():
    return DataminrCTTIClient(base_url=BASE_URL, api_key="test-key", verify=False, proxy=False)


@pytest.fixture
def params():
    return {
        "max_fetch": 1000,
        "include_event_context": False,
        "entity_types": list(SUPPORTED_ENTITY_TYPES),
        "saved_searches": "",
        "first_fetch": "3 days",
    }


class FakeClient:
    """Scripted stand-in for DataminrCTTIClient.

    Records every call so tests can assert on ordering, which matters: the stream
    anchor must be taken before the first backfill search.
    """

    def __init__(
        self,
        stream_pages=None,
        search_response=None,
        search_pages=None,
        saved_searches=None,
    ):
        self.stream_pages = list(stream_pages or [])
        self.search_response = search_response or {"results": [], "hasMore": False}
        # `search_pages`, when given, is a queue of responses popped one per call --
        # lets a test script a real multi-cycle beforeCursor drain. `search_response`
        # (a single fixed dict, returned on every call) stays the default for tests
        # that only care about one page.
        self.search_pages = list(search_pages) if search_pages is not None else None
        self.saved_searches = saved_searches or []
        self.calls = []
        self.search_bodies = []

    def get_filters(self):
        self.calls.append("get_filters")
        return {"operatorFields": []}

    def get_saved_searches(self):
        self.calls.append("get_saved_searches")
        return self.saved_searches

    def search_alerts(
        self,
        filters=None,
        search_filter=None,
        limit=100,
        before_cursor=None,
        **kwargs,
    ):
        self.calls.append("search")
        self.search_bodies.append(
            {
                "filters": filters,
                "search_filter": search_filter,
                "limit": limit,
                "before_cursor": before_cursor,
                "tokens": kwargs.get("tokens"),
            }
        )
        if self.search_pages is not None:
            if not self.search_pages:
                return {"results": [], "hasMore": False}
            return self.search_pages.pop(0)
        return self.search_response

    def stream_alerts(self, after_cursor=None, limit=100, search_ids=None, entity_types=None, kinds=None):
        self.calls.append(f"stream:{after_cursor}")
        if not self.stream_pages:
            return {"results": [], "afterCursor": after_cursor, "hasMore": False}
        return self.stream_pages.pop(0)


""" Field mapping and _time """


def test_build_event_stamps_time_and_log_type():
    """Every ingested row has a populated _time, and a source_log_type that
    distinguishes alert from alert.updated.

    Given: a live-shape CTTI alert from each stream envelope kind
    When:  build_event flattens it
    Then:  _time is populated and source_log_type reflects the kind
    """
    stream = util_load_json("stream_response.json")
    new_entry, updated_entry = stream["results"]

    new_event = build_event(new_entry["payload"], new_entry["kind"])
    updated_event = build_event(updated_entry["payload"], updated_entry["kind"])

    assert new_event["_time"]
    assert updated_event["_time"]
    assert new_event["source_log_type"] == LOG_TYPE_NEW
    assert updated_event["source_log_type"] == LOG_TYPE_UPDATED
    assert new_event["event_kind"] == "alert"
    assert updated_event["event_kind"] == "alert.updated"


@pytest.mark.parametrize(
    "raw,expected_iso",
    [
        ("2026-06-27 23:29:42.82+00", "2026-06-27T23:29:42.820000+00:00"),
        ("2026-07-09T15:28:22.597Z", "2026-07-09T15:28:22.597000+00:00"),
        ("2026-06-27 23:29:42+00", "2026-06-27T23:29:42+00:00"),
    ],
)
def test_parse_ctti_timestamp_handles_both_formats(raw, expected_iso):
    """CTTI emits a space-separated bare-offset form and strict ISO 8601, sometimes on
    the same object. Both must parse."""
    assert parse_ctti_timestamp(raw).isoformat() == expected_iso


@pytest.mark.parametrize("bad", [None, "", "not a date", "2026-13-45"])
def test_parse_ctti_timestamp_rejects_garbage(bad):
    assert parse_ctti_timestamp(bad) is None


def test_severity_derived_from_level_not_label():
    """Live CTTI emits the label "Moderate", which is not XSIAM vocabulary. Severity
    must come from the numeric level."""
    alert = {
        "alertId": "a",
        "alertTimestamp": "2026-07-09 15:29:32.46+00",
        "coreAlert": {"headline": "h", "severity": {"level": 2, "label": "Moderate"}},
    }
    event = build_event(alert, "alert")
    assert event["severity_label"] == "Moderate"
    assert event["severity_name"] == "Medium"
    assert SEVERITY_LEVEL_TO_NAME[4] == "Critical"


def test_optional_fields_absent_ingests_without_error():
    """An alert with location absent and cyberEntities empty ingests without error.

    coreAlert.subHeadline is not asserted on: it is not in the CTTI schema.
    """
    event = build_event(util_load_json("alert_minimal.json"), "alert")
    assert event["alert_id"]
    assert event["_time"]
    assert "location_name" not in event
    assert "entity_ipAddress" not in event


def test_coordinates_read_as_object():
    """Live CTTI returns coordinates as {lat, lng}, not the [lat, lng] the spec declares."""
    alert = util_load_json("search_response.json")["results"][1]
    event = build_event(alert, "alert")
    assert event["latitude"] == 35.7754301
    assert event["longitude"] == -78.6377795


def test_place_levels_mapped_to_state_and_country():
    """CTTI place levels have no 'city', and its 'region' is supra-national, so XDM
    region must come from the 'state' level."""
    alert = util_load_json("search_response.json")["results"][1]
    event = build_event(alert, "alert")
    assert event["location_state"] == "North Carolina"
    assert event["location_country"] == "United States"


def test_max_cvss_derived():
    """A derived scalar lets correlation rules apply a CVSS floor without unnesting."""
    alert = util_load_json("search_response.json")["results"][1]
    event = build_event(alert, "alert")
    assert event["max_cvss_score"] == 9.8


""" Volume controls """


def test_include_event_context_false_strips_text_fields():
    """With Include event context false, rows contain no liveBrief, intelAgents or
    predictiveIntel content."""
    alert = util_load_json("search_response.json")["results"][0]
    assert "realTimeIntelligence" in alert  # precondition

    event_with = build_event(alert, "alert")
    event_without = build_event(strip_event_context(alert), "alert")

    assert "intel_agents" in event_with
    assert "predictive_intel" in event_with
    for field in ("live_brief", "intel_agents", "predictive_intel", "intel_updated_at"):
        assert field not in event_without


def test_event_context_strip_measurably_shrinks_the_row():
    """The opt-out exists for per-gigabyte ingest cost, so it must actually reduce bytes."""
    alert = util_load_json("search_response.json")["results"][0]
    big = len(json.dumps(build_event(alert, "alert")))
    small = len(json.dumps(build_event(strip_event_context(alert), "alert")))
    assert small < big


def test_entity_type_filter_drops_unselected_buckets():
    """Entity types are operator-configurable and narrow what is ingested."""
    alert = util_load_json("search_response.json")["results"][1]
    filtered = filter_entities(alert, ["ipAddress"])
    assert set(filtered["cyberEntities"]) == {"ipAddress"}
    event = build_event(filtered, "alert")
    assert "entity_ipAddress" in event
    assert "entity_vulnerability" not in event


""" Cursor, restart and drain semantics """


def test_anchor_taken_before_backfill(params):
    """Regression test for a data-loss bug found in review.

    The stream anchor is forward-only and positioned at 'now'. Backfilling first and
    anchoring second silently drops every alert created during the backfill.

    Given: a first fetch with no persisted cursor
    When:  fetch_events runs
    Then:  the stream is anchored BEFORE the backfill search is issued
    """
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response=util_load_json("search_response.json"),
    )
    _, next_run = fetch_events(fake, {}, params)

    stream_index = next(i for i, c in enumerate(fake.calls) if c.startswith("stream:"))
    search_index = fake.calls.index("search")
    assert stream_index < search_index, f"anchor must precede backfill; got {fake.calls}"
    assert next_run["cursor"]


def test_first_fetch_uses_search_with_explicit_date_filter(params):
    """First fetch honours the configured backfill window and the underlying
    POST /alerts/search call carries an explicit date filter."""
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response=util_load_json("search_response.json"),
    )
    fetch_events(fake, {}, params)

    assert fake.search_bodies, "a backfill search must be issued on first fetch"
    filters = fake.search_bodies[0]["filters"]
    assert filters
    assert any(f["type"] == "date" and f["operator"] == "gte" for f in filters)


def test_backfill_stops_at_the_stream_anchor(params):
    """The stream covers everything after the anchor, so the backfill is bounded there.
    Without the bound a backfill that runs for hours re-sends every new alert the stream
    already delivered (seen live: ~40% extra rows)."""
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response=util_load_json("search_response.json"),
    )
    _, next_run = fetch_events(fake, {}, params)

    lte = [f for f in fake.search_bodies[0]["filters"] if f["operator"] == "lte"]
    assert len(lte) == 1
    assert lte[0]["value"].endswith("Z")
    assert "backfill_end" not in next_run, "cleared once the backfill completes"


def test_date_filter_uses_z_suffix_not_offset():
    """Regression: the CTTI search endpoint 400s on a "+00:00" offset and requires a
    "Z" suffix. Python's datetime.isoformat() produces the former, so using it broke
    every first fetch."""
    from datetime import datetime

    from DataminrCTTIEventCollector import build_date_filters

    start = datetime(2026, 9, 6, 19, 0, 0, tzinfo=UTC)
    end = datetime(2026, 9, 8, 19, 0, 0, tzinfo=UTC)
    filters = build_date_filters(start, end)

    assert filters[0]["value"] == "2026-09-06T19:00:00Z"
    assert filters[1]["value"] == "2026-09-08T19:00:00Z"
    for f in filters:
        assert "+00:00" not in f["value"], "the API rejects an offset-style timezone"
        assert f["value"].endswith("Z")


def test_backfilled_rows_are_classified_as_new(params):
    """POST /alerts/search returns bare alerts with no envelope, so there is no `kind`.
    Those rows must still carry a source_log_type."""
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response=util_load_json("search_response.json"),
    )
    events, _ = fetch_events(fake, {}, params)
    assert events
    assert all(e["source_log_type"] == LOG_TYPE_NEW for e in events)


def test_cursor_resume_has_no_gap(params):
    """Restarting the integration resumes from the persisted afterCursor with no gap."""
    fake = FakeClient(
        stream_pages=[util_load_json("stream_response.json")],
        search_response={"results": [], "hasMore": False},
    )
    last_run = {"cursor": "SAVED_CURSOR", "backfill_done": True}
    events, next_run = fetch_events(fake, last_run, params)

    assert "stream:SAVED_CURSOR" in fake.calls, "must resume from the persisted cursor"
    assert "search" not in fake.calls, "backfill must not re-run once complete"


""" Search pagination: beforeCursor, not afterCursor

Regression tests for a real bug: /alerts/search results come back
newest-first, so afterCursor (empty once you're at the newest page) is the wrong
continuation field for a backfill -- it silently terminates after one page.
beforeCursor is the correct direction, and it stays bounded by the same `gte`
filter on every page. These tests would have
caught the original single-call, no-loop bug outright.
"""


def _alert(alert_id: str) -> dict:
    # schemaVersion included so these alerts don't also trip the unrelated
    # schema-mismatch health event (EXPECTED_SCHEMA_VERSION check in
    # emit_schema_health_event) -- these tests are only about pagination.
    return {
        "alertId": alert_id,
        "alertTimestamp": "2026-07-09 17:45:00.00+00",
        "schemaVersion": "1.0",
    }


def test_backfill_continues_across_cycles_via_before_cursor(params):
    """A backfill window with more alerts than one page's worth must not be
    silently truncated -- it must keep going, one page per cycle, across
    however many scheduled cycles it takes."""
    params["max_fetch"] = 1000
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_pages=[
            {"results": [_alert("a1"), _alert("a2")], "beforeCursor": "CURSOR_1", "hasMore": True},
        ],
    )
    events, next_run = fetch_events(fake, {}, params)

    assert fake.calls.count("search") == 1, "only one page per cycle, not a full drain"
    assert {e["alert_id"] for e in events} == {"a1", "a2"}
    assert next_run["backfill_cursor"] == "CURSOR_1"
    assert not next_run.get("backfill_done"), "more history remains; must not mark done yet"

    # Next cycle resumes from the persisted cursor, against the SAME date floor.
    fake2 = FakeClient(
        stream_pages=[],
        search_pages=[
            {"results": [_alert("a3"), _alert("a4")], "beforeCursor": "CURSOR_2", "hasMore": True},
        ],
    )
    events2, next_run2 = fetch_events(fake2, next_run, params)
    assert fake2.search_bodies[0]["before_cursor"] == "CURSOR_1"
    assert fake2.search_bodies[0]["filters"] == fake.search_bodies[0]["filters"], (
        "the date floor must stay fixed across cycles, not drift forward"
    )
    assert {e["alert_id"] for e in events2} == {"a3", "a4"}
    assert next_run2["backfill_cursor"] == "CURSOR_2"

    # Final cycle: hasMore false -> backfill completes and all resume state clears.
    fake3 = FakeClient(
        stream_pages=[],
        search_pages=[{"results": [_alert("a5")], "beforeCursor": "CURSOR_3", "hasMore": False}],
    )
    events3, next_run3 = fetch_events(fake3, next_run2, params)
    assert fake3.search_bodies[0]["before_cursor"] == "CURSOR_2"
    assert {e["alert_id"] for e in events3} == {"a5"}
    assert next_run3["backfill_done"] is True
    assert "backfill_cursor" not in next_run3
    assert "backfill_start" not in next_run3


def test_backfill_page_size_bounded_by_max_fetch(params):
    """The single per-cycle search call must not ask for more than max_fetch --
    max_fetch is a hard per-cycle cap, not just an output trim."""
    params["max_fetch"] = 3
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response={"results": [_alert("a1")], "beforeCursor": "CURSOR_1", "hasMore": True},
    )
    fetch_events(fake, {}, params)

    assert fake.search_bodies[0]["limit"] == 3


def test_backfill_never_warns_even_across_many_cycles(params, mocker):
    """There is no more truncation-and-warn behaviour -- a backlog larger than one
    page's worth is just continued next cycle, silently, by design."""
    params["max_fetch"] = 1000
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_pages=[
            {"results": [_alert("a1"), _alert("a2")], "beforeCursor": "CURSOR_1", "hasMore": True},
        ],
    )
    mock_error = mocker.patch.object(demisto, "error")
    mock_health = mocker.patch.object(demisto, "updateModuleHealth")

    fetch_events(fake, {}, params)

    assert not mock_error.called
    assert not mock_health.called


""" Backfill with configured saved searches: filter (not matchedSearchIds/filters)

Regression tests for a real bug: POST /alerts/search accepts
matchedSearchIds alongside filters (200 OK) but silently ignores the search and
returns the full unfiltered date-range result -- there is no error to catch, the
request just quietly does the wrong thing. The fix sends each
configured search's own `query` (with its embedded date constraint swapped for an
explicit window) as `search_filter`, one request per search -- these tests would
have caught the original matchedSearchIds+filters bug outright.
"""


def _saved_search(search_id: str, name: str, query: list[dict]) -> dict:
    return {"id": search_id, "name": name, "query": query}


def test_backfill_uses_search_filter_from_saved_search_query(params):
    """With one saved search configured, the backfill sends that search's own
    query (date-swapped) as `search_filter` -- never `filters` alone, never a
    matchedSearchIds/searchId reference alongside a date filter."""
    params["saved_searches"] = "Corp Infrastructure"
    catalogue = [
        _saved_search(
            "3f2a1b4c-5d6e-4f70-8192-a3b4c5d6e7f8",
            "Corp Infrastructure",
            [
                {"id": "topic-field", "label": "Topic", "operator": "equals", "values": ["123"]},
                {"id": "date", "label": "Date", "operator": "gte", "values": ["30d"]},
            ],
        ),
    ]
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response=util_load_json("search_response.json"),
        saved_searches=catalogue,
    )
    fetch_events(fake, {}, params)

    assert fake.search_bodies, "a backfill search must be issued"
    body = fake.search_bodies[0]
    assert not body["filters"], "must not use the plain date-only path when a search is configured"

    search_filter = body["search_filter"]
    assert search_filter is not None
    topic_entry = next(f for f in search_filter if f["id"] == "topic-field")
    assert topic_entry["values"] == ["123"], "the search's own non-date criteria must pass through"
    date_entries = [f for f in search_filter if f["id"] == "date"]
    assert [f["operator"] for f in date_entries] == ["gte", "lte"], "bounded at the stream anchor"
    assert ["30d"] not in [f["values"] for f in date_entries], "the search's own stale relative date must be stripped"


def test_backfill_drains_multiple_saved_searches_one_at_a_time_across_cycles(params):
    """With two saved searches configured, the backfill drains the first
    search's full history (across however many cycles it takes) before moving to
    the second -- a single request can only ever reference one saved search, so
    there is no way to interleave or combine them."""
    params["saved_searches"] = "Search One,Search Two"
    catalogue = [
        _saved_search("id-1", "Search One", [{"id": "date", "label": "Date", "operator": "gte", "values": ["30d"]}]),
        _saved_search("id-2", "Search Two", [{"id": "date", "label": "Date", "operator": "gte", "values": ["7d"]}]),
    ]

    # Cycle 1: search one, one page, more history remains.
    fake1 = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_pages=[{"results": [_alert("a1")], "beforeCursor": "CURSOR_1", "hasMore": True}],
        saved_searches=catalogue,
    )
    events1, next_run1 = fetch_events(fake1, {}, params)
    assert {e["alert_id"] for e in events1} == {"a1"}
    assert next_run1.get("backfill_search_index", 0) == 0, "still on the first search"
    assert next_run1["backfill_cursor"] == "CURSOR_1"

    # Cycle 2: search one, final page -- exhausted, advance to search two.
    fake2 = FakeClient(
        stream_pages=[],
        search_pages=[{"results": [_alert("a2")], "beforeCursor": "CURSOR_2", "hasMore": False}],
        saved_searches=catalogue,
    )
    events2, next_run2 = fetch_events(fake2, next_run1, params)
    assert {e["alert_id"] for e in events2} == {"a2"}
    assert fake2.search_bodies[0]["before_cursor"] == "CURSOR_1"
    assert next_run2["backfill_search_index"] == 1, "search one exhausted; must move to search two"
    assert "backfill_cursor" not in next_run2, "cursor must reset for the new search"
    assert not next_run2.get("backfill_done")

    # Cycle 3: search two, one page, final -- both searches now exhausted.
    fake3 = FakeClient(
        stream_pages=[],
        search_pages=[{"results": [_alert("a3")], "beforeCursor": "CURSOR_3", "hasMore": False}],
        saved_searches=catalogue,
    )
    events3, next_run3 = fetch_events(fake3, next_run2, params)
    assert {e["alert_id"] for e in events3} == {"a3"}
    second_search_filter = fake3.search_bodies[0]["search_filter"]
    assert not any(f.get("values") == ["30d"] for f in second_search_filter), (
        "cycle 3 must query search two, not search one -- 30d was search one's stale date value"
    )
    assert fake3.search_bodies[0]["before_cursor"] is None, "search two's cursor must start fresh, not resume search one's"
    assert next_run3["backfill_done"] is True
    assert "backfill_search_index" not in next_run3
    assert "backfill_cursor" not in next_run3
    assert "backfill_start" not in next_run3


def test_search_cursor_not_advancing_completes_backfill_instead_of_spinning(params):
    """Regression guard mirroring the stream's own infinite-loop guard: if a cycle's
    beforeCursor comes back unchanged from what was sent, that must be treated as
    'nothing left to drain' (completing backfill), not persisted as a resume point
    that would just spin forever, one cycle at a time."""
    params["max_fetch"] = 1000
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response={"results": [_alert("a1")], "beforeCursor": "SAME_CURSOR", "hasMore": True},
    )
    events, next_run = fetch_events(fake, {}, params)
    assert next_run["backfill_cursor"] == "SAME_CURSOR"
    assert not next_run.get("backfill_done")

    fake2 = FakeClient(
        stream_pages=[],
        search_response={"results": [_alert("a2")], "beforeCursor": "SAME_CURSOR", "hasMore": True},
    )
    events2, next_run2 = fetch_events(fake2, next_run, params)

    assert next_run2["backfill_done"] is True, "an unchanged cursor must be treated as exhausted"
    assert "backfill_cursor" not in next_run2


def test_mid_batch_kill_yields_duplicates_not_gaps(params):
    """Killing the integration mid-batch produces duplicate rows on restart, not
    missing rows.

    The cursor is persisted once after a full drain. A crash mid-drain therefore
    leaves the old cursor in place and the whole drain replays.
    """
    pages = [util_load_json("stream_response_page1.json"), util_load_json("stream_response_page2.json")]

    class Crashing(FakeClient):
        def stream_alerts(self, after_cursor=None, limit=100, search_ids=None, entity_types=None, kinds=None):
            self.calls.append(f"stream:{after_cursor}")
            page = self.stream_pages.pop(0)
            if not self.stream_pages:  # crash before the final page is accounted for
                raise RuntimeError("process killed mid-drain")
            return page

    crashing = Crashing(stream_pages=list(pages))
    last_run = {"cursor": "START", "backfill_done": True}
    with pytest.raises(RuntimeError):
        fetch_events(crashing, last_run, params)

    # The persisted cursor is untouched, so the restart replays from the same point.
    assert last_run["cursor"] == "START"

    healthy = FakeClient(stream_pages=list(pages))
    events, next_run = fetch_events(healthy, dict(last_run), params)
    assert "stream:START" in healthy.calls
    assert len(events) == 2, "the full drain replays, producing duplicates rather than gaps"


def test_fetch_stops_starting_stream_pages_when_the_time_budget_is_spent(params, mocker):
    """Once the wall-clock budget is spent no new stream page is started. The cursor of the
    last page read is saved, so the next cycle continues from it: nothing is lost."""
    import DataminrCTTIEventCollector as mod

    clock = {"now": 0.0}
    mocker.patch.object(mod.time, "monotonic", side_effect=lambda: clock["now"])

    class Slow(FakeClient):
        def stream_alerts(self, *args, **kwargs):
            clock["now"] += mod.FETCH_TIME_BUDGET_SECONDS  # each page takes the whole budget
            return super().stream_alerts(*args, **kwargs)

    fake = Slow(stream_pages=[util_load_json("stream_response_page1.json"), util_load_json("stream_response_page2.json")])
    events, next_run = fetch_events(fake, {"cursor": "START", "backfill_done": True}, params)

    assert fake.calls == ["stream:START"], "page 2 must not be started"
    assert len(events) == 1
    assert next_run["cursor"] == "STREAM_CURSOR_1"

    more_events, _ = fetch_events(fake, next_run, params)
    assert fake.calls[-1] == "stream:STREAM_CURSOR_1"
    assert len(more_events) == 1, "the next cycle picks up the second page"


def test_cursor_unchanged_breaks_the_drain(params):
    """A stuck cursor was observed in production. The drain must break rather than spin."""
    stuck = util_load_json("stream_response_stuck.json")  # hasMore true, same cursor
    fake = FakeClient(stream_pages=[dict(stuck) for _ in range(50)])
    last_run = {"cursor": "STREAM_CURSOR_1", "backfill_done": True}

    fetch_events(fake, last_run, params)

    stream_calls = [c for c in fake.calls if c.startswith("stream:")]
    assert len(stream_calls) == 1, f"must stop once the cursor stops advancing, got {stream_calls}"


def test_stream_empty_page_still_advances_cursor(params):
    """The stream advances its cursor on an empty page -- the opposite of
    /alerts/search, which nulls both cursors. The advance must be persisted."""
    fake = FakeClient(stream_pages=[util_load_json("stream_response_empty.json")])
    last_run = {"cursor": "OLD", "backfill_done": True}
    events, next_run = fetch_events(fake, last_run, params)

    assert events == []
    assert next_run["cursor"] == "STREAM_CURSOR_ADVANCED"


def test_scope_change_wipes_the_watermark_entirely(params):
    """A scope change must be a FULL reset. CTTI keeps the backfill floor
    (backfill_start) and the stream cursor, so a real reset clears both, not just one. Clearing cursor is safe because it just
    re-triggers the same anchor-before-backfill sequence a genuine first fetch
    already relies on: the fresh anchor is taken BEFORE the backfill search runs,
    and that search sweeps everything under the new scope up through the present --
    so nothing between the old cursor and the new anchor is missed.
    """
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "FRESH_ANCHOR", "hasMore": False}],
        search_response=util_load_json("search_response.json"),
    )
    last_run = {
        "cursor": "STALE",
        "backfill_done": True,
        "scope_hash": "something-else",
        "backfill_start": "2026-07-01T00:00:00Z",
        "backfill_cursor": "STALE_BACKFILL_CURSOR",
    }
    _, next_run = fetch_events(fake, last_run, params)

    assert "backfill_cursor" not in next_run, (
        "a stale resume cursor belongs to the OLD scope's query -- resuming it against the new scope would be meaningless"
    )
    assert "search" in fake.calls, "scope change must re-run the backfill"
    filters = fake.search_bodies[0]["filters"]
    assert "2026-07-01" not in filters[0]["value"], (
        "a scope change must clear the frozen backfill floor and fall back to first_fetch, not resume from the old one"
    )
    assert "stream:None" in fake.calls, (
        "a scope change must clear the cursor too and re-anchor fresh, exactly like "
        "a genuine first fetch -- not resume from the stale cursor"
    )
    assert "stream:STALE" not in fake.calls
    # The anchor must still precede the backfill search, same invariant as first fetch.
    anchor_index = fake.calls.index("stream:None")
    search_index = fake.calls.index("search")
    assert anchor_index < search_index, "the fresh anchor must be taken before the backfill runs"
    assert next_run["cursor"], "a scope change must never leave the cursor empty afterward"


def test_scope_fingerprint_ignores_entity_types():
    """entity_types is a client-side retain filter and does not change what the API
    returns, so it must not trigger a re-backfill."""
    assert scope_fingerprint(["a"]) == scope_fingerprint(["a"])
    assert scope_fingerprint(["a"]) != scope_fingerprint(["b"])


def test_max_fetch_bounds_the_drain(params):
    """A drain must be bounded so a long catch-up cannot be killed by the fetch timeout
    and livelock into permanent duplicate replay."""
    params["max_fetch"] = 1
    fake = FakeClient(
        stream_pages=[
            util_load_json("stream_response_page1.json"),
            util_load_json("stream_response_page2.json"),
        ]
    )
    events, _ = fetch_events(fake, {"cursor": "X", "backfill_done": True}, params)
    assert len(events) <= 1


@pytest.mark.parametrize("bad", [0, -5])
def test_invalid_max_fetch_rejected(params, bad):
    params["max_fetch"] = bad
    with pytest.raises(ValueError):
        fetch_events(FakeClient(), {"cursor": "X", "backfill_done": True}, params)


""" Health events and error handling """


def test_schema_mismatch_emits_exactly_one_health_event_per_cycle(params, mocker):
    """A schemaVersion mismatch produces exactly one health event per fetch cycle
    and does not stop ingestion."""
    health = mocker.patch.object(demisto, "updateModuleHealth")
    fake = FakeClient(stream_pages=[util_load_json("stream_response_schema_mismatch.json")])

    events, _ = fetch_events(fake, {"cursor": "X", "backfill_done": True}, params)

    assert len(events) == 2, "ingestion must continue despite the mismatch"
    assert health.call_count == 1, "two mismatched alerts, one health event"
    assert EXPECTED_SCHEMA_VERSION in health.call_args[0][0]


def test_matching_schema_version_emits_no_health_event(params, mocker):
    health = mocker.patch.object(demisto, "updateModuleHealth")
    fake = FakeClient(stream_pages=[util_load_json("stream_response.json")])
    fetch_events(fake, {"cursor": "X", "backfill_done": True}, params)
    assert health.call_count == 0


def test_401_is_not_retried(client, requests_mock):
    """A 401 raises at once (the fetch fails with the key error) and is never retried."""
    matcher = requests_mock.get(
        f"{BASE_URL}/public/v1/alerts/stream",
        json=util_load_json("error_401.json"),
        status_code=401,
    )
    with pytest.raises(DemistoException) as err:  # noqa: F405
        client.stream_alerts()

    assert "401" in str(err.value) or "Unauthorized" in str(err.value)
    assert matcher.call_count == 1, "a 401 must not be retried"


def test_401_message_explains_jwt_expiry(client, requests_mock):
    """The 'static API key' is a JWT with a fixed expiry and no refresh path, so the
    operator needs to be told that rather than left guessing."""
    requests_mock.get(
        f"{BASE_URL}/public/v1/alerts/stream",
        json=util_load_json("error_401.json"),
        status_code=401,
    )
    with pytest.raises(DemistoException) as err:  # noqa: F405
        client.stream_alerts()
    assert "expired" in str(err.value).lower()


def test_stream_endpoint_uses_the_documented_path(client, requests_mock):
    """The stream path is undocumented in the OpenAPI spec; there is only one
    real path, no second name to probe for."""
    stream = requests_mock.get(
        f"{BASE_URL}/public/v1/alerts/stream",
        json={"results": [], "afterCursor": "C", "hasMore": False},
        status_code=200,
    )
    result = client.stream_alerts()
    assert result["afterCursor"] == "C"
    assert stream.call_count == 1


def test_stream_404_raises_an_actionable_error(client, requests_mock):
    requests_mock.get(f"{BASE_URL}/public/v1/alerts/stream", status_code=404, json={})
    with pytest.raises(DemistoException) as err:  # noqa: F405
        client.stream_alerts()
    assert "/public/v1/alerts/stream" in str(err.value)


def test_search_always_sends_a_filter(client, requests_mock):
    """POST /alerts/search with an empty body returns 400. A filter is always required."""
    matcher = requests_mock.post(
        f"{BASE_URL}/public/v1/alerts/search",
        json={"results": [], "hasMore": False},
        status_code=200,
    )
    client.search_alerts(filters=[{"type": "relative", "value": "24h"}])
    body = matcher.last_request.json()
    assert body["filters"]
    assert body["schemaVersion"] == EXPECTED_SCHEMA_VERSION


def test_page_limits_clamped_per_endpoint(client, requests_mock, mocker):
    """The stream accepts 1-100 and search accepts 1-1000. Values must be clamped to
    the correct ceiling for each."""
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    stream = requests_mock.get(
        f"{BASE_URL}/public/v1/alerts/stream",
        json={"results": [], "afterCursor": "C", "hasMore": False},
    )
    client.stream_alerts(limit=5000)
    assert int(stream.last_request.qs["limit"][0]) == 100

    search = requests_mock.post(f"{BASE_URL}/public/v1/alerts/search", json={"results": [], "hasMore": False})
    client.search_alerts(filters=[{"type": "relative", "value": "24h"}], limit=5000)
    assert search.last_request.json()["limit"] == 1000


""" Throttling

The live API permits roughly one request per second and advertises it via
x-ratelimit-* headers plus Retry-After on a 429 -- despite documenting no rate limit
at all. These tests lock in the behaviour verified against the sandbox tenant.
"""


def test_429_is_retried_and_then_succeeds(client, requests_mock, mocker):
    """A throttled request must back off and retry, not fail the fetch."""
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    requests_mock.get(
        f"{BASE_URL}/public/v1/alerts/filters",
        [
            {"json": {"title": "Too Many Requests"}, "status_code": 429, "headers": {"Retry-After": "1"}},
            {"json": {"operatorFields": []}, "status_code": 200},
        ],
    )
    assert client.get_filters() == {"operatorFields": []}


def test_persistent_429_raises_actionable_error(client, requests_mock, mocker):
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    requests_mock.get(
        f"{BASE_URL}/public/v1/alerts/filters",
        json={"title": "Too Many Requests", "detail": "ThrottlerException"},
        status_code=429,
        headers={"Retry-After": "1"},
    )
    with pytest.raises(DemistoException) as err:  # noqa: F405
        client.get_filters()
    assert "throttl" in str(err.value).lower()
    assert "one request per second" in str(err.value)


@pytest.mark.parametrize(
    "headers,attempt,expected,jittered",
    [
        ({"Retry-After": "3"}, 0, 3.0, False),
        ({"x-ratelimit-reset": "5"}, 0, 5.0, False),
        ({}, 3, 8.0, True),
        ({"Retry-After": "0"}, 0, 1.0, False),  # never below the 1 req/sec floor
        ({"Retry-After": "9999"}, 0, 30.0, False),  # capped
        ({"Retry-After": "garbage"}, 2, 4.0, True),  # unparseable falls back to backoff
    ],
)
def test_retry_after_seconds(headers, attempt, expected, jittered):
    """A server-supplied wait is an explicit directive and is never jittered; only the
    exponential fallback (no usable header) gets jitter, to avoid multiple instances
    retrying in lockstep after a shared 429."""
    from DataminrCTTIEventCollector import _retry_after_seconds

    class Resp:
        pass

    resp = Resp()
    resp.headers = headers
    result = _retry_after_seconds(resp, attempt)
    if jittered:
        assert expected <= result <= min(expected * 1.25, 30.0)
    else:
        assert result == expected


def test_rapid_calls_are_paced_one_second_apart(mocker):
    """The API returns 429 for a second rapid call, so calls are spaced 1 s apart."""
    import DataminrCTTIEventCollector as api

    fake_time = mocker.patch.object(api, "time")
    fake_time.time.side_effect = [100.0, 100.0, 100.2, 101.0]
    client = DataminrCTTIClient(base_url=BASE_URL, api_key="k")
    client._throttle()  # first call: no wait
    client._throttle()  # 0.2 s later: waits the remaining 0.8 s
    fake_time.sleep.assert_called_once()
    assert fake_time.sleep.call_args.args[0] == pytest.approx(0.8)


""" Saved searches """


def test_saved_searches_resolve_by_name_and_uuid(params):
    """Operators may configure either form; names resolve case-insensitively."""
    from DataminrCTTIEventCollector import resolve_saved_search_details

    catalogue = util_load_json("searches_response.json")["searches"]
    fake = FakeClient(saved_searches=catalogue)
    resolved = resolve_saved_search_details(fake, ["corp infrastructure", "9e8d7c6b-5a4f-4321-b0a9-8f7e6d5c4b3a"])
    assert [s["id"] for s in resolved] == [
        "3f2a1b4c-5d6e-4f70-8192-a3b4c5d6e7f8",
        "9e8d7c6b-5a4f-4321-b0a9-8f7e6d5c4b3a",
    ]


def test_unresolvable_saved_search_is_dropped_with_a_warning(mocker):
    """An unresolvable entry must not fail the run, but must be surfaced -- saved
    searches are scoped to the API key's owning user."""
    from DataminrCTTIEventCollector import resolve_saved_search_details

    error = mocker.patch.object(demisto, "error")
    fake = FakeClient(saved_searches=util_load_json("searches_response.json")["searches"])
    resolved = resolve_saved_search_details(fake, ["Corp Infrastructure", "Does Not Exist"])

    assert [s["id"] for s in resolved] == ["3f2a1b4c-5d6e-4f70-8192-a3b4c5d6e7f8"]
    assert error.call_count == 1
    assert "Does Not Exist" in error.call_args[0][0]


""" test-module validation """


def test_test_module_ok_with_healthy_config(params, mocker):
    from DataminrCTTIEventCollector import test_module

    fake = FakeClient()
    mocker.patch.object(fake, "get_filters", return_value={"operatorFields": []})
    assert test_module(fake, params) == "ok"


def test_test_module_runs_a_real_fetch_when_fetching_is_on(params, mocker):
    """With fetching on, the Test button does one real fetch of one alert."""
    from DataminrCTTIEventCollector import test_module

    fake = FakeClient(stream_pages=[{"results": [], "afterCursor": "A", "hasMore": False}])
    mocker.patch.object(fake, "get_filters", return_value={"operatorFields": []})
    assert test_module(fake, {**params, "isFetchEvents": True}) == "ok"
    assert fake.calls, "a fetch request was made"


def test_test_module_fails_when_the_real_fetch_gets_a_401(params, mocker):
    from DataminrCTTIEventCollector import test_module

    fake = FakeClient()
    mocker.patch.object(fake, "get_filters", return_value={"operatorFields": []})
    mocker.patch.object(fake, "stream_alerts", side_effect=AuthError("401"))
    mocker.patch.object(fake, "search_alerts", side_effect=AuthError("401"))
    with pytest.raises(AuthError):
        test_module(fake, {**params, "isFetchEvents": True})


def test_test_module_rejects_bad_max_fetch(params, mocker):
    from DataminrCTTIEventCollector import test_module

    fake = FakeClient()
    mocker.patch.object(fake, "get_filters", return_value={"operatorFields": []})
    params["max_fetch"] = 0
    with pytest.raises(ValueError, match="positive integer"):
        test_module(fake, params)


def test_test_module_fails_on_unresolvable_saved_search(params, mocker):
    """Anything but exactly "ok" fails the Test button, so a bad setting raises."""
    from DataminrCTTIEventCollector import test_module

    fake = FakeClient(saved_searches=util_load_json("searches_response.json")["searches"])
    mocker.patch.object(fake, "get_filters", return_value={"operatorFields": []})
    mocker.patch.object(demisto, "error")
    params["saved_searches"] = "Does Not Exist"
    with pytest.raises(ValueError, match="Does Not Exist"):
        test_module(fake, params)


def test_test_module_flags_unrecognised_entity_type(params, mocker):
    from DataminrCTTIEventCollector import test_module

    fake = FakeClient()
    mocker.patch.object(fake, "get_filters", return_value={"operatorFields": []})
    params["entity_types"] = "bogusType"
    with pytest.raises(ValueError, match="bogusType"):
        test_module(fake, params)


""" dataminrctti-saved-searches-get """


def test_list_saved_searches_command_returns_catalogue():
    from DataminrCTTIEventCollector import list_saved_searches_command

    catalogue = util_load_json("searches_response.json")["searches"]
    fake = FakeClient(saved_searches=catalogue)
    result = list_saved_searches_command(fake)
    assert result.outputs == catalogue
    assert result.outputs_prefix == "DataminrCTTI.SavedSearches"


""" dataminrctti-get-events: since override """


def test_get_events_since_overrides_first_fetch(params):
    """The manual command must be able to ask for a shorter window than the
    instance's configured First fetch time, without touching the real config."""
    from DataminrCTTIEventCollector import get_events_command

    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response=util_load_json("search_response.json"),
    )
    get_events_command(fake, {"since": "2 hours"}, params)

    assert fake.search_bodies, "since must still drive a backfill search"
    filters = fake.search_bodies[0]["filters"]
    # A "2 hours" window is far more recent than the 3-day params default would produce.
    assert filters[0]["value"] > (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_get_events_rejects_unparseable_since(params):
    """A typo'd since must raise, not silently fall back to the 3-day default."""
    from DataminrCTTIEventCollector import get_events_command

    fake = FakeClient()
    with pytest.raises(ValueError, match="since"):
        get_events_command(fake, {"since": "not a real date"}, params)


def test_get_events_returns_events_as_context(params):
    """The events land in context under DataminrCTTI.Event, keyed on alert_id."""
    from DataminrCTTIEventCollector import get_events_command

    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response=util_load_json("search_response.json"),
    )
    result, cursor = get_events_command(fake, {}, params)

    assert cursor.outputs_prefix == "DataminrCTTI.EventsCursor"
    assert result.outputs_prefix == "DataminrCTTI.Event"
    assert result.outputs == result.raw_response
    assert {"alert_id", "alert_timestamp", "headline", "severity_name", "source_log_type", "alert_url"} <= set(result.outputs[0])


def test_get_events_end_time_drops_later_alerts(params):
    """end_time keeps alerts up to that time and drops later ones (search_response.json
    holds alerts at 15:29:32 and 16:02:11 UTC)."""
    from DataminrCTTIEventCollector import get_events_command

    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response=util_load_json("search_response.json"),
    )
    result, _ = get_events_command(fake, {"end_time": "2026-07-09T16:00:00Z"}, params)
    assert len(result.outputs) == 1
    assert result.outputs[0]["alert_timestamp"] == "2026-07-09 15:29:32.46+00"

    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response=util_load_json("search_response.json"),
    )
    assert len(get_events_command(fake, {"end_time": "2026-07-09T17:00:00Z"}, params)[0].outputs) == 2


def test_get_events_rejects_unparseable_end_time(params):
    """A typo'd end_time must raise, not silently return everything."""
    from DataminrCTTIEventCollector import get_events_command

    with pytest.raises(ValueError, match="end_time"):
        get_events_command(FakeClient(), {"end_time": "not a real date"}, params)


""" Design invariant """


def test_collector_never_creates_issues(params, mocker):
    """No issue is created by the Event Collector itself. Issues are created only
    by correlation rules."""
    create_incidents = mocker.patch.object(demisto, "incidents")
    create_indicators = mocker.patch.object(demisto, "createIndicators")
    fake = FakeClient(stream_pages=[util_load_json("stream_response.json")])

    fetch_events(fake, {"cursor": "X", "backfill_done": True}, params)

    create_incidents.assert_not_called()
    create_indicators.assert_not_called()


def test_error_messages_come_from_the_shared_dict():
    """Messages live in one place so tests never duplicate them as literals."""
    assert "401" in ERRORS["UNAUTHORIZED"] or "Unauthorized" in ERRORS["UNAUTHORIZED"]
    assert "{}" in ERRORS["SCHEMA_MISMATCH"]


""" 2026-10 changes: backfill scope, budget, 401, 5xx, new fields, commands """


def test_empty_saved_searches_backfill_uses_all_saved_searches(params):
    """With no saved searches configured, the backfill runs per saved search, not unscoped."""
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        saved_searches=[{"id": "s1", "name": "One", "query": []}],
    )
    fetch_events(fake, {}, params)
    assert fake.search_bodies[0]["search_filter"] is not None
    assert fake.search_bodies[0]["filters"] is None


def test_backfill_page_size_is_max_fetch(params):
    params["max_fetch"] = 500
    fake = FakeClient(stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}])
    fetch_events(fake, {}, params)
    assert fake.search_bodies[0]["limit"] == 500


def test_stream_runs_even_when_backfill_fills_budget(params):
    params["max_fetch"] = 1
    alert = util_load_json("search_response.json")["results"][0]
    entry = util_load_json("stream_response.json")["results"][0]
    fake = FakeClient(
        stream_pages=[
            {"results": [], "afterCursor": "ANCHOR", "hasMore": False},
            {"results": [entry], "afterCursor": "NEXT", "hasMore": False},
        ],
        search_response={"results": [alert], "hasMore": True, "beforeCursor": "B1"},
    )
    events, next_run = fetch_events(fake, {}, params)
    assert len(events) == 2
    assert next_run["cursor"] == "NEXT"


def test_401_fails_the_fetch(params):
    """A rejected key raises (no swallow), so the instance shows the error."""

    class AuthFailClient(FakeClient):
        def search_alerts(self, *args, **kwargs):
            raise AuthError("401")

        def stream_alerts(self, *args, **kwargs):
            raise AuthError("401")

    with pytest.raises(AuthError):
        fetch_events(AuthFailClient(), {"cursor": "SAVED", "backfill_done": True}, params)


def test_5xx_is_retried_with_backoff(client, requests_mock, mocker):
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    requests_mock.get(
        f"{BASE_URL}/public/v1/alerts/filters",
        [{"json": {}, "status_code": 503}, {"json": {"operatorFields": []}, "status_code": 200}],
    )
    assert client.get_filters() == {"operatorFields": []}


def test_any_5xx_is_retried(client, requests_mock, mocker):
    """Every 5xx is retried, not only 500/502/503/504."""
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    requests_mock.get(
        f"{BASE_URL}/public/v1/alerts/filters",
        [{"json": {}, "status_code": 501}, {"json": {"operatorFields": []}, "status_code": 200}],
    )
    assert client.get_filters() == {"operatorFields": []}


def test_non_json_success_body_gets_a_clear_error(client, requests_mock):
    requests_mock.get(f"{BASE_URL}/public/v1/alerts/filters", text="<html>proxy page</html>", status_code=200)
    with pytest.raises(DemistoException) as err:  # noqa: F405
        client.get_filters()
    assert "not valid JSON" in str(err.value)
    assert "proxy page" in str(err.value)


def test_persistent_5xx_says_unavailable_not_throttled(client, requests_mock, mocker):
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    requests_mock.get(f"{BASE_URL}/public/v1/alerts/filters", json={"title": "Service Unavailable"}, status_code=503)
    with pytest.raises(DemistoException) as err:  # noqa: F405
        client.get_filters()
    assert "server error 503" in str(err.value)
    assert "throttl" not in str(err.value).lower()


def test_build_event_flattens_core_alert_fields():
    alert = {
        "alertId": "a1",
        "coreAlert": {
            "headline": "h",
            "subHeadline": {"title": "t", "content": ["c1", "c2"]},
            "source": {"expandedHref": "https://x", "text": "orig", "englishText": "eng"},
            "location": {"coordinates": {"lat": 1.5, "lng": 2.5}},
        },
        "classification": {"companies": [{"name": "Acme"}]},
        "cyberEntities": {"ipAddress": [{"id": "1.2.3.4"}], "threatActor": [{"id": "x"}]},
        "appLinks": {"detail": "https://app/a1"},
        "links": {"realTimeIntelligence": "https://rti/e1"},
        "matchedSavedSearches": [{"id": "s1", "name": "One"}],
    }
    event = build_event(alert, "alert")
    assert event["sub_headline_title"] == "t"
    assert event["sub_headline"] == ["c1", "c2"]
    assert event["source_text"] == "eng"
    assert event["source_url"] == "https://x"
    assert (event["latitude"], event["longitude"]) == (1.5, 2.5)
    assert event["matched_companies"] == ["Acme"]
    assert event["entity_ipAddress"] == ["1.2.3.4"]
    assert event["entity_threatActor"] == ["x"]
    assert event["alert_url"] == "https://app/a1"
    assert event["rti_link"] == "https://rti/e1"
    assert event["matched_searches"] == ["One"]


def test_severity_flash_maps_to_critical():
    assert SEVERITY_LEVEL_TO_NAME[5] == "Critical"
    assert SEVERITY_LEVEL_TO_NAME[2] == "Medium"


def test_rti_single_404_says_not_event_id(client, requests_mock):
    requests_mock.get(f"{BASE_URL}/public/v1/real-time-intelligence/a1", status_code=404, json={})
    with pytest.raises(DemistoException, match="eventId"):
        get_real_time_intelligence_command(client, {"event_id": "a1"})


def test_rti_bulk_for_many_ids(client, requests_mock):
    requests_mock.post(
        f"{BASE_URL}/public/v1/real-time-intelligence/bulk",
        json=[{"eventId": "e1", "updatedAt": "t"}, {"eventId": "e2"}],
    )
    result = get_real_time_intelligence_command(client, {"event_id": "e1,e2"})
    assert [i["eventId"] for i in result.outputs] == ["e1", "e2"]
    assert requests_mock.last_request.json() == {"eventIds": ["e1", "e2"]}


def test_search_alerts_command_sends_date_filter(client, requests_mock):
    requests_mock.post(f"{BASE_URL}/public/v1/alerts/search", json={"results": [{"alertId": "a1"}]})
    result = search_alerts_command(client, {"since": "24 hours", "limit": "10"})
    body = requests_mock.last_request.json()
    assert body["limit"] == 10
    assert any(f["type"] == "date" for f in body["filters"])
    assert result.outputs[0]["alertId"] == "a1"


def test_search_alerts_command_by_alert_id_sends_only_alert_ids(client, requests_mock):
    """An alert_id lookup sends alertIds with no filters/filter, so the alert resolves at
    any age; since/until are ignored."""
    requests_mock.post(f"{BASE_URL}/public/v1/alerts/search", json={"results": [{"alertId": "a1"}]})
    result = search_alerts_command(client, {"alert_id": "a1", "since": "1 hour", "until": "now", "limit": "10"})
    assert requests_mock.last_request.json() == {
        "limit": 10,
        "schemaVersion": EXPECTED_SCHEMA_VERSION,
        "alertIds": ["a1"],
    }
    assert result.outputs[0]["alertId"] == "a1"


def test_search_alerts_command_alert_id_with_saved_search_errors(client, requests_mock):
    """alertIds with a saved search's filter is a 400 from the API, so it is rejected up front."""
    with pytest.raises(ValueError, match="saved_search"):
        search_alerts_command(client, {"alert_id": "a1", "saved_search": "s1"})
    assert not requests_mock.called


def test_match_reasons_command_sends_saved_search_ids(client, requests_mock, mocker):
    """The spec's body takes savedSearchIds (a `filter` body returns nothing),
    and the reasons come back per search under savedSearchMatches."""
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    requests_mock.get(
        f"{BASE_URL}/public/v1/searches",
        json={"searches": [{"id": "s1", "name": "Iran-Affiliated Threat Actors", "query": []}]},
    )
    requests_mock.post(
        f"{BASE_URL}/public/v1/alerts/match-reasons",
        json={
            "queryMatches": [],
            "objectMatches": [],
            "savedSearchMatches": [
                {
                    "id": "s1",
                    "name": "Iran-Affiliated Threat Actors",
                    "queryMatches": [
                        {"fieldName": "Topic", "operator": "equals", "matches": [{"value": "1", "label": "Data Exposure"}]},
                        {
                            "fieldName": "Threat Actor",
                            "operator": "equals",
                            "matches": [{"name": {"value": "lyceum", "label": "lyceum"}}],
                        },
                    ],
                }
            ],
        },
    )
    result = get_match_reasons_command(client, {"alert_id": "a1", "saved_search": "iran-affiliated threat actors"})
    assert requests_mock.last_request.json() == {"alertId": "a1", "savedSearchIds": ["s1"]}
    assert result.outputs["alertId"] == "a1"
    assert "Data Exposure" in result.readable_output
    assert "lyceum" in result.readable_output


def test_match_reasons_command_rejects_unknown_saved_search(client, requests_mock):
    requests_mock.get(f"{BASE_URL}/public/v1/searches", json={"searches": []})
    with pytest.raises(ValueError, match="not found"):
        get_match_reasons_command(client, {"alert_id": "a1", "saved_search": "nope"})


def test_saved_searches_are_looked_up_once_until_the_setting_changes(params):
    """GET /searches runs on the first cycle and again only when "Saved searches" changes."""
    params["saved_searches"] = "Corp Infrastructure"
    fake = FakeClient(saved_searches=util_load_json("searches_response.json")["searches"])

    _, last_run = fetch_events(fake, {}, params)
    _, last_run = fetch_events(fake, last_run, params)
    _, last_run = fetch_events(fake, last_run, params)
    assert fake.calls.count("get_saved_searches") == 1

    params["saved_searches"] = "Corp Infrastructure,9e8d7c6b-5a4f-4321-b0a9-8f7e6d5c4b3a"
    fetch_events(fake, last_run, params)
    assert fake.calls.count("get_saved_searches") == 2


""" Saved-search tokens (AND/OR logic) on the backfill """


def test_backfill_keeps_the_saved_search_or_logic(params):
    """A search "A OR B" must not be backfilled as "A AND B". Its tokens count only the
    non-date chips, and the date chips go last, so the saved tokens are sent as they are
    (the API returns 400 for a token pointing at the date chip)."""
    params["saved_searches"] = "Either"
    search = _saved_search(
        "s-or",
        "Either",
        [
            {"id": "topic-a", "operator": "equals", "values": ["1"]},
            {"id": "topic-b", "operator": "equals", "values": ["2"]},
            {"id": "date", "operator": "gte", "values": ["7d"]},
        ],
    )
    search["tokens"] = [{"f": 0}, {"op": "OR"}, {"f": 1}]
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response=util_load_json("search_response.json"),
        saved_searches=[search],
    )
    fetch_events(fake, {}, params)
    body = fake.search_bodies[0]
    assert [f["id"] for f in body["search_filter"]] == ["topic-a", "topic-b", "date", "date"]
    assert body["tokens"] == [{"f": 0}, {"op": "OR"}, {"f": 1}]


def test_saved_search_without_tokens_sends_none():
    from DataminrCTTIEventCollector import build_saved_search_tokens

    assert build_saved_search_tokens({"query": [], "tokens": None}) is None


def test_backfill_rows_carry_the_saved_search_they_came_from(params):
    """A filtered search omits matchedSavedSearches (spec + live), so the backfill stamps
    the active search; otherwise issues would show no saved search and get no match reasons."""
    params["saved_searches"] = "Corp Infrastructure"
    search = _saved_search("s1", "Corp Infrastructure", [{"id": "t", "operator": "equals", "values": ["1"]}])
    response = util_load_json("search_response.json")
    for alert in response["results"]:
        alert.pop("matchedSavedSearches", None)
    fake = FakeClient(
        stream_pages=[{"results": [], "afterCursor": "ANCHOR", "hasMore": False}],
        search_response=response,
        saved_searches=[search],
    )
    events, _ = fetch_events(fake, {}, params)
    assert events
    assert all(e["matched_searches"] == ["Corp Infrastructure"] for e in events)
    assert all(e["matched_search_ids"] == ["s1"] for e in events)


""" ✨ flag and latest-row timestamp """


def test_intel_flag_survives_stripped_event_context(params):
    """The rules add ✨ from has_intel_agents, which must be set even when the large
    intelligence text is left out of the dataset (the default)."""
    from DataminrCTTIEventCollector import build_events

    alert = util_load_json("stream_response.json")["results"][0]["payload"]
    rti = {"updatedAt": "2026-10-21T17:43:44Z"}
    with_agents = {**alert, "realTimeIntelligence": {**rti, "agenticContext": [{"summary": [{"title": "t", "content": "c"}]}]}}
    # Seen live: a block with only version/timestamp has nothing to show, so no ✨.
    placeholder = {**alert, "realTimeIntelligence": {**rti, "agenticContext": [{"version": "current", "timestamp": "x"}]}}
    without = {**alert, "realTimeIntelligence": rti}
    events = build_events([("alert", with_agents), ("alert", placeholder), ("alert", without)], {}, params)
    assert [e["has_intel_agents"] for e in events] == [True, False, False]
    assert "intel_agents" not in events[0]
    assert events[0]["intel_updated_at"] == "2026-10-21T17:43:44Z"


def test_updated_at_comes_from_the_stream_entry(params):
    """The rules keep the newest row per alert_id by updated_at: the stream entry's own
    updatedAt, falling back to the alert time for backfilled rows."""
    entry = {"kind": "alert.updated", "id": "x", "updatedAt": "2026-10-21T17:45:45.123Z", "payload": None}
    alert = util_load_json("stream_response.json")["results"][0]["payload"]
    entry["payload"] = {**alert, "alertId": "x"}
    fake = FakeClient(stream_pages=[{"results": [entry], "afterCursor": "NEXT", "hasMore": False}])
    events, _ = fetch_events(fake, {"backfill_done": True, "cursor": "ANCHOR"}, params)
    streamed = [e for e in events if e["alert_id"] == "x"]
    assert streamed
    assert streamed[0]["updated_at"] == "2026-10-21T17:45:45.123000Z"
    backfilled = build_event(alert, "alert")
    assert backfilled["updated_at"].startswith(parse_ctti_timestamp(alert["alertTimestamp"]).strftime("%Y-%m-%dT%H:%M:%S"))


def test_issue_args_fill_in_when_missing(mocker):
    """Item 7: in an issue's War Room, left-out ids come from the issue; a typed value wins."""
    issue = {"eventid": "ev1", "CustomFields": {"dataminrcttialertid": "al1", "dataminrcttimatchedsavedsearches": "s1,s2"}}
    mocker.patch.object(demisto, "incident", return_value=issue)
    assert fill_args_from_issue("dataminrctti-real-time-intelligence-get", {}) == {"event_id": "ev1"}
    assert fill_args_from_issue("dataminrctti-match-reasons-get", {"alert_id": "typed"}) == {
        "alert_id": "typed",
        "saved_search": "s1,s2",
    }
    assert fill_args_from_issue("dataminrctti-entity-get", {}) == {}


def test_fetch_events_never_reads_the_issue(mocker):
    """fetch-events has no issue (demisto.incident() fails there); it must not be called."""
    incident = mocker.patch.object(demisto, "incident", side_effect=TypeError("'NoneType' object is not subscriptable"))
    assert fill_args_from_issue("fetch-events", {}) == {}
    incident.assert_not_called()


def test_match_reasons_requires_ids_outside_an_issue():
    with pytest.raises(ValueError, match="required"):
        get_match_reasons_command(None, {})


""" Saved-search scope, one-shot commands, stream and parsing edge cases """


def test_fetch_raises_and_does_not_cache_when_no_saved_search_resolves(params):
    """A misconfigured saved search must fail the fetch rather than widen the scope to
    every alert, and the empty result must not be cached, so the next cycle resolves again."""
    from DataminrCTTIEventCollector import fetch_alerts

    params["saved_searches"] = "Typo"
    fake = FakeClient(saved_searches=[_saved_search("id-1", "Real Search", [])])
    last_run: dict = {}

    with pytest.raises(DemistoException, match="None of the configured saved searches") as err:  # noqa: F405
        fetch_alerts(fake, last_run, params)

    assert "Typo" in str(err.value)
    assert "real search" in str(err.value)
    assert "saved_search_cache" not in last_run
    assert "search" not in fake.calls, "nothing may be fetched unscoped"

    # The search is created in CTTI later: the next cycle resolves it.
    fake.saved_searches.append(_saved_search("id-2", "Typo", []))
    _, next_run = fetch_alerts(fake, last_run, params)
    assert [s["id"] for s in next_run["saved_search_cache"]["searches"]] == ["id-2"]


def test_get_events_cursor_pages_through_every_saved_search(params):
    """One cycle per call; passing the returned cursor back reaches the next saved search."""
    from DataminrCTTIEventCollector import get_events_command

    params["saved_searches"] = "Search One,Search Two"
    catalogue = [_saved_search("id-1", "Search One", []), _saved_search("id-2", "Search Two", [])]
    fake = FakeClient(
        stream_pages=[
            {"results": [], "afterCursor": "ANCHOR", "hasMore": False},
            {"results": [], "afterCursor": "ANCHOR", "hasMore": False},
            {"results": [], "afterCursor": "ANCHOR", "hasMore": False},
        ],
        search_pages=[
            {"results": [_alert("a1")], "beforeCursor": "C1", "hasMore": False},
            {"results": [_alert("a2")], "beforeCursor": "C2", "hasMore": False},
        ],
        saved_searches=catalogue,
    )

    first, cursor = get_events_command(fake, {"limit": "50"}, params)
    assert [e["alert_id"] for e in first.raw_response] == ["a1"]
    assert cursor.outputs["backfill_done"] is False

    second, cursor = get_events_command(fake, {"limit": "50", "cursor": cursor.outputs["cursor"]}, params)
    assert [e["alert_id"] for e in second.raw_response] == ["a2"]
    assert cursor.outputs["backfill_done"] is True


def test_cursor_leaves_out_the_saved_search_cache_and_round_trips():
    from DataminrCTTIEventCollector import decode_cursor, encode_cursor

    state = {"cursor": "S1", "backfill_done": False, "saved_search_cache": {"config": "x", "searches": [{"query": "q"}]}}
    assert decode_cursor(encode_cursor(state)) == {"cursor": "S1", "backfill_done": False}
    assert decode_cursor("") == {}


@pytest.mark.parametrize("bad", ["not base64 !!", "WzEsMl0="])  # garbage, and a JSON list
def test_a_bad_cursor_is_rejected(bad):
    from DataminrCTTIEventCollector import decode_cursor

    with pytest.raises(ValueError, match="cursor is not valid"):
        decode_cursor(bad)


@pytest.mark.parametrize("limit", ["0", "-5"])
def test_get_events_and_alerts_get_reject_a_non_positive_limit(params, client, limit):
    from DataminrCTTIEventCollector import get_events_command

    with pytest.raises(ValueError, match="limit"):
        get_events_command(FakeClient(), {"limit": limit}, params)
    with pytest.raises(ValueError, match="limit"):
        search_alerts_command(client, {"limit": limit})


def test_stream_drain_stops_on_an_empty_page_with_an_advancing_cursor(params):
    """hasMore true, a new cursor every page, but no entries: the drain must not spin."""
    empty_pages = [{"results": [], "afterCursor": f"C{i}", "hasMore": True} for i in range(1, 50)]
    fake = FakeClient(stream_pages=empty_pages)

    _, next_run = fetch_events(fake, {"cursor": "C0", "backfill_done": True}, params)

    stream_calls = [c for c in fake.calls if c.startswith("stream:")]
    assert len(stream_calls) == 1
    assert next_run["cursor"] == "C1"


def test_unparseable_first_fetch_raises_during_fetch(params):
    from DataminrCTTIEventCollector import fetch_alerts

    params["first_fetch"] = "not a real date"
    with pytest.raises(ValueError, match="First Fetch Time"):
        fetch_alerts(FakeClient(), {}, params)


def test_parse_ctti_timestamp_truncates_a_nanosecond_fraction():
    parsed = parse_ctti_timestamp("2026-06-27T23:27:52.316123456Z")
    assert parsed.isoformat() == "2026-06-27T23:27:52.316123+00:00"


def test_schema_health_event_is_skipped_without_a_schema_version(mocker):
    from DataminrCTTIEventCollector import emit_schema_health_event

    health = mocker.patch.object(demisto, "updateModuleHealth")
    assert emit_schema_health_event("", {}, "cycle") is False
    health.assert_not_called()


def test_rti_event_id_is_url_quoted(client, requests_mock):
    matcher = requests_mock.get(f"{BASE_URL}/public/v1/real-time-intelligence/a%2Fb%3Fc", json={"eventId": "x"})
    client.get_real_time_intelligence("a/b?c")
    assert matcher.called
    assert matcher.last_request.url.endswith("/real-time-intelligence/a%2Fb%3Fc")


def test_rti_error_other_than_404_is_not_reported_as_a_missing_event(client, requests_mock):
    """A 400 whose text happens to contain "404" must not take the not-an-eventId branch."""
    requests_mock.get(
        f"{BASE_URL}/public/v1/real-time-intelligence/e404",
        status_code=400,
        json={"title": "Bad request", "detail": "error 404 in body"},
    )
    with pytest.raises(DemistoException, match="400") as err:  # noqa: F405
        get_real_time_intelligence_command(client, {"event_id": "e404"})
    assert "eventId" not in str(err.value)


@pytest.mark.parametrize("body", [["a"], "gateway down"])
def test_error_body_that_is_not_an_object_still_gives_the_http_error(client, requests_mock, body):
    requests_mock.get(f"{BASE_URL}/public/v1/alerts/filters", status_code=400, json=body)
    with pytest.raises(DemistoException, match="400 Bad Request"):  # noqa: F405
        client.get_filters()


@pytest.mark.parametrize(
    "location, expected",
    [({"coordinates": {"lat": 1.5, "lng": 2.5}}, (1.5, 2.5)), ({"coordinates": [1.5, 2.5]}, (1.5, 2.5)), ({}, (None, None))],
)
def test_coordinates_accept_an_object_or_the_spec_array(location, expected):
    """The spec documents [lat, lng]; live tenants send an object. Either must not break the fetch."""
    from DataminrCTTIEventCollector import _coordinates

    assert _coordinates(location) == expected
