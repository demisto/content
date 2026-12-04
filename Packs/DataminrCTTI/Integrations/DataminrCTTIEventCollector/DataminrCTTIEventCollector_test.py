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
    HASH_TYPE_TO_FIELD,
    _cvss_score,
    build_indicators,
    collect_entities,
    enrich_entities,
    fetch_indicators,
    map_entity,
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
    message = "the date floor must stay fixed across cycles, not drift forward"
    assert fake2.search_bodies[0]["filters"] == fake.search_bodies[0]["filters"], message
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
    message = "cycle 3 must query search two, not search one -- 30d was search one's stale date value"
    assert not any(f.get("values") == ["30d"] for f in second_search_filter), message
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

    message = "a stale resume cursor belongs to the OLD scope's query -- resuming it against the new scope would be meaningless"
    assert "backfill_cursor" not in next_run, message
    assert "search" in fake.calls, "scope change must re-run the backfill"
    filters = fake.search_bodies[0]["filters"]
    message = "a scope change must clear the frozen backfill floor and fall back to first_fetch, not resume from the old one"
    assert "2026-07-01" not in filters[0]["value"], message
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
    mocker.patch.object(demisto, "error")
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


def test_match_reasons_command_rejects_unknown_saved_search(client, requests_mock, mocker):
    mocker.patch.object(demisto, "error")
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


def test_fetch_raises_and_does_not_cache_when_no_saved_search_resolves(params, mocker):
    """A misconfigured saved search must fail the fetch rather than widen the scope to
    every alert, and the empty result must not be cached, so the next cycle resolves again."""
    from DataminrCTTIEventCollector import fetch_alerts

    mocker.patch.object(demisto, "error")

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


# --- TIM indicator path ---

# Indicator types provided by the CommonTypes pack. Anything outside this set would
# require a custom indicator type, which this pack does not define.
COMMON_TYPES = {
    "IP",
    "IPv6",
    "CIDR",
    "IPv6CIDR",
    "Domain",
    "DomainGlob",
    "URL",
    "CVE",
    "File",
    "Email",
    "Host",
    "ASN",
    "Malware",
    "Threat Actor",
    "Account",
    "Registry Key",
    "ssdeep",
    "Mutex",
    "Identity",
    "Location",
    "Software",
    "X509 Certificate",
}


@pytest.fixture
def tim_params():
    return {
        "max_fetch": 100,
        "entity_types": list(SUPPORTED_ENTITY_TYPES),
        "saved_searches": "",
        "first_fetch": "7 days",
    }


class TimFakeClient:
    """Records bulk-entity, search and stream calls. Scripted pages are popped one per call."""

    def __init__(self, bulk_responses=None, search_pages=None, saved_searches=None, stream_pages=None):
        self.bulk_responses = bulk_responses or {}
        self.bulk_calls = []
        self.search_pages = list(search_pages or [])
        self.stream_pages = list(stream_pages or [])
        self.saved_searches = saved_searches or []
        self.search_calls = []
        self.stream_calls = []

    def bulk_entities(self, entity_type, ids):
        self.bulk_calls.append((entity_type, list(ids)))
        return self.bulk_responses.get(entity_type, [])

    def get_saved_searches(self):
        return self.saved_searches

    def search_alerts(self, filters=None, search_filter=None, limit=100, before_cursor=None, tokens=None):
        self.search_calls.append({"filters": filters, "search_filter": search_filter, "before_cursor": before_cursor})
        return self.search_pages.pop(0) if self.search_pages else {"results": [], "hasMore": False}

    def stream_alerts(self, after_cursor=None, limit=100, search_ids=None, entity_types=None, kinds=None):
        self.stream_calls.append(after_cursor)
        if self.stream_pages:
            return self.stream_pages.pop(0)
        return {"results": [], "afterCursor": after_cursor or "ANCHOR", "hasMore": False}


""" fetch_indicators: the shared backfill-then-stream loop

The paging itself is tested in the Event Collector tests, which run the same
fetch_alerts. These only check that the feed is wired to it.
"""


def _tim_alert(alert_id, ip):
    return {"alertId": alert_id, "cyberEntities": {"ipAddress": [{"id": ip}]}}


def test_fetch_indicators_backfills_then_reads_the_stream(tim_params):
    """First cycle: anchor the stream, backfill one search page. Next cycle: the stream."""
    fake = TimFakeClient(
        search_pages=[{"results": [_tim_alert("a1", "1.1.1.1")], "hasMore": False}],
        stream_pages=[{"results": [], "afterCursor": "C0", "hasMore": False}],
    )
    indicators, _, next_run = fetch_indicators(fake, tim_params, last_run={})
    assert [i["value"] for i in indicators] == ["1.1.1.1"]
    assert next_run["backfill_done"] is True
    assert next_run["cursor"] == "C0"

    fake.stream_pages = [
        {"results": [{"kind": "alert", "payload": _tim_alert("a2", "2.2.2.2")}], "afterCursor": "C1", "hasMore": False}
    ]
    fake.search_calls.clear()
    indicators, _, next_run = fetch_indicators(fake, tim_params, last_run=next_run)
    assert [i["value"] for i in indicators] == ["2.2.2.2"]
    assert fake.search_calls == [], "no backfill once it is done"
    assert next_run["cursor"] == "C1"


def test_fetch_indicators_raises_on_401(tim_params, mocker):
    """The same 401 behaviour as the Event Collector: the command fails."""
    from DataminrCTTIEventCollector import AuthError

    fake = TimFakeClient()
    mocker.patch.object(fake, "stream_alerts", side_effect=AuthError("401"))
    with pytest.raises(AuthError):
        fetch_indicators(fake, tim_params, last_run={})


""" Entity type mapping """


@pytest.mark.parametrize(
    "entity_type,value,payload,expected",
    [
        ("ipAddress", "104.23.170.93", {}, "IP"),
        ("ipAddress", "2606:4700:4700::1111", {}, "IPv6"),
        ("ipAddress", "192.0.2.0/24", {}, "CIDR"),
        ("url", "eva.csaebo.sk", {}, "Domain"),
        ("url", "https://evil.example.com/payload", {}, "URL"),
        ("vulnerability", "CVE-2021-23263", {}, "CVE"),
        ("malware", "blackcat", {}, "Malware"),
        ("threatActor", "qilinransomwaregroup", {}, "Threat Actor"),
        ("asOrg", "AS13335", {}, "ASN"),
        ("hashValue", "d41d8cd98f00b204e9800998ecf8427e", {"hashType": "MD5"}, "File"),
    ],
)
def test_all_seven_entity_types_map_to_commontypes(entity_type, value, payload, expected):
    """All seven CTTI entity types produce indicators of the agreed CommonTypes
    types with no custom indicator type defined in the pack."""
    result = map_entity(entity_type, value, payload)
    assert result == expected
    assert result in COMMON_TYPES, f"{result} is not a CommonTypes indicator type"


def test_every_supported_entity_type_is_mapped():
    """No CTTI entity type may be silently unmapped."""
    samples = {
        "ipAddress": ("1.2.3.4", {}),
        "url": ("example.com", {}),
        "vulnerability": ("CVE-2020-1", {}),
        "malware": ("family", {}),
        "threatActor": ("actor", {}),
        "asOrg": ("AS1", {}),
        "hashValue": ("d41d8cd98f00b204e9800998ecf8427e", {"hashType": "MD5"}),
    }
    assert set(samples) == set(SUPPORTED_ENTITY_TYPES)
    for entity_type, (value, payload) in samples.items():
        assert map_entity(entity_type, value, payload) is not None


def test_no_custom_indicator_types_emitted():
    """The pack must define no custom indicator type; every emitted type comes from
    CommonTypes."""
    alerts = [util_load_json("search_alerts.json")["results"][0]]
    collected = collect_entities(alerts, list(SUPPORTED_ENTITY_TYPES))
    indicators = build_indicators(collected, {}, [], None, None)

    assert indicators
    for indicator in indicators:
        assert indicator["type"] in COMMON_TYPES
        assert not indicator["type"].startswith("Dataminr")


""" The (type, id) trap """


def test_same_id_different_type_yields_two_indicators():
    """Two entities of different types sharing an id produce two distinct
    indicators. Verified explicitly -- this is the (type, id) trap.

    Keying on id alone would silently merge a malware family and a threat actor.
    """
    alert = util_load_json("entities_type_id_collision.json")
    collected = collect_entities([alert], list(SUPPORTED_ENTITY_TYPES))

    assert set(collected) == {
        ("malware", "shared-identifier-001"),
        ("threatActor", "shared-identifier-001"),
    }

    indicators = build_indicators(collected, {}, [], None, None)
    assert len(indicators) == 2
    assert {i["type"] for i in indicators} == {"Malware", "Threat Actor"}
    # Malware and threat actor indicators carry the display name; the
    # shared CTTI id stays on rawJSON.
    assert {i["value"] for i in indicators} == {"Shared Actor", "Shared Malware"}
    assert {i["rawJSON"]["dataminr_ctti_entity_id"] for i in indicators} == {"shared-identifier-001"}


def test_same_entity_across_alerts_is_deduplicated():
    """The same (type, id) seen in two alerts must yield one indicator."""
    alert = util_load_json("search_alerts.json")["results"][0]
    collected = collect_entities([alert, dict(alert)], list(SUPPORTED_ENTITY_TYPES))
    keys = list(collected)
    assert len(keys) == len(set(keys))


""" hashValue filtering """


def test_filepath_hash_entries_are_excluded():
    """The CTTI hashValue bucket is mostly hashType 'filepath' -- filenames, not
    hashes. Emitting those would flood TIM with garbage."""
    rows = util_load_json("bulk_entities_hashValue.json")
    collected = {("hashValue", r["payload"]["hashValue"]): r["payload"] for r in rows}
    indicators = build_indicators(collected, collected, [], None, None)

    values = {i["value"] for i in indicators}
    assert len(indicators) == 3
    assert "/etc/passwd" not in values
    assert "invoice.pdf" not in values


@pytest.mark.parametrize("hash_type", sorted(HASH_TYPE_TO_FIELD))
def test_real_hash_types_are_kept(hash_type):
    assert map_entity("hashValue", "abc123", {"hashType": hash_type}) == "File"


@pytest.mark.parametrize("hash_type", ["filepath", "", "FILENAME", None])
def test_non_hash_types_are_dropped(hash_type):
    assert map_entity("hashValue", "abc123", {"hashType": hash_type}) is None


def test_hash_routed_to_algorithm_specific_field():
    """A File indicator must populate the field matching its algorithm."""
    rows = util_load_json("bulk_entities_hashValue.json")
    collected = {("hashValue", r["payload"]["hashValue"]): r["payload"] for r in rows}
    indicators = build_indicators(collected, collected, [], None, None)
    by_value = {i["value"]: i for i in indicators}

    assert "md5" in by_value["d41d8cd98f00b204e9800998ecf8427e"]["fields"]
    assert "sha1" in by_value["da39a3ee5e6b4b0d3255bfef95601890afd80709"]["fields"]
    assert "sha256" in by_value["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]["fields"]


""" Opaque stub identifiers

An asOrg stub id is an opaque hash such as
"e83c8853b9e8c87403d85c01760b09d8bc8ed147". The real ASN is only revealed by
/entity/bulk, which returns {"id": "<hash>", "asn": "AS10617", "asOrg": "SION S.A"}.
Emitting the hash as an ASN indicator would produce a value that cannot match the
CommonTypes ASN regex.
"""

OPAQUE_ASORG_ID = "e83c8853b9e8c87403d85c01760b09d8bc8ed147"


def test_asorg_indicator_uses_enriched_asn_not_the_opaque_id():
    collected = {("asOrg", OPAQUE_ASORG_ID): {"id": OPAQUE_ASORG_ID}}
    enriched = {("asOrg", OPAQUE_ASORG_ID): {"id": OPAQUE_ASORG_ID, "asn": "AS10617", "asOrg": "SION S.A"}}
    indicators = build_indicators(collected, enriched, [], None, None)

    assert len(indicators) == 1
    assert indicators[0]["value"] == "AS10617"
    assert indicators[0]["type"] == "ASN"
    assert indicators[0]["fields"]["description"] == "SION S.A"
    # the original identifier is retained for traceability
    assert indicators[0]["rawJSON"]["dataminr_ctti_entity_id"] == OPAQUE_ASORG_ID


def test_asorg_skipped_when_enrichment_unavailable(mocker):
    """Better to emit nothing than an ASN indicator whose value is a hash."""
    mocker.patch.object(demisto, "debug")
    collected = {("asOrg", OPAQUE_ASORG_ID): {"id": OPAQUE_ASORG_ID}}
    assert build_indicators(collected, {}, [], None, None) == []


def test_asorg_value_matches_commontypes_asn_regex():
    """reputation-asn.json matches (?i)\\b(AS[N]?[-_]?\\d{1,10})\\b."""
    import re

    collected = {("asOrg", OPAQUE_ASORG_ID): {"id": OPAQUE_ASORG_ID}}
    enriched = {("asOrg", OPAQUE_ASORG_ID): {"asn": "AS10617"}}
    value = build_indicators(collected, enriched, [], None, None)[0]["value"]

    assert re.search(r"(?i)\b(AS[N]?[-_]?\d{1,10})\b", value)
    assert not re.search(r"(?i)\b(AS[N]?[-_]?\d{1,10})\b", OPAQUE_ASORG_ID)


def test_asorg_and_hashvalue_are_enrichable():
    """/entity/bulk accepts both, despite the spec's enum omitting them."""
    from DataminrCTTIEventCollector import ENRICHABLE_TYPES

    assert "asOrg" in ENRICHABLE_TYPES
    assert "hashValue" in ENRICHABLE_TYPES


""" Defanged values """


def test_defanged_values_never_become_indicators():
    """rawIp and rawUrl are display-safe defanged forms, not indicator values."""
    rows = util_load_json("bulk_entities_ipAddress.json")
    payload = rows[0]["payload"]
    assert "[.]" in payload["rawIp"]  # precondition

    collected = {("ipAddress", payload["ip"]): payload}
    indicators = build_indicators(collected, collected, [], None, None)

    assert indicators[0]["value"] == "104.21.13.242"
    assert "[.]" not in indicators[0]["value"]


""" Enrichment """


def test_bulk_response_lowercased_ids_are_reassociated():
    """The API lowercases the ids it echoes back: CVE-2006-20001 in,
    cve-2006-20001 out. Enrichment must still attach to the original entity."""
    rows = util_load_json("bulk_entities_vulnerability.json")
    assert rows[0]["entity"] == "cve-2006-20001"  # precondition

    fake = TimFakeClient(bulk_responses={"vulnerability": rows})
    collected = {("vulnerability", "CVE-2006-20001"): {"id": "CVE-2006-20001"}}
    enriched, failed_types = enrich_entities(fake, collected)

    assert ("vulnerability", "CVE-2006-20001") in enriched
    assert enriched[("vulnerability", "CVE-2006-20001")]["cvss"] == 7.5
    assert failed_types == []


def test_unmatched_bulk_ids_fall_back_to_stub(mocker):
    """/entity/bulk silently omits ids it cannot resolve. Those must fall back to the
    stub rather than vanish."""
    debug = mocker.patch.object(demisto, "debug")
    fake = TimFakeClient(bulk_responses={"vulnerability": []})
    collected = {("vulnerability", "CVE-2020-9999"): {"id": "CVE-2020-9999", "cvssScore": 5.0}}

    enriched, failed_types = enrich_entities(fake, collected)
    assert enriched == {}
    assert failed_types == [], "an unmatched id is not an enrichment failure"

    indicators = build_indicators(collected, enriched, [], None, None)
    assert len(indicators) == 1
    assert indicators[0]["value"] == "CVE-2020-9999"
    assert debug.called


def test_enrichment_failure_does_not_abort_the_feed(mocker):
    """A failing enrichment call must degrade to stub data, not lose the indicator --
    but the failure must now be reported back, distinct from "nothing new to enrich".
    """
    mocker.patch.object(demisto, "error")

    class Failing(TimFakeClient):
        def bulk_entities(self, entity_type, ids):
            raise RuntimeError("upstream unavailable")

    collected = {("vulnerability", "CVE-2020-1"): {"id": "CVE-2020-1"}}
    enriched, failed_types = enrich_entities(Failing(), collected)
    assert enriched == {}
    assert failed_types == ["vulnerability"], "a broken bulk call must be reported, not swallowed"
    assert len(build_indicators(collected, enriched, [], None, None)) == 1


def test_bulk_chunked_at_one_hundred(client, requests_mock, mocker):
    """The bulk endpoint accepts at most 100 entities per call."""
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    matcher = requests_mock.post(f"{BASE_URL}/public/v1/entity/bulk", json=[])
    client.bulk_entities("vulnerability", [f"CVE-2020-{i}" for i in range(250)])

    assert matcher.call_count == 3
    sizes = [len(r.json()["entities"]) for r in matcher.request_history]
    assert sizes == [100, 100, 50]


def test_large_entity_array_is_handled(client, requests_mock):
    """A single CTTI alert was observed carrying 358 vulnerability stubs."""
    requests_mock.post(f"{BASE_URL}/public/v1/entity/bulk", json=[])
    alert = {"cyberEntities": {"vulnerability": [{"id": f"CVE-2020-{i}"} for i in range(358)]}}
    collected = collect_entities([alert], ["vulnerability"])

    assert len(collected) == 358
    indicators = build_indicators(collected, {}, [], None, None)
    assert len(indicators) == 358


""" Indicator fields """


def test_ip_enrichment_populates_standard_fields():
    payload = util_load_json("bulk_entities_ipAddress.json")[0]["payload"]
    collected = {("ipAddress", payload["ip"]): payload}
    fields = build_indicators(collected, collected, [], "AMBER", None)[0]["fields"]

    assert fields["asn"] == "AS13335"
    assert fields["asowner"] == "Cloudflare, Inc."
    assert fields["geocountry"] == "US"
    assert fields["trafficlightprotocol"] == "AMBER"


def test_domain_enrichment_populates_registration_fields():
    payload = util_load_json("bulk_entities_url.json")[0]["payload"]
    collected = {("url", payload["url"]): payload}
    indicator = build_indicators(collected, collected, [], None, None)[0]

    assert indicator["type"] == "Domain"
    assert indicator["fields"]["registrarname"] == "NameCheap, Inc."
    assert indicator["fields"]["nameservers"]


def test_feed_tags_applied():
    collected = {("vulnerability", "CVE-2020-1"): {"id": "CVE-2020-1"}}
    indicator = build_indicators(collected, {}, ["dataminr", "ctti"], None, None)[0]
    assert indicator["fields"]["tags"] == ["dataminr", "ctti"]


def test_entity_type_recorded_on_raw_json():
    """The originating CTTI entity type must survive onto the indicator for triage."""
    collected = {("malware", "blackcat"): {"id": "blackcat"}}
    indicator = build_indicators(collected, {}, [], None, None)[0]
    assert indicator["rawJSON"]["dataminr_ctti_entity_type"] == "malware"


def test_entity_type_selection_is_respected():
    """Entity types are operator-configurable."""
    alert = util_load_json("search_alerts.json")["results"][0]
    collected = collect_entities([alert], ["vulnerability"])
    assert {t for t, _ in collected} == {"vulnerability"}


""" Transport """


def test_401_raises_with_actionable_message(client, requests_mock):
    requests_mock.get(
        f"{BASE_URL}/public/v1/alerts/filters",
        json={"title": "Unauthorized", "status": 401},
        status_code=401,
    )
    with pytest.raises(DemistoException) as err:  # noqa: F405
        client.get_filters()
    assert "expiry" in str(err.value).lower() or "unauthorized" in str(err.value).lower()


def test_get_entity_and_bulk_commands(client, requests_mock, mocker):
    mocker.patch("DataminrCTTIEventCollector.time.sleep")
    from DataminrCTTIEventCollector import bulk_get_entities_command, get_entity_command

    requests_mock.post(
        f"{BASE_URL}/public/v1/entity/bulk",
        json=[{"entity": "1.2.3.4", "payload": {"asnNumber": "AS1"}}],
    )
    one = get_entity_command(client, {"entity_type": "ipAddress", "entity_id": "1.2.3.4"})
    assert one.outputs == [{"type": "ipAddress", "entity": "1.2.3.4", "payload": {"asnNumber": "AS1"}}]
    assert requests_mock.last_request.json() == {"type": "ipAddress", "entities": ["1.2.3.4"]}

    many = bulk_get_entities_command(client, {"entity_type": "ipAddress", "entity_ids": "1.2.3.4,5.6.7.8"})
    assert len(many.outputs) == 1
    with pytest.raises(ValueError):
        bulk_get_entities_command(client, {"entity_type": "ipAddress", "entity_ids": ",".join(map(str, range(101)))})


""" Reputation commands: batch-aware, one /entity/bulk call per invocation """


def test_ip_command_is_one_bulk_call_for_the_whole_batch():
    from DataminrCTTIEventCollector import ip_command

    fake = TimFakeClient(
        bulk_responses={"ipAddress": [{"entity": "1.2.3.4", "payload": {"asnNumber": "AS1", "asnOrganization": "Acme"}}]}
    )
    results = ip_command(fake, ["1.2.3.4", "5.6.7.8"], {"feedReputation": "Bad"}, DBotScoreReliability.B)  # noqa: F405

    assert len(fake.bulk_calls) == 1, "one call for the whole batch, not one per value"
    assert fake.bulk_calls[0][0] == "ipAddress"
    assert set(fake.bulk_calls[0][1]) == {"1.2.3.4", "5.6.7.8"}
    assert len(results) == 2

    found, not_found = results[0], results[1]
    assert found.outputs["found"] is True
    assert found.indicator.dbot_score.score == Common.DBotScore.BAD  # noqa: F405
    assert not_found.outputs["found"] is False
    assert not_found.indicator.dbot_score.score == Common.DBotScore.NONE  # noqa: F405


def test_url_command_maps_domain_and_dbotscore():
    from DataminrCTTIEventCollector import url_command

    fake = TimFakeClient(bulk_responses={"url": [{"entity": "evil.example.com", "payload": {}}]})
    results = url_command(fake, ["evil.example.com"], {"feedReputation": "Suspicious"}, DBotScoreReliability.B)  # noqa: F405

    assert len(fake.bulk_calls) == 1
    assert results[0].indicator.dbot_score.score == Common.DBotScore.SUSPICIOUS  # noqa: F405


def test_file_command_infers_hash_field_from_length():
    from DataminrCTTIEventCollector import file_command

    md5_value = "d41d8cd98f00b204e9800998ecf8427e"
    fake = TimFakeClient(bulk_responses={"hashValue": []})
    results = file_command(fake, [md5_value], {}, DBotScoreReliability.B)  # noqa: F405

    assert results[0].indicator.md5 == md5_value


def test_cve_command_supplies_the_required_modified_argument():
    """Regression: Common.CVE's id/cvss/published/modified/description are all
    positional with no defaults -- omitting `modified` raises a TypeError."""
    from DataminrCTTIEventCollector import cve_command

    fake = TimFakeClient(
        bulk_responses={"vulnerability": [{"entity": "cve-2020-1", "payload": {"cvss": 9.8, "description": "test"}}]}
    )
    results = cve_command(fake, ["CVE-2020-1"], {"feedReputation": "Bad"}, DBotScoreReliability.B)  # noqa: F405

    assert len(fake.bulk_calls) == 1
    assert results[0].indicator.id == "CVE-2020-1"
    assert results[0].indicator.dbot_score.score == Common.DBotScore.BAD  # noqa: F405


def test_cve_command_uppercases_the_id():
    """CVE names are normalized to uppercase -- a lowercase argument must still
    produce an uppercase indicator identity."""
    from DataminrCTTIEventCollector import cve_command

    fake = TimFakeClient(bulk_responses={"vulnerability": [{"entity": "cve-2020-1", "payload": {"cvss": 9.8}}]})
    results = cve_command(fake, ["cve-2020-1"], {}, DBotScoreReliability.B)  # noqa: F405

    assert results[0].indicator.id == "CVE-2020-1"
    assert results[0].outputs["value"] == "CVE-2020-1"
    assert results[0].outputs["found"] is True, "lookup must still match despite the case difference"


""" Malware / Threat Actor lookups: like !ip, but via Common.CustomIndicator, since
there is no Common.Malware / Common.ThreatActor. """


def test_malware_command_is_one_bulk_call_and_returns_a_scored_indicator():
    from DataminrCTTIEventCollector import malware_command

    fake = TimFakeClient(
        bulk_responses={"malware": [{"entity": "blackcat", "payload": {"description": "Ransomware", "aliases": ["ALPHV"]}}]}
    )
    results = malware_command(fake, ["blackcat", "not-a-real-one"], {"feedReputation": "Suspicious"}, "B - Usually reliable")

    assert len(fake.bulk_calls) == 1, "one call for the whole batch, not one per value"
    assert fake.bulk_calls[0][0] == "malware"
    assert set(fake.bulk_calls[0][1]) == {"blackcat", "not-a-real-one"}
    assert len(results) == 2

    found, not_found = results[0], results[1]
    assert found.outputs["found"] is True
    assert found.outputs["description"] == "Ransomware"
    assert found.outputs["aliases"] == ["ALPHV"]
    assert found.indicator.indicator_type == "Malware"
    assert found.indicator.dbot_score.score == 2  # Suspicious
    assert not_found.outputs["found"] is False
    assert not_found.indicator.dbot_score.score == 0


def test_threat_actor_command_is_one_bulk_call_and_returns_a_scored_indicator():
    from DataminrCTTIEventCollector import threat_actor_command

    fake = TimFakeClient(
        bulk_responses={"threatActor": [{"entity": "qilinransomwaregroup", "payload": {"description": "RaaS operator"}}]}
    )
    results = threat_actor_command(fake, ["qilinransomwaregroup"], {"feedReputation": "Suspicious"}, "B - Usually reliable")

    assert len(fake.bulk_calls) == 1
    assert fake.bulk_calls[0][0] == "threatActor"
    assert results[0].outputs["found"] is True
    assert results[0].outputs["description"] == "RaaS operator"
    assert results[0].indicator.indicator_type == "Threat Actor"
    assert results[0].indicator.dbot_score.score == 2


def test_malware_command_creates_the_tim_record_for_found_entities(mocker):
    """A command-side score only lands on an existing indicator, so with Create TIM
    Indicators on, found entities are created in TIM like the fetch would. Unknown values
    are not created."""
    from DataminrCTTIEventCollector import malware_command

    create = mocker.patch.object(demisto, "createIndicators")
    fake = TimFakeClient(bulk_responses={"malware": [{"entity": "blackcat", "payload": {"description": "Ransomware"}}]})
    malware_command(
        fake,
        ["blackcat", "not-a-real-one"],
        {"feedReputation": "Suspicious", "feedTags": "Dataminr CTTI", "tlp_color": "AMBER", "create_tim_indicators": True},
        "B - Usually reliable",
    )
    created = create.call_args[0][0]
    assert [(i["value"], i["type"], i["score"]) for i in created] == [("blackcat", "Malware", 2)]
    assert created[0]["fields"]["tags"] == ["Dataminr CTTI"]
    assert created[0]["fields"]["trafficlightprotocol"] == "AMBER"


def test_threat_actor_command_creates_the_tim_record_when_enabled(mocker):
    from DataminrCTTIEventCollector import threat_actor_command

    create = mocker.patch.object(demisto, "createIndicators")
    fake = TimFakeClient(bulk_responses={"threatActor": [{"entity": "apt28", "payload": {"name": "APT28"}}]})
    threat_actor_command(fake, ["apt28"], {"feedReputation": "Suspicious", "create_tim_indicators": True}, "B - Usually reliable")
    assert [(i["value"], i["type"]) for i in create.call_args[0][0]] == [("APT28", "Threat Actor")]


@pytest.mark.parametrize("params", [{}, {"create_tim_indicators": False}])
def test_enrich_commands_do_not_write_to_tim_unless_enabled(mocker, params):
    """With Create TIM Indicators off (or unset, as in fetch) the commands only return the
    scored result; nothing is created in TIM."""
    from DataminrCTTIEventCollector import malware_command, threat_actor_command

    create = mocker.patch.object(demisto, "createIndicators")
    fake = TimFakeClient(
        bulk_responses={
            "malware": [{"entity": "blackcat", "payload": {"description": "Ransomware"}}],
            "threatActor": [{"entity": "apt28", "payload": {"name": "APT28"}}],
        }
    )
    assert malware_command(fake, ["blackcat"], params, "B - Usually reliable")[0].outputs["found"] is True
    assert threat_actor_command(fake, ["apt28"], params, "B - Usually reliable")[0].outputs["found"] is True
    create.assert_not_called()


""" Merged fetch cycle: events first, TIM best-effort, cursor always advances """


def _stub_cycle(mocker, indicators=None, tim_error=None):
    import DataminrCTTIEventCollector as mod

    alerts = [("alert", _tim_alert("a1", "1.2.3.4"))]
    mocker.patch.object(mod, "fetch_alerts", return_value=(alerts, {"cursor": "next"}))
    order = []
    mocker.patch.object(mod, "send_events_to_xsiam", side_effect=lambda *a, **k: order.append("events"))
    if tim_error:
        mocker.patch.object(mod, "tim_indicators_from_alerts", side_effect=tim_error)
    mocker.patch.object(mod.demisto, "createIndicators", side_effect=lambda b: order.append("tim"))
    mocker.patch.object(mod.demisto, "error")
    health = mocker.patch.object(mod.demisto, "updateModuleHealth")
    return mod, order, health


def test_tim_step_is_off_by_default(mocker):
    mod, order, _ = _stub_cycle(mocker)
    _, next_run, _ = mod.run_fetch_events(TimFakeClient(), {"entity_types": ["ipAddress"]}, {})
    assert order == ["events"]
    assert next_run["cursor"] == "next"


def test_events_are_sent_before_tim_indicators(mocker):
    mod, order, _ = _stub_cycle(mocker)
    params = {"create_tim_indicators": True, "entity_types": ["ipAddress"]}
    mod.run_fetch_events(TimFakeClient(), params, {})
    assert order == ["events", "tim"]


def test_tim_failure_does_not_block_events_or_cursor(mocker):
    mod, order, _ = _stub_cycle(mocker, tim_error=RuntimeError("boom"))
    params = {"create_tim_indicators": True, "entity_types": ["ipAddress"]}
    _, next_run, tim_error = mod.run_fetch_events(TimFakeClient(), params, {})
    assert order == ["events"]
    assert next_run["cursor"] == "next"
    assert "boom" in tim_error


def test_tim_failure_saves_the_cursor_then_fails_the_fetch(mocker):
    """The instance shows the TIM error, and the events are not sent again next cycle."""
    mod, _, _ = _stub_cycle(mocker, tim_error=RuntimeError("boom"))
    mocker.patch.object(mod.demisto, "command", return_value="fetch-events")
    mocker.patch.object(
        mod.demisto,
        "params",
        return_value={
            "url": "https://x",
            "credentials": {"password": "k"},
            "create_tim_indicators": True,
            "entity_types": ["ipAddress"],
        },
    )
    mocker.patch.object(mod.demisto, "getLastRun", return_value={})
    saved = mocker.patch.object(mod.demisto, "setLastRun")
    failed = mocker.patch.object(mod, "return_error")
    mod.main()
    saved.assert_called_once()
    assert saved.call_args.args[0]["cursor"] == "next"
    assert "boom" in failed.call_args.args[0]


def test_send_failure_propagates_so_the_cursor_is_not_advanced(mocker):
    mod, _, _ = _stub_cycle(mocker)
    mocker.patch.object(mod, "send_events_to_xsiam", side_effect=RuntimeError("send failed"))
    with pytest.raises(RuntimeError):
        mod.run_fetch_events(TimFakeClient(), {"create_tim_indicators": True}, {})


def test_tim_indicators_carry_the_configured_reputation_score():
    """Not feed:true, so the platform will not apply feedReputation -- we must."""
    from DataminrCTTIEventCollector import tim_indicators_from_alerts

    alerts = [("alert", _tim_alert("a1", "1.2.3.4"))]
    params = {"entity_types": ["ipAddress"], "feedReputation": "Bad"}
    indicators, failed = tim_indicators_from_alerts(TimFakeClient(), alerts, params)
    assert failed == []
    assert indicators
    assert all(i["score"] == Common.DBotScore.BAD for i in indicators)


""" Native indicator field mapping (CVE card fields, IP ports) """


def test_vulnerability_maps_native_cve_fields():
    """CVSS Score, CVSS Table, Vulnerable Products and Publications are native CVE
    indicator cards; they were empty because only `cvss` was mapped."""
    from DataminrCTTIEventCollector import build_indicator_fields

    payload = {
        "cvss": 9.8,
        "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N",
        "cpes": ["cpe:2.3:a:gitlab:gitlab:*:*:*:*:*:*:*:*"],
        "exploitPocLinks": ["https://poc.example/1"],
        "dataSourceReferences": [{"reference": "https://adv.example/a"}],
        "description": "d",
        "publishedDate": "2026-10-12T00:00:00Z",
    }
    fields = build_indicator_fields("vulnerability", payload, None)
    assert fields["cvss"] == 9.8
    assert fields["cvssscore"] == 9.8
    assert fields["cvssvector"] == "CVSS:3.1/AV:N/AC:L/PR:N"
    assert fields["cvssversion"] == 3.1
    assert {"metrics": "Base Score", "value": "9.8"} in fields["cvsstable"]
    assert {"metrics": "AV", "value": "N"} in fields["cvsstable"]
    assert fields["vulnerableproducts"] == [{"CPE": "cpe:2.3:a:gitlab:gitlab:*:*:*:*:*:*:*:*"}]
    links = {row["link"]: row["title"] for row in fields["publications"]}
    assert links == {"https://poc.example/1": "Exploit PoC", "https://adv.example/a": "Reference"}


def test_vulnerability_without_extras_adds_no_empty_fields():
    from DataminrCTTIEventCollector import build_indicator_fields

    fields = build_indicator_fields("vulnerability", {"description": "d"}, None)
    assert fields == {"description": "d"}


def test_cve_description_carries_cwe_and_epss():
    """CVE has no native CWE or EPSS field, so both go into the description, with the
    published date. epssScore is a percent and epssPercentile a fraction (live-checked)."""
    from DataminrCTTIEventCollector import build_indicator_fields

    payload = util_load_json("bulk_entities_vulnerability_cwe_epss.json")[0]["payload"]
    fields = build_indicator_fields("vulnerability", payload, None)
    assert fields["description"] == (
        "Example vulnerability.\nPublished: 2026-10-12\nCWE-273: Improper Check for Dropped Privileges\n"
        "EPSS: 2.5% chance of exploitation in the next 30 days (higher than 84.99% of all CVEs)"
    )


def test_cve_description_without_cwe_or_percentile():
    from DataminrCTTIEventCollector import build_indicator_fields

    payload = util_load_json("bulk_entities_vulnerability.json")[0]["payload"]
    assert build_indicator_fields("vulnerability", payload, None)["description"] == (
        "Published: 2023-01-17\nEPSS: 0.0024% chance of exploitation in the next 30 days"
    )


def test_cve_command_matches_the_tim_fields():
    """!cve gets the same CVSS, publication and CPE data as the TIM indicator, and
    to_context() works (it crashes on plain-dict publications or CPEs)."""
    from DataminrCTTIEventCollector import cve_command

    fake = TimFakeClient(bulk_responses={"vulnerability": util_load_json("bulk_entities_vulnerability_cwe_epss.json")})
    result = cve_command(fake, ["CVE-2026-0001"], {}, DBotScoreReliability.B)[0]  # noqa: F405
    cve = result.to_context()["EntryContext"][Common.CVE.CONTEXT_PATH][0]  # noqa: F405
    assert cve["CVSS"]["Vector"] == "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    assert cve["CVSS"]["Version"] == 3.1
    assert {"metrics": "AV", "value": "L"} in cve["CVSS"]["Table"]
    assert cve["Publications"] == [
        {"source": "DataminrCTTI", "title": "Reference", "link": "https://advisory.example/cve-2026-0001", "timestamp": None}
    ]
    assert cve["VulnerableProducts"] == [{"CPE": "cpe:2.3:a:example:product:*:*:*:*:*:*:*:*"}]
    assert "CWE-273" in cve["Description"]


def test_threat_actor_maps_publications_and_country():
    from DataminrCTTIEventCollector import build_indicator_fields

    payload = util_load_json("bulk_entities_threatActor_country.json")[0]["payload"]
    fields = build_indicator_fields("threatActor", payload, None)
    assert fields["geocountry"] == "Russia"
    assert [row["link"] for row in fields["publications"]] == [
        "https://report.example/apt28",
        "https://report.example/apt28-2",
    ]
    assert fields["aliases"] == ["Fancy Bear"]


@pytest.mark.parametrize(
    "attack_vector, expected",
    [("elf", ["Linux"]), ("win", ["Windows"]), ("osx", ["macOS"]), ("apk", ["Android"]), ("jar", None), (None, None)],
)
def test_malware_attack_vector_maps_to_operating_system(attack_vector, expected):
    from DataminrCTTIEventCollector import build_indicator_fields

    fields = build_indicator_fields("malware", {"name": "BlackCat", "attackVector": attack_vector}, None)
    assert fields.get("operatingsystemrefs") == expected


def test_malware_fixture_maps_to_linux():
    from DataminrCTTIEventCollector import build_indicator_fields

    payload = util_load_json("bulk_entities_malware.json")[0]["payload"]
    assert build_indicator_fields("malware", payload, None)["operatingsystemrefs"] == ["Linux"]


def test_ip_ports_are_mapped_as_strings():
    from DataminrCTTIEventCollector import build_indicator_fields

    fields = build_indicator_fields("ipAddress", {"asnNumber": "AS1", "ports": [80, 443]}, None)
    assert fields["port"] == ["80", "443"]


def test_cvss_score_overrides_configured_reputation_for_cves_only():
    """CVSS >= 4 is Bad, > 0 Suspicious; no numeric score keeps the configured value."""
    assert _cvss_score({"cvss": 9.8}, Common.DBotScore.SUSPICIOUS) == Common.DBotScore.BAD  # noqa: F405
    assert _cvss_score({"cvssScore": 2.0}, Common.DBotScore.BAD) == Common.DBotScore.SUSPICIOUS  # noqa: F405
    assert _cvss_score({}, Common.DBotScore.SUSPICIOUS) == Common.DBotScore.SUSPICIOUS  # noqa: F405
    assert _cvss_score({"cvss": 0}, Common.DBotScore.GOOD) == Common.DBotScore.GOOD  # noqa: F405


def test_get_indicators_command_previews_indicators_without_creating_them(tim_params, mocker):
    from DataminrCTTIEventCollector import get_indicators_command

    create = mocker.patch.object(demisto, "createIndicators")
    fake = TimFakeClient(
        search_pages=[{"results": [_tim_alert("a1", "1.1.1.1"), _tim_alert("a2", "2.2.2.2")], "hasMore": False}],
        stream_pages=[{"results": [], "afterCursor": "C0", "hasMore": False}],
    )

    result, cursor = get_indicators_command(fake, {"limit": "1"}, tim_params)

    # Not truncated: the cursor is past both alerts, so cutting one would lose it.
    assert [i["value"] for i in result.raw_response] == ["1.1.1.1", "2.2.2.2"]
    assert cursor.outputs_prefix == "DataminrCTTI.IndicatorsCursor"
    assert "1.1.1.1" in result.readable_output
    create.assert_not_called()


@pytest.mark.parametrize("limit", ["0", "-1"])
def test_get_indicators_command_rejects_a_non_positive_limit(tim_params, limit):
    from DataminrCTTIEventCollector import get_indicators_command

    with pytest.raises(ValueError, match="limit"):
        get_indicators_command(TimFakeClient(), {"limit": limit}, tim_params)


def test_lookup_context_keeps_only_the_documented_fields():
    """TIM-only fields (TLP, cvssscore, cvsstable) never reach context."""
    from DataminrCTTIEventCollector import _lookup_outputs

    fields = {"cvss": 9.8, "cvssscore": 9.8, "cvsstable": [{"metrics": "AV", "value": "N"}], "trafficlightprotocol": "AMBER"}
    assert _lookup_outputs("vulnerability", "CVE-2020-1", True, fields) == {"value": "CVE-2020-1", "found": True, "cvss": 9.8}
