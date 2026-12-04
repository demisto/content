"""Dataminr CTTI Event Collector for Cortex XSIAM.

Ingests Dataminr Client Tailored Threat Intelligence alerts into the
``dataminr_ctti_raw`` dataset. This integration NEVER creates issues -- issue
creation is the exclusive job of the correlation rules the customer creates (examples in the pack README).

CTTI is read two ways:

* **Backfill / first fetch** uses ``POST /public/v1/alerts/search`` with explicit
  date filters. The stream cannot look backwards.
* **Steady state** uses ``GET /public/v1/alerts/stream`` on an opaque cursor. Only
  the stream envelope carries the ``kind`` discriminator that separates a new
  alert from an update.

The stream anchor is always taken *before* the first backfill runs, otherwise
every alert created during the backfill is lost. Backfill takes one page per
cycle; a large backlog is worked through over as many cycles as it takes.

Optionally (``create_tim_indicators``) it also pushes the cyber entities on those
same alerts into TIM as indicators, from the same ``fetch_alerts`` pass: one cursor,
one interval, one API budget.

Two invariants for the TIM path, because both are easy to get wrong:

1. **Only CommonTypes indicator types are emitted.** This pack defines no custom
   indicator type.
2. **Indicator identity is the tuple (entity type, entity id), never the id alone.**

The ``ip`` / ``url`` / ``file`` / ``cve`` reputation commands are batch-aware: each
call is one ``/entity/bulk`` request for the whole argument list (chunked at 100 by
the client), never one request per value.
"""

import base64
import hashlib
import json
import random
import re
import time
import traceback
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import quote

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F403
from CommonServerUserPython import *  # noqa: F401,F403

""" CONSTANTS """

ENDPOINTS = {
    "FILTERS": "/public/v1/alerts/filters",
    "SEARCH": "/public/v1/alerts/search",
    "SEARCHES": "/public/v1/searches",
    "STREAM": "/public/v1/alerts/stream",
    "MATCH_REASONS": "/public/v1/alerts/match-reasons",
    "RTI": "/public/v1/real-time-intelligence/{}",
    "RTI_BULK": "/public/v1/real-time-intelligence/bulk",
    "ENTITY_BULK": "/public/v1/entity/bulk",
}

# POST /alerts/search accepts 1..1000; GET /alerts/stream accepts 1..100.
MAX_SEARCH_PAGE = 1000
MAX_STREAM_PAGE = 100
DEFAULT_PAGE_LIMIT = 100
BULK_CHUNK_SIZE = 100

SUPPORTED_ENTITY_TYPES = (
    "ipAddress",
    "threatActor",
    "vulnerability",
    "malware",
    "url",
    "asOrg",
    "hashValue",
)

EXPECTED_SCHEMA_VERSION = "1.0"

# Key under which the stream entry's own updatedAt is carried on the alert payload.
STREAM_UPDATED_AT = "_streamUpdatedAt"

RETRY_STATUS = (429, *range(500, 600))  # 429 and every 5xx
DEFAULT_TIMEOUT = 30

# The live API throttles at roughly one request per second and advertises it through
# x-ratelimit-* headers plus Retry-After on a 429, despite documenting no rate limit.
MAX_THROTTLE_RETRIES = 5
MIN_REQUEST_INTERVAL = 1.0  # seconds between requests
MAX_THROTTLE_BACKOFF = 30.0

# Wall-clock budget for one fetch cycle. Once spent, no new stream page is started and
# optional enrichment is skipped; the cursor is saved, so the next cycle continues.
FETCH_TIME_BUDGET_SECONDS = 180

ERRORS = {
    "UNAUTHORIZED": (
        "Dataminr CTTI returned 401 Unauthorized (API key rejected). CTTI API keys "
        "are JWTs with a fixed expiry and no "
        "refresh path, so this most often means the key has expired. Issue a new "
        "key in CTTI under Server Configuration -> API Keys and update the "
        "instance. Detail: {}"
    ),
    "SCHEMA_MISMATCH": (
        "Dataminr CTTI returned schemaVersion {} but this integration was built "
        "against {}. Ingestion is continuing; field mappings may be incomplete. "
        "Review the pack release notes for a compatible version."
    ),
    "BAD_LIMIT": "Max Fetch must be a positive integer, got {}.",
    "BAD_LIMIT_ARG": "The limit argument must be a positive integer, got {}.",
    "BAD_FIRST_FETCH": ("First Fetch Time {!r} could not be parsed. Use a relative phrase such as '1 day' or '3 days'."),
    "BAD_ENTITY_TYPES": "Unrecognised entity type(s) in Entity Types: {}.",
    "TOO_MANY_SEARCHES": "Saved Searches accepts at most 50 entries.",
    "UNRESOLVED_SEARCHES": (
        "These saved searches were not found for this API key: {}. Saved searches belong to the "
        "user who owns the key. Run dataminrctti-saved-searches-get to list the available ones."
    ),
    "BAD_EVENT_IDS": "Provide event_id (1 to 100 event IDs). It is only filled in automatically inside an issue's War Room.",
    "BAD_ENTITY_IDS": "Provide between 1 and {} entity IDs.",
    "ENRICH_FAILED": (
        "Dataminr CTTI enrichment failed this cycle for entity type(s): {}. Indicators were still "
        "created from stub data, without ASN/geo/CVSS/registration enrichment for these types."
    ),
    "TIM_FAILED": (
        "Dataminr CTTI could not create TIM indicators this cycle ({}). Events were sent normally; "
        "indicators for this cycle's alerts were not created."
    ),
    "UNKNOWN_SAVED_SEARCH": "Saved search {!r} was not found for this API key.",
    "NOT_EVENT_ID": ("Dataminr CTTI has no real-time intelligence for {!r}. This must be an eventId, not an alertId."),
    "BAD_SINCE": (
        "Could not parse 'since' value {!r}. Use a relative phrase such as '2 hours' or "
        "'3 days', or an absolute timestamp such as '2026-09-20T00:00:00Z'."
    ),
    "BAD_END_TIME": (
        "Could not parse 'end_time' value {!r}. Use a relative phrase such as '2 hours' or "
        "an absolute timestamp such as '2026-09-20T00:00:00Z'."
    ),
    "BAD_CURSOR": (
        "The cursor is not valid. Pass the cursor exactly as the previous call returned it, or leave it empty to start over."
    ),
    "THROTTLED": (
        "Dataminr CTTI throttled this instance and did not recover after {} retries. "
        "The live API permits roughly one request per second per key. Increase the "
        "fetch interval, or check that no other integration shares this API key. Detail: {}"
    ),
    "INVALID_JSON": "Dataminr CTTI returned a response for {} that is not valid JSON: {}",
    "UNAVAILABLE": (
        "Dataminr CTTI returned server error {} and did not recover after {} retries. The CTTI "
        "service may be down; fetching resumes from where it stopped once it is back. Detail: {}"
    ),
    "NOT_FOUND": "Dataminr CTTI returned 404 for {}: {}",
    "BAD_REQUEST": "Dataminr CTTI returned 400 Bad Request for {}: {}",
    "NO_SAVED_SEARCH": (
        "None of the configured saved searches ({}) could be resolved against this "
        "API key's catalogue. Saved searches are scoped to the user who owns the "
        "key. Available: {}"
    ),
}


class AuthError(DemistoException):
    """A 401 from CTTI. Not caught in the fetch: the command fails, so the instance shows the error."""


VENDOR = "dataminr"
PRODUCT = "ctti"

DATE_FORMAT = "%Y-%m-%dT%H:%M:%S%z"

# The vendor emits Low / Moderate / High. "Moderate" is not XSIAM vocabulary, so
# severity is always derived from the numeric level, never the label string.
SEVERITY_LEVEL_TO_NAME: dict[Any, str] = {
    1: "Low",
    2: "Medium",
    3: "High",
    4: "Critical",
    5: "Critical",
}

LOG_TYPE_NEW = "dataminr_ctti_alert"
LOG_TYPE_UPDATED = "dataminr_ctti_alert_updated"

KIND_TO_LOG_TYPE = {
    "alert": LOG_TYPE_NEW,
    "alert.updated": LOG_TYPE_UPDATED,
}

# Text-heavy subtrees stripped when "Include event context" is off.
EVENT_CONTEXT_KEYS = ("realTimeIntelligence",)

VENDOR_NAME = "DataminrCTTI"

# Defaults, matching the integration yml.
DEFAULT_RELIABILITY = "A - Completely reliable"
DEFAULT_REPUTATION = "Suspicious"

# Output prefixes.
OUTPUT_PREFIX_EVENT = "DataminrCTTI.Event"
OUTPUT_PREFIX_EVENTS_CURSOR = "DataminrCTTI.EventsCursor"
OUTPUT_PREFIX_INDICATORS_CURSOR = "DataminrCTTI.IndicatorsCursor"
OUTPUT_PREFIX_ALERTS = "DataminrCTTI.Alerts"
OUTPUT_PREFIX_SAVED_SEARCHES = "DataminrCTTI.SavedSearches"
OUTPUT_PREFIX_MATCH_REASONS = "DataminrCTTI.MatchReasons"
OUTPUT_PREFIX_RTI = "DataminrCTTI.RealTimeIntelligence"
OUTPUT_PREFIX_ENTITY = "DataminrCTTI.Entity"
CUSTOM_OUTPUT_PREFIX = "DataminrCTTI.{}"

# Entity types whose id is a slug and whose indicator value is the payload's name.
NAMED_TYPES = ("malware", "threatActor")

# The CTTI hashValue bucket also carries hashType "filepath" entries -- filenames,
# not hashes, and the majority shape in a large live sample. Emitting those as File
# indicators would flood TIM with garbage.
HASH_TYPE_TO_FIELD = {"MD5": "md5", "SHA1": "sha1", "SHA256": "sha256"}
HASH_LENGTH_TO_FIELD = {32: "md5", 40: "sha1", 64: "sha256"}

# Malware attackVector is a Malpedia file-format prefix; mapped to the native
# Operating System Refs field. Unknown values are left out.
ATTACK_VECTOR_TO_OS = {"elf": "Linux", "win": "Windows", "osx": "macOS", "apk": "Android"}

# Types that CTTI enrichment supports via /entity/bulk (all 7 in the spec's enum).
ENRICHABLE_TYPES = (
    "ipAddress",
    "url",
    "vulnerability",
    "malware",
    "threatActor",
    "asOrg",
    "hashValue",
)

# Entity types whose stub `id` is an opaque internal identifier rather than the value
# an analyst would recognise. An asOrg stub id looks like
# "e83c8853b9e8c87403d85c01760b09d8bc8ed147" and only enrichment reveals the real
# ASN ("AS10617"). Emitting the hash as an ASN indicator would produce a value that
# does not match the CommonTypes ASN regex.
#
# This is also exactly why there is no dataminr-ctti-asn manual lookup command,
# unlike malware/threat actor below. GET /entity/{type}/{id} and POST /entity/bulk
# both require an `id` that was "surfaced on an alert under cyberEntities[type]" (the
# API's own words) -- for asOrg that id is always the opaque hash, never the ASN.
# An operator who has "AS10617" has no path back to that hash: there is no
# search-by-ASN endpoint anywhere in the API. The lookup only works in the direction
# the TIM step already uses it (opaque id -> enrich -> read out the real ASN), never in
# reverse, so a command that takes an ASN as input cannot be built against this API.
OPAQUE_ID_TYPES = {"asOrg": "asn"}


""" CLIENT """


class DataminrCTTIClient(BaseClient):
    """HTTP client for the CTTI public API.

    Auth is HTTP Bearer despite the OpenAPI spec naming the scheme ``ApiKeyAuth``.
    There is no token exchange and no refresh endpoint.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        verify: bool = True,
        proxy: bool = False,
    ):
        super().__init__(
            base_url=base_url.rstrip("/"),
            verify=verify,
            proxy=proxy,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
        )
        self._last_call = 0.0

    # -- rate limiting -----------------------------------------------------

    def _throttle(self) -> None:
        """Wait until ``MIN_REQUEST_INTERVAL`` has passed since the last request.

        The spec documents no rate limit, but the live API throttles at about one
        request per second (see ``_call``), so pacing here avoids most 429s.
        """
        sleep_for = MIN_REQUEST_INTERVAL - (time.time() - self._last_call)
        if sleep_for > 0:
            demisto.debug(f"CTTI rate limit reached, sleeping {sleep_for:.2f}s")
            time.sleep(sleep_for)  # pylint: disable=E9003
        self._last_call = time.time()

    # -- transport ---------------------------------------------------------

    def _call(self, method: str, url_suffix: str, **kwargs) -> Any:
        """Issue one request, handling CTTI's throttling.

        The live API enforces roughly one request per second and advertises it via
        ``x-ratelimit-*`` plus ``Retry-After`` on a 429. 429 is therefore handled here
        rather than left to the transport retry list, so that a throttled fetch backs
        off instead of failing.

        ``BaseClient``'s built-in ``retries`` / ``backoff_factor`` are not used because they
        cannot do what CTTI needs: wait for the API's own ``x-ratelimit-reset`` (capped at
        ``MAX_THROTTLE_BACKOFF`` seconds), pace requests at one per second, and treat a 401
        as a hard failure instead of a retryable error.
        """
        for attempt in range(MAX_THROTTLE_RETRIES + 1):
            self._throttle()
            response = self._http_request(
                method=method,
                url_suffix=url_suffix,
                resp_type="response",
                ok_codes=(200, 201, 400, 401, 404) + RETRY_STATUS,
                timeout=DEFAULT_TIMEOUT,
                **kwargs,
            )

            if response.status_code in RETRY_STATUS:
                if attempt >= MAX_THROTTLE_RETRIES:
                    if response.status_code == 429:
                        raise DemistoException(ERRORS["THROTTLED"].format(MAX_THROTTLE_RETRIES, _problem_detail(response)))
                    raise DemistoException(
                        ERRORS["UNAVAILABLE"].format(response.status_code, MAX_THROTTLE_RETRIES, _problem_detail(response))
                    )
                wait = _retry_after_seconds(response, attempt)
                demisto.debug(
                    f"CTTI returned {response.status_code} on {url_suffix} "
                    f"(attempt {attempt + 1}/{MAX_THROTTLE_RETRIES}); sleeping {wait:.1f}s"
                )
                time.sleep(wait)  # pylint: disable=E9003
                continue

            if response.status_code == 401:
                raise AuthError(ERRORS["UNAUTHORIZED"].format(_problem_detail(response)))
            if response.status_code == 404:
                raise DemistoException(ERRORS["NOT_FOUND"].format(url_suffix, _problem_detail(response)), res=response)
            if response.status_code == 400:
                raise DemistoException(ERRORS["BAD_REQUEST"].format(url_suffix, _problem_detail(response)), res=response)
            try:
                return response.json()
            except ValueError as exc:
                raise DemistoException(ERRORS["INVALID_JSON"].format(url_suffix, response.text[:300]), exc)

        raise DemistoException(ERRORS["THROTTLED"].format(MAX_THROTTLE_RETRIES, ""))

    # -- endpoints -----------------------------------------------------------

    def get_filters(self) -> dict:
        """Field catalogue. Cheap, side-effect free -- used as the connection test."""
        return self._call("GET", ENDPOINTS["FILTERS"])

    def get_saved_searches(self) -> list[dict]:
        response = self._call("GET", ENDPOINTS["SEARCHES"], params={"type": "saved"})
        return response.get("searches") or []

    def search_alerts(
        self,
        filters: list[dict] | None = None,
        search_filter: list[dict] | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        after_cursor: str | None = None,
        before_cursor: str | None = None,
        tokens: list[dict] | None = None,
        alert_ids: list[str] | None = None,
    ) -> dict:
        """``POST /alerts/search``.

        ``filters`` is the flat executable form (``{"type": "date"/"relative"/"field"}``).
        ``search_filter`` is the spec's ``filter`` (the CTTI app's filter-bar payload,
        a saved search's own ``query``), with ``tokens`` carrying its AND/OR/paren
        logic; without ``tokens`` the operands are ANDed. ``searchId`` cannot take a
        date bound, so a date-bounded saved-search backfill has to send ``filter``.
        Side effect (per the spec): a ``filter`` request also saves a "recent" search
        for the key's owner. ``alert_ids`` alone looks up known alerts at any age (the
        window comes from the ids); with ``filters`` that window applies instead.
        """
        body: dict[str, Any] = {
            "limit": min(limit, MAX_SEARCH_PAGE),
            "schemaVersion": EXPECTED_SCHEMA_VERSION,
            "filters": filters,
            "filter": search_filter,
            "alertIds": alert_ids,
            # Tokens only apply to the ``filter`` form.
            "tokens": tokens if search_filter else None,
            "afterCursor": after_cursor,
            "beforeCursor": before_cursor,
        }
        body = {key: value for key, value in body.items() if value}
        return self._call("POST", ENDPOINTS["SEARCH"], json_data=body)

    def get_match_reasons(self, alert_id: str, saved_search_ids: list[str]) -> dict:
        """The reasons come back per search under ``savedSearchMatches[]``."""
        body = {"alertId": alert_id, "savedSearchIds": saved_search_ids}
        return self._call("POST", ENDPOINTS["MATCH_REASONS"], json_data=body)

    def get_real_time_intelligence(self, event_id: str) -> dict:
        return self._call("GET", ENDPOINTS["RTI"].format(quote(event_id, safe="")))

    def get_real_time_intelligence_bulk(self, event_ids: list[str]) -> list[dict]:
        return self._call("POST", ENDPOINTS["RTI_BULK"], json_data={"eventIds": event_ids})

    def stream_alerts(
        self,
        after_cursor: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        search_ids: list[str] | None = None,
        entity_types: list[str] | None = None,
        kinds: list[str] | None = None,
    ) -> dict:
        """``GET /alerts/stream``.

        ``entityTypes`` and ``types`` are real, accepted stream parameters -- passing
        them narrows the response *server-side*, unlike ``filter_entities``, which
        only trims the payload after it has already been downloaded.
        """
        params: dict[str, Any] = {
            "limit": min(limit, MAX_STREAM_PAGE),
            "afterCursor": after_cursor,
            "searchIds": ",".join(search_ids or []),
            "entityTypes": ",".join(entity_types or []),
            "types": ",".join(kinds or []),
        }
        params = {key: value for key, value in params.items() if value}
        return self._call("GET", ENDPOINTS["STREAM"], params=params)

    def bulk_entities(self, entity_type: str, ids: list[str]) -> list[dict]:
        """``POST /entity/bulk``, chunked at the documented 100-item ceiling.

        One entity type per call. The API lowercases the ids it echoes back and
        silently omits ids it cannot resolve; callers handle both.
        """
        results: list[dict] = []
        for start in range(0, len(ids), BULK_CHUNK_SIZE):
            response = self._call(
                "POST",
                ENDPOINTS["ENTITY_BULK"],
                json_data={"type": entity_type, "entities": ids[start : start + BULK_CHUNK_SIZE]},
            )
            if isinstance(response, list):
                results.extend(response)
        return results


""" HELPERS """


def _retry_after_seconds(response: requests.Response, attempt: int) -> float:  # noqa: F405
    """How long to wait after a 429.

    Prefers the server's own guidance (``Retry-After``, then ``x-ratelimit-reset``) and
    falls back to exponential backoff with jitter. Always at least one second, because
    the observed limit is one request per second. Jitter only applies to the fallback --
    a server-supplied wait is an explicit directive, not something to randomise.
    """
    for header in ("Retry-After", "x-ratelimit-reset"):
        raw = response.headers.get(header)
        if raw:
            try:
                return min(max(float(raw), 1.0), MAX_THROTTLE_BACKOFF)
            except (TypeError, ValueError):
                continue
    base = min(2.0**attempt, MAX_THROTTLE_BACKOFF)
    jittered = base + random.uniform(0, base * 0.25)
    return min(jittered, MAX_THROTTLE_BACKOFF)


def _problem_detail(response: requests.Response) -> str:  # noqa: F405
    """Render an RFC 7807 ``application/problem+json`` body for humans."""
    try:
        body = response.json()
    except Exception:
        return response.text[:300]
    if not isinstance(body, dict):
        return str(body)[:300]
    parts = [str(body.get(k)) for k in ("title", "detail") if body.get(k)]
    validation_details = body.get("validation_details")
    if validation_details:
        parts.append(f"validation_details={validation_details}")
    return " - ".join(parts) or str(body)[:300]


def parse_ctti_timestamp(value: str | None) -> datetime | None:
    """Parse either CTTI timestamp format.

    A single alert carries two incompatible shapes:
      * ``2026-06-27 23:29:42.82+00``   (space separator, bare ``+00`` offset)
      * ``2026-06-27T23:27:52.316Z``    (strict ISO 8601)
    """
    if not value:
        return None
    text = value.strip()
    # Normalise the bare "+00" / "-05" offset to "+0000" / "-0500".
    text = re.sub(r"([+-])(\d{2})$", r"\g<1>\g<2>00", text)
    text = text.replace("Z", "+0000")
    text = text.replace(" ", "T", 1)
    # strptime's %f takes at most 6 digits; truncate longer fractions to microseconds.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    if "+" not in text and "-" not in text[10:]:
        text += "+0000"
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    demisto.debug(f"CTTI: unparseable timestamp {value!r}")
    return None


def _ctti_date(value: datetime) -> str:
    """Render a datetime the way the CTTI search endpoint will accept.

    A ``Z`` suffix is required. Python's
    ``datetime.isoformat()`` produces a ``+00:00`` offset instead, and
    ``POST /alerts/search`` rejects that with a 400 -- which would have broken every
    first fetch.
    """
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_date_filters(start: datetime, end: datetime | None = None) -> list[dict]:
    """Absolute date window for a backfill search."""
    filters = [{"type": "date", "operator": "gte", "value": _ctti_date(start)}]
    if end:
        filters.append({"type": "date", "operator": "lte", "value": _ctti_date(end)})
    return filters


def build_saved_search_filter(search: dict, start: datetime, end: datetime | None = None) -> list[dict]:
    """Per-search ``filter`` array for a backfill: the search's own ``query``, with
    its embedded date constraint swapped for an explicit absolute window.

    ``POST /alerts/search`` rejects combining a saved-search reference with
    ``filters`` in the same request (see ``DataminrCTTIClient.search_alerts``), so a
    backfill scoped to a saved search has to submit that search's own filter
    criteria directly instead of referencing it by id. Every saved search sampled
    expresses its date constraint the same way -- a single entry with
    ``id: "date"`` -- so that is the sentinel stripped here.
    """
    non_date = [f for f in (search.get("query") or []) if f.get("id") != "date"]
    date_entries = [{"id": "date", "label": "Date", "operator": "gte", "values": [_ctti_date(start)]}]
    if end:
        date_entries.append({"id": "date", "label": "Date", "operator": "lte", "values": [_ctti_date(end)]})
    return [*non_date, *date_entries]


def build_saved_search_tokens(search: dict) -> list[dict] | None:
    """The saved search's ``tokens`` (its AND/OR/paren logic) for a backfill request.

    Without them a search like ``A OR B`` would be backfilled as ``A AND B``, since the
    API ANDs every ``filter`` operand when ``tokens`` is missing. The date chip is not an
    operand: the token indexes count only the non-date chips, and the API rejects a token
    that points at a date chip ("out-of-range group index"). ``build_saved_search_filter``
    keeps the non-date chips in their order and puts the date chips last, so the saved
    tokens stay valid as they are.
    """
    tokens = search.get("tokens")
    return list(tokens) if tokens else None


def _drain_one_backfill_page(
    client: DataminrCTTIClient,
    *,
    filters: list[dict] | None,
    search_filter: list[dict] | None,
    before_cursor: str | None,
    limit: int,
    tokens: list[dict] | None = None,
) -> tuple[list[dict], str | None, bool]:
    """Run one backfill page -- either the plain date-only path or a per-search one.

    Returns ``(results, new_before_cursor, more_pages_remain)``. ``more_pages_remain``
    folds ``hasMore`` together with "did the cursor actually advance", the same guard
    against a stalled cursor spinning forever that the stream drain also uses.
    """
    response = client.search_alerts(
        filters=filters,
        search_filter=search_filter,
        limit=limit,
        before_cursor=before_cursor,
        tokens=tokens,
    )
    results = response.get("results") or []
    new_cursor = response.get("beforeCursor")
    has_more = response.get("hasMore", False)
    cursor_advanced = bool(new_cursor) and new_cursor != before_cursor
    return results, new_cursor, (has_more and cursor_advanced)


def resolve_saved_search_details(client: DataminrCTTIClient, configured: list[str]) -> list[dict]:
    """Resolve saved-search names or UUIDs to their full catalogue entries.

    Matches by id or case-insensitive name; unresolvable entries are dropped with an
    error log. Returns the full catalogue dict per match, not just its id -- the
    backfill needs each search's own ``query`` to build its ``filter`` (see
    ``build_saved_search_filter``).
    """
    if not configured:
        return []
    catalogue = client.get_saved_searches()
    by_id = {s.get("id"): s for s in catalogue if s.get("id")}
    by_name = {(s.get("name") or "").lower(): s for s in catalogue if s.get("id")}

    resolved: dict[str, dict] = {}
    missing = []
    for entry in configured:
        key = entry.strip()
        if not key:
            continue
        match = by_id.get(key) or by_name.get(key.lower())
        if match:
            resolved[match["id"]] = match
        else:
            missing.append(key)
    if missing:
        demisto.error(ERRORS["NO_SAVED_SEARCH"].format(", ".join(missing), ", ".join(sorted(by_name.keys())) or "none"))
    return list(resolved.values())


def scope_fingerprint(saved_searches: list[str]) -> str:
    """Hash of the settings that change *what the API returns*.

    ``entity_types`` is deliberately excluded: it is a client-side retain filter and
    does not alter the server-side result set, so including it would trigger
    needless re-backfills.
    """
    return hashlib.sha256(json.dumps({"searches": sorted(saved_searches)}, sort_keys=True).encode()).hexdigest()


def strip_event_context(alert: dict) -> dict:
    """Remove the text-heavy intelligence subtrees.

    ``excludeFields`` is not supported on ``/alerts/search``, so the only place this
    can happen is client-side. These subtrees are what drive per-GB ingest cost.
    """
    return {k: v for k, v in alert.items() if k not in EVENT_CONTEXT_KEYS}


def filter_entities(alert: dict, keep_types: list[str]) -> dict:
    """Retain only the operator-selected cyber entity buckets."""
    entities = alert.get("cyberEntities")
    if not isinstance(entities, dict) or not keep_types:
        return alert
    alert = dict(alert)
    alert["cyberEntities"] = {k: v for k, v in entities.items() if k in keep_types}
    return alert


def emit_schema_health_event(observed: str, last_run: dict, cycle_id: str) -> bool:
    """Emit at most one schema-mismatch health event per fetch cycle. An alert with no
    schemaVersion is skipped: there is nothing to compare."""
    if observed is None or observed == "":
        return False  # the alert has no schemaVersion, so there is nothing to compare
    if observed == EXPECTED_SCHEMA_VERSION:
        return False  # the version matches
    if last_run.get("schema_warned") == cycle_id:
        return False
    last_run["schema_warned"] = cycle_id
    demisto.error(ERRORS["SCHEMA_MISMATCH"].format(observed, EXPECTED_SCHEMA_VERSION))
    demisto.updateModuleHealth(ERRORS["SCHEMA_MISMATCH"].format(observed, EXPECTED_SCHEMA_VERSION), is_error=True)
    return True


""" FETCH LOGIC """


def iter_stream_pages(
    client: DataminrCTTIClient,
    cursor: str | None,
    page_limit: int,
    search_ids: list[str],
    max_events: int,
    entity_types: list[str] | None = None,
    kinds: list[str] | None = None,
) -> Iterator[tuple[list[dict], str | None]]:
    """Drain the stream, yielding ``(entries, cursor)`` per page.

    Stop conditions:
      * ``hasMore`` is false
      * the returned cursor did not advance (guards a real observed infinite loop)
      * ``max_events`` reached
      * the page has no entries (guards an advancing cursor that keeps returning nothing)

    An empty page may echo the cursor back unchanged; that is caught by the
    "did not advance" check and retried next cycle.
    """
    seen = 0
    while True:
        response = client.stream_alerts(
            after_cursor=cursor,
            limit=page_limit,
            search_ids=search_ids,
            entity_types=entity_types,
            kinds=kinds,
        )
        entries = response.get("results") or []
        new_cursor = response.get("afterCursor")
        has_more = response.get("hasMore", False)

        yield entries, new_cursor

        seen += len(entries)
        if not entries:
            break
        if not new_cursor or new_cursor == cursor:
            demisto.debug("CTTI stream cursor did not advance; breaking to avoid a spin")
            break
        cursor = new_cursor
        if not has_more or seen >= max_events:
            break


def _start_time(next_run: dict, params: dict) -> datetime:
    """Backfill date floor -- frozen on first use.

    Backfill takes one page per cycle, so this must return the *same* value on
    every cycle of a given backfill, not drift forward as pages are consumed;
    otherwise a later cycle would query a tighter ``gte`` than the ``beforeCursor``
    it's resuming from expects. Persisted as ``backfill_start`` the first time it's
    computed, then just read back verbatim until the backfill completes and the
    field is cleared.

    Falls back to ``first_fetch``, parsed with ``PREFER_DATES_FROM: "past"`` so an
    ambiguous phrase resolves backward rather than forward.
    """
    if next_run.get("backfill_start"):
        parsed = parse_ctti_timestamp(next_run["backfill_start"])
        if parsed:
            return parsed
    first_fetch = params.get("first_fetch") or "1 day"
    parsed = dateparser.parse(first_fetch, settings={"TIMEZONE": "UTC", "PREFER_DATES_FROM": "past"})
    if not parsed:
        raise ValueError(ERRORS["BAD_FIRST_FETCH"].format(first_fetch))
    start = parsed.replace(tzinfo=timezone.utc)
    next_run["backfill_start"] = _ctti_date(start)
    return start


def fetch_alerts(
    client: DataminrCTTIClient,
    last_run: dict,
    params: dict,
    deadline: float | None = None,
) -> tuple[list[tuple[str, dict]], dict]:
    """One fetch cycle. Returns ``(alerts, next_run)``, where each alert is a
    ``(kind, alert)`` pair and ``kind`` is ``alert`` or ``alert.updated``.

    Ordering is load-bearing. On the very first cycle the stream anchor is taken and
    persisted **before** any backfill request is issued. Anchoring afterwards would
    silently drop every alert created while the backfill was running.

    Backfill takes one page per cycle -- no in-cycle drain loop.

    A 401 (``AuthError``) is deliberately not caught. The fetch
    command fails with the "API key rejected" message, which is what makes the
    instance show an error. The run state is not saved, so the next cycle retries.

    ``deadline`` is a ``time.monotonic()`` value (default: ``FETCH_TIME_BUDGET_SECONDS``
    from now). Once it passes, no further stream page is started. The cursor saved is that
    of the last page read, so the next cycle continues from there and nothing is skipped.
    """
    next_run = dict(last_run)
    if deadline is None:
        deadline = time.monotonic() + FETCH_TIME_BUDGET_SECONDS

    # `or` would treat a configured 0 as "unset" and silently substitute the default,
    # so None and 0 have to be distinguished explicitly.
    max_events = arg_to_number(params.get("max_fetch"))
    if max_events is None:
        max_events = 1000
    if max_events <= 0:
        raise ValueError(ERRORS["BAD_LIMIT"].format(params.get("max_fetch")))

    # Stream pages are as large as the API allows (100), and never larger than Max Fetch.
    stream_page = min(MAX_STREAM_PAGE, max_events)
    entity_types = argToList(params.get("entity_types")) or list(SUPPORTED_ENTITY_TYPES)
    include_updates = argToBoolean(params.get("include_alert_updates", True))
    kinds = None if include_updates else ["alert"]
    configured_searches = argToList(params.get("saved_searches"))

    # Names/UUIDs are resolved to full catalogue entries (the backfill needs each
    # search's own `query`) and saved in the run state, so GET /searches is only
    # called again when the "Saved searches" setting changes.
    config_key = scope_fingerprint(configured_searches)
    cache = next_run.get("saved_search_cache") or {}
    if cache.get("config") != config_key:
        found = resolve_saved_search_details(client, configured_searches)
        if configured_searches and not found:
            # Not cached, so the next cycle resolves again; running unscoped would widen the data.
            available = sorted((s.get("name") or "").lower() for s in client.get_saved_searches() if s.get("id"))
            raise DemistoException(
                ERRORS["NO_SAVED_SEARCH"].format(", ".join(configured_searches), ", ".join(available) or "none")
            )
        cache = {
            "config": config_key,
            "searches": [{k: s.get(k) for k in ("id", "name", "query", "tokens")} for s in found],
        }
        next_run["saved_search_cache"] = cache
    resolved_searches = cache["searches"]
    search_ids = [s["id"] for s in resolved_searches if s.get("id")]
    # With no saved searches configured, the stream returns every stream-enabled saved
    # search, while an unscoped /alerts/search returns every alert the key can see.
    # So the backfill runs over all of the key's saved searches instead.
    if not configured_searches and not next_run.get("backfill_done"):
        resolved_searches = client.get_saved_searches()
    fingerprint = scope_fingerprint(search_ids)

    # A scope change wipes the watermark entirely. CTTI keeps two position fields --
    # the search backfill floor (`backfill_start`) and the stream position (`cursor`)
    # -- so a real full reset has to clear both, not just one.
    #
    # Clearing `cursor` too is safe, not lossy: it re-triggers the anchor-before-
    # backfill sequence below exactly as on a genuine first fetch. The anchor
    # captures a fresh "now" cursor BEFORE the backfill search runs, and the backfill
    # sweeps every alert under the new scope up to that moment (`backfill_end`), so
    # nothing between the old cursor and the new anchor is missed, and the stream
    # alone covers what comes after (no second copy of every new alert).
    if next_run.get("scope_hash") and next_run["scope_hash"] != fingerprint:
        demisto.info("CTTI ingestion scope changed; wiping the watermark for a full reset")
        next_run["backfill_done"] = False
        next_run.pop("backfill_start", None)
        next_run.pop("backfill_end", None)
        next_run.pop("cursor", None)
        next_run.pop("backfill_cursor", None)
        next_run.pop("backfill_search_index", None)
    next_run["scope_hash"] = fingerprint

    alerts: list[tuple[str, dict]] = []

    # -- anchor-first ------------------------------------------------------
    if not next_run.get("cursor"):
        anchor = client.stream_alerts(
            after_cursor=None,
            limit=stream_page,
            search_ids=search_ids,
            entity_types=entity_types,
            kinds=kinds,
        )
        next_run["cursor"] = anchor.get("afterCursor")
        # The stream covers everything after the anchor, so the backfill stops here.
        # Taken after the anchor call: a small overlap (harmless) rather than a gap.
        if not next_run.get("backfill_done"):
            next_run["backfill_end"] = _ctti_date(datetime.now(timezone.utc))
        demisto.info(f"CTTI stream anchored at cursor={next_run['cursor']!r} before backfill")

    # -- backfill, one page per cycle --------------------------------------
    #
    # `POST /alerts/search` rejects combining a saved-search reference with a date
    # filter in the same request (see DataminrCTTIClient.search_alerts), so when
    # searches are configured, each is backfilled separately -- one page per cycle,
    # per search. `backfill_search_index` tracks which search (by position in
    # `resolved_searches`) is currently being drained; `backfill_cursor` is scoped to
    # whichever search is currently active and is reset when moving to the next one.
    # With no searches configured, `resolved_searches` is every saved search of the key
    # (see above), so the per-search path still runs. The plain date-only path below only
    # runs when the key has no saved searches at all.
    if not next_run.get("backfill_done"):
        start = _start_time(next_run, params)
        end = parse_ctti_timestamp(next_run.get("backfill_end"))
        per_page_limit = min(MAX_SEARCH_PAGE, max_events)

        if not resolved_searches:
            before_cursor = next_run.get("backfill_cursor")
            demisto.info(
                f"CTTI backfill from {start.isoformat()} via POST /alerts/search" + (" (resuming)" if before_cursor else "")
            )
            results, new_cursor, more_remain = _drain_one_backfill_page(
                client,
                filters=build_date_filters(start, end),
                search_filter=None,
                before_cursor=before_cursor,
                limit=per_page_limit,
            )
            for alert in results:
                # Search returns bare alerts with no envelope, so there is no `kind`.
                # Backfilled rows are snapshots and are classified as new.
                alerts.append(("alert", alert))

            if more_remain:
                next_run["backfill_cursor"] = new_cursor
                demisto.info("CTTI backfill has more history; continuing next cycle")
            else:
                next_run.pop("backfill_cursor", None)
                next_run.pop("backfill_start", None)
                next_run["backfill_done"] = True
                next_run.pop("backfill_end", None)
                demisto.info("CTTI backfill complete")
        else:
            active_index = next_run.get("backfill_search_index", 0)
            if active_index >= len(resolved_searches):
                # Shouldn't happen -- advancing past the end always sets
                # backfill_done below -- but guards a corrupted persisted index.
                next_run.pop("backfill_search_index", None)
                next_run.pop("backfill_cursor", None)
                next_run.pop("backfill_start", None)
                next_run["backfill_done"] = True
                next_run.pop("backfill_end", None)
            else:
                active_search = resolved_searches[active_index]
                active_label = active_search.get("name") or active_search.get("id")
                before_cursor = next_run.get("backfill_cursor")
                demisto.info(
                    f"CTTI backfill from {start.isoformat()} for saved search "
                    f"{active_label!r} ({active_index + 1}/{len(resolved_searches)}) "
                    "via POST /alerts/search" + (" (resuming)" if before_cursor else "")
                )
                results, new_cursor, more_remain = _drain_one_backfill_page(
                    client,
                    filters=None,
                    search_filter=build_saved_search_filter(active_search, start, end),
                    before_cursor=before_cursor,
                    limit=per_page_limit,
                    tokens=build_saved_search_tokens(active_search),
                )
                # A filtered search omits matchedSavedSearches (per the spec), so
                # stamp the search being backfilled, as the stream would have.
                matched = [{"id": active_search.get("id"), "name": active_search.get("name")}]
                for alert in results:
                    alerts.append(("alert", {**alert, "matchedSavedSearches": matched}))

                if more_remain:
                    next_run["backfill_cursor"] = new_cursor
                    demisto.info(f"CTTI backfill has more history for {active_label!r}; continuing next cycle")
                else:
                    next_run.pop("backfill_cursor", None)
                    next_index = active_index + 1
                    if next_index >= len(resolved_searches):
                        next_run.pop("backfill_search_index", None)
                        next_run.pop("backfill_start", None)
                        next_run["backfill_done"] = True
                        next_run.pop("backfill_end", None)
                        demisto.info("CTTI backfill complete for all configured searches")
                    else:
                        next_run["backfill_search_index"] = next_index
                        demisto.info(
                            f"CTTI backfill complete for {active_label!r}; continuing with the next configured search next cycle"
                        )

    # -- steady state ------------------------------------------------------
    # The stream always runs, with its own max_events budget, so a full backfill page
    # never starves it. A cycle can therefore send up to 2 x max_events.
    stream_count = 0
    cursor = next_run.get("cursor")
    latest_cursor = cursor
    for entries, page_cursor in iter_stream_pages(
        client,
        cursor,
        stream_page,
        search_ids,
        max_events,
        entity_types=entity_types,
        kinds=kinds,
    ):
        for entry in entries:
            kind = entry.get("kind") or "alert"
            payload = entry.get("payload") or {}
            if not payload:
                continue
            # The entry's updatedAt is when this copy was recorded; the dataset keeps
            # it so the rules can pick the latest row per alert.
            alerts.append((kind, {**payload, STREAM_UPDATED_AT: entry.get("updatedAt")}))
            stream_count += 1
        if page_cursor:
            latest_cursor = page_cursor
        if stream_count >= max_events:
            break
        if time.monotonic() >= deadline:
            demisto.info("CTTI fetch time budget spent; the next cycle continues from the saved cursor")
            break
    # Persisted once, after the whole drain. A mid-drain kill therefore replays
    # the drain and produces duplicates -- never gaps. The dataset can hold more than one
    # row per alert_id (backfill/stream overlap, replays); the correlation rules and
    # queries keep the latest row per alert_id.
    next_run["cursor"] = latest_cursor

    return alerts, next_run


def fetch_events(client: DataminrCTTIClient, last_run: dict, params: dict) -> tuple[list[dict], dict]:
    """One fetch cycle: the shared ``fetch_alerts`` loop, then one dataset row per alert."""
    alerts, next_run = fetch_alerts(client, last_run, params)
    return build_events(alerts, next_run, params), next_run


def build_events(alerts: list, next_run: dict, params: dict) -> list[dict]:
    """One dataset row per ``(kind, alert)`` pair."""
    cycle_id = str(int(time.time()))
    include_context = argToBoolean(params.get("include_event_context", False))
    entity_types = argToList(params.get("entity_types")) or list(SUPPORTED_ENTITY_TYPES)
    return [_prepare(alert, kind, include_context, entity_types, next_run, cycle_id) for kind, alert in alerts]


def _prepare(
    alert: dict,
    kind: str,
    include_context: bool,
    entity_types: list[str],
    next_run: dict,
    cycle_id: str,
) -> dict:
    """Apply volume controls and flatten one alert."""
    emit_schema_health_event(alert.get("schemaVersion") or "", next_run, cycle_id)
    # Read before stripping: these two small columns drive the rules' ✨ name even when
    # the large intelligence text is left out.
    rti = alert.get("realTimeIntelligence") or {}
    # A block with no summary is a placeholder (about 5% of live alerts): nothing to show.
    has_intel_agents = any(block.get("summary") for block in rti.get("agenticContext") or [])
    if not include_context:
        alert = strip_event_context(alert)
    alert = filter_entities(alert, entity_types)
    event = build_event(alert, kind)
    event["has_intel_agents"] = has_intel_agents
    if rti.get("updatedAt"):
        event["intel_updated_at"] = rti["updatedAt"]
    return event


def _entity_ids(entities: dict, entity_type: str) -> list[str]:
    return [e.get("id") for e in entities.get(entity_type) or [] if e.get("id")]


def _coordinates(location: dict) -> tuple[float | None, float | None]:
    """Read coordinates as an object or a legacy ``[lat, lng]`` array."""
    coords = location.get("coordinates")
    if isinstance(coords, dict):
        return coords.get("lat"), coords.get("lng")
    if isinstance(coords, list) and len(coords) >= 2:
        return coords[0], coords[1]
    return None, None


def build_event(alert: dict, kind: str) -> dict:
    """Flatten a CTTI alert into the dataset row shape.

    ``_time`` and ``source_log_type`` are both stamped here in Python. Parsing rules
    cannot assign ``source_log_type`` -- across all shipping content it is only ever
    read, never written -- so doing it here is the only mechanism that works.
    """
    core = alert.get("coreAlert") or {}
    source = core.get("source") or {}
    sub_headline = core.get("subHeadline") or {}
    severity = core.get("severity") or {}
    location = core.get("location") or {}
    classification = alert.get("classification") or {}
    entities = alert.get("cyberEntities") or {}
    links = alert.get("links") or {}
    app_links = alert.get("appLinks") or {}
    rti = alert.get("realTimeIntelligence") or {}

    lat, lng = _coordinates(location)
    places = location.get("places") or []
    cvss = [e.get("cvssScore") for e in entities.get("vulnerability") or [] if isinstance(e.get("cvssScore"), (int, float))]
    level = severity.get("level")
    matched = alert.get("matchedSavedSearches") or []
    timestamp = alert.get("alertTimestamp")
    parsed_time = parse_ctti_timestamp(timestamp)
    # When this copy of the alert was recorded: the stream entry's updatedAt, else the
    # alert time (backfill rows). The rules keep the latest row per alert_id by it.
    updated_time = parse_ctti_timestamp(alert.get(STREAM_UPDATED_AT)) or parsed_time

    live_brief = (rti.get("tailoredLiveBrief") or {}).get("summary")
    intel_agents = rti.get("agenticContext")
    predictive = rti.get("tacticalPredictiveIntelligence")

    event = {
        "alert_id": alert.get("alertId"),
        "alert_timestamp": timestamp,
        "event_id": alert.get("eventId"),
        "schema_version": alert.get("schemaVersion"),
        "event_kind": kind,
        "source_log_type": KIND_TO_LOG_TYPE.get(kind, LOG_TYPE_NEW),
        "headline": core.get("headline"),
        "sub_headline_title": sub_headline.get("title"),
        "sub_headline": [c for c in sub_headline.get("content") or [] if c],
        "severity_level": level,
        "severity_label": severity.get("label"),
        "severity_name": SEVERITY_LEVEL_TO_NAME.get(level),
        "parent_alert_id": core.get("parentAlertId"),
        "source_name": source.get("name"),
        "source_href": source.get("href"),
        "source_url": source.get("expandedHref"),
        "source_channels": source.get("channels") or [],
        "source_text": source.get("englishText") or source.get("text"),
        "location_name": location.get("name"),
        "latitude": lat,
        "longitude": lng,
        "location_radius": location.get("probabilityRadius"),
        "location_places": [p.get("name") for p in places if p.get("name")],
        "location_place_levels": [p.get("level") for p in places if p.get("level")],
        "location_state": next((p.get("name") for p in places if p.get("level") == "state"), None),
        "location_country": next((p.get("name") for p in places if p.get("level") == "country"), None),
        "topics": [t.get("name") for t in classification.get("topics") or [] if t.get("name")],
        "matched_companies": [c.get("name") for c in classification.get("companies") or [] if c.get("name")],
        "entity_ipAddress": _entity_ids(entities, "ipAddress"),
        "entity_url": _entity_ids(entities, "url"),
        "entity_vulnerability": _entity_ids(entities, "vulnerability"),
        "entity_cvss_scores": cvss,
        "entity_malware": _entity_ids(entities, "malware"),
        "entity_threatActor": _entity_ids(entities, "threatActor"),
        "entity_asOrg": _entity_ids(entities, "asOrg"),
        "entity_hashValue": _entity_ids(entities, "hashValue"),
        "max_cvss_score": max(cvss) if cvss else None,
        "alert_url": app_links.get("detail"),
        "matched_search_ids": [m.get("id") for m in matched if m.get("id")],
        "matched_searches": [m.get("name") for m in matched if m.get("name")],
        "rti_link": links.get("realTimeIntelligence"),
        "intel_updated_at": rti.get("updatedAt"),
        "updated_at": updated_time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ") if updated_time else None,
        # Objects, not scalars -- serialise so the dataset column stays a string.
        "live_brief": live_brief,
        "intel_agents": json.dumps(intel_agents) if intel_agents is not None else None,
        "predictive_intel": json.dumps(predictive) if predictive is not None else None,
        "_time": parsed_time.strftime(DATE_FORMAT) if parsed_time else None,
    }
    return {k: v for k, v in event.items() if v is not None and v != []}


""" TIM INDICATORS """


def _hash_field_for(value: str) -> str:
    """Guess the hash algorithm from length -- a manual `!file` call has no hashType."""
    return HASH_LENGTH_TO_FIELD.get(len(value.strip()), "sha256")


""" MAPPING """


def map_ip(value: str) -> str:
    """IP / IPv6 / CIDR / IPv6CIDR, resolved from the literal.

    Uses the platform helper rather than hand-rolled regexes so a CTTI ipAddress
    entity carrying a CIDR is typed correctly.
    """
    resolved = FeedIndicatorType.ip_to_indicator_type(value)
    if resolved:
        return resolved
    return FeedIndicatorType.IPv6 if ":" in value else FeedIndicatorType.IP


def map_url(value: str) -> str:
    """Domain unless the value is genuinely a URL.

    Every observed CTTI `url` entity is a bare hostname with no scheme and no path
    (``eva.csaebo.sk``, ``_domainkey.fitbilt.com``), and the payload carries
    domainRegistration / certificate blocks -- DNS and TLS artifacts, not web
    resources. XSOAR's URL type is stricter than ThreatConnect's, so defaulting to
    Domain avoids a large class of invalid indicators.
    """
    if "://" in value or "/" in value:
        return FeedIndicatorType.URL
    return FeedIndicatorType.Domain


def map_entity(entity_type: str, value: str, payload: dict | None = None) -> str | None:
    """CTTI entity type -> CommonTypes indicator type. Returns None to skip."""
    payload = payload or {}
    if entity_type == "ipAddress":
        return map_ip(value)
    if entity_type == "url":
        return map_url(value)
    if entity_type == "vulnerability":
        return FeedIndicatorType.CVE
    if entity_type == "malware":
        return FeedIndicatorType.Malware
    if entity_type == "threatActor":
        # Provided by CommonTypes (reputation-Threat_Actor.json) but has no
        # FeedIndicatorType constant, so the literal display name is correct.
        return "Threat Actor"
    if entity_type == "asOrg":
        return FeedIndicatorType.AS
    if entity_type == "hashValue":
        hash_type = str(payload.get("hashType") or "").upper()
        if hash_type not in HASH_TYPE_TO_FIELD:
            return None
        return FeedIndicatorType.File
    return None


def _cvss_version(vector: str | None) -> float | None:
    """``CVSS:3.1/AV:N/...`` -> 3.1."""
    match = re.match(r"CVSS:(\d+(?:\.\d+)?)/", vector or "")
    return float(match.group(1)) if match else None


def _cvss_table(cvss: Any, vector: str | None) -> list[dict]:
    """Rows for the native CVSS Table grid (columns: metrics, value)."""
    rows = []
    if cvss not in (None, ""):
        rows.append({"metrics": "Base Score", "value": str(cvss)})
    for part in (vector or "").split("/")[1:]:
        metric, _, value = part.partition(":")
        if metric and value:
            rows.append({"metrics": metric, "value": value})
    return rows


def _publications(payload: dict) -> list[dict]:
    """Rows for the native Publications grid (title, source, link) from CTTI's
    exploit PoC links and data-source references. Both arrive as either plain URLs
    or ``{"reference": url}`` objects."""

    def urls(items: Any) -> list[str]:
        out = []
        for item in items or []:
            link = item.get("reference") or item.get("link") or item.get("url") if isinstance(item, dict) else item
            if link:
                out.append(str(link))
        return out

    rows = [{"title": "Exploit PoC", "source": VENDOR_NAME, "link": link} for link in urls(payload.get("exploitPocLinks"))]
    rows += [{"title": "Reference", "source": VENDOR_NAME, "link": link} for link in urls(payload.get("dataSourceReferences"))]
    return rows


def _cve_description(payload: dict) -> str | None:
    """The CVE description plus the published date, one line per CWE and one EPSS
    line. CVE has no native published-date (in the details card), CWE or EPSS field.
    ``epssScore`` is a percent (0-100); ``epssPercentile`` is a fraction (0-1)."""
    lines = [payload.get("description")]
    published = str(payload.get("publishedDate") or "")[:10]
    if published:
        lines.append(f"Published: {published}")
    for cwe in payload.get("cwes") or []:
        cwe_id = str(cwe.get("id") or "").removeprefix("CWE-")
        if cwe_id:
            lines.append(f"CWE-{cwe_id}: {cwe['description']}" if cwe.get("description") else f"CWE-{cwe_id}")
    epss = payload.get("epssScore")
    if epss is not None:
        line = f"EPSS: {epss}% chance of exploitation in the next 30 days"
        percentile = payload.get("epssPercentile")
        if isinstance(percentile, (int, float)):
            line += f" (higher than {round(percentile * 100, 2):g}% of all CVEs)"
        lines.append(line)
    return "\n".join(line for line in lines if line) or None


def build_indicator_fields(entity_type: str, payload: dict, tlp_color: str | None) -> dict:
    """Map enriched CTTI payload onto standard indicator fields."""
    fields: dict[str, Any] = {"trafficlightprotocol": tlp_color}

    if entity_type == "ipAddress":
        geo = payload.get("geoIpMapping") or {}
        fields.update(
            {
                "asn": payload.get("asnNumber"),
                "asowner": payload.get("asnOrganization"),
                "geocountry": geo.get("country"),
                "region": geo.get("region"),
                "port": [str(port) for port in payload.get("ports") or []],
            }
        )
    elif entity_type == "url":
        registration = payload.get("domainRegistration") or {}
        certificate = payload.get("certificate") or {}
        fields.update(
            {
                "creationdate": registration.get("creationDate"),
                "expirationdate": registration.get("expirationDate"),
                "registrarname": registration.get("registrarName"),
                "nameservers": registration.get("nameServers"),
                "sslcertificateissuedto": certificate.get("issuedToCommonName"),
            }
        )
    elif entity_type == "vulnerability":
        cvss = payload.get("cvss") or payload.get("cvssScore")
        vector = payload.get("cvssVector")
        fields.update(
            {
                "cvss": cvss,
                "cvssscore": cvss if isinstance(cvss, (int, float)) else None,
                "cvssvector": vector,
                "cvssversion": _cvss_version(vector),
                "cvsstable": _cvss_table(cvss, vector),
                "vulnerableproducts": [{"CPE": cpe} for cpe in payload.get("cpes") or [] if cpe],
                "publications": _publications(payload),
                "description": _cve_description(payload),
                "published": payload.get("publishedDate"),
            }
        )
    elif entity_type == "asOrg":
        fields["description"] = payload.get("asOrg")
    elif entity_type == "threatActor":
        fields.update(
            {
                "description": payload.get("description"),
                "aliases": payload.get("aliases"),
                "publications": _publications(payload),
                "geocountry": payload.get("countryOfOrigin"),
            }
        )
    elif entity_type == "malware":
        os_name = ATTACK_VECTOR_TO_OS.get(str(payload.get("attackVector") or "").lower())
        fields.update(
            {
                "description": payload.get("description"),
                "aliases": payload.get("aliases"),
                "operatingsystemrefs": [os_name] if os_name else None,
            }
        )
    return {k: v for k, v in fields.items() if v not in (None, "", [], {})}


def collect_entities(alerts: list[dict], keep_types: list[str]) -> dict[tuple[str, str], dict]:
    """Gather unique entities across alerts.

    The key is the ``(entity_type, id)`` tuple. Keying on ``id`` alone would silently
    merge, for example, a malware family and a threat actor that share an
    identifier into a single indicator.
    """
    collected: dict[tuple[str, str], dict] = {}
    for alert in alerts:
        entities = alert.get("cyberEntities") or {}
        for entity_type, stubs in entities.items():
            if entity_type not in keep_types:
                continue
            for stub in stubs or []:
                entity_id = stub.get("id")
                if not entity_id:
                    continue
                collected.setdefault((entity_type, entity_id), dict(stub))
    return collected


def build_indicators(
    collected: dict[tuple[str, str], dict],
    enriched: dict[tuple[str, str], dict],
    feed_tags: list[str],
    tlp_color: str | None,
    reliability: str | None,
    score: int | None = None,
) -> list[dict]:
    """Produce TIM indicator dicts, one per (type, id).

    ``score`` is set explicitly: this integration is not ``feed: true``, so the
    platform does not apply the configured indicator reputation for us.
    """
    indicators = []
    for (entity_type, entity_id), stub in collected.items():
        payload = enriched.get((entity_type, entity_id)) or stub

        # Some stub ids are opaque internal identifiers. The usable value only appears
        # after enrichment; without it the indicator would carry a meaningless hash.
        value = entity_id
        if entity_type in OPAQUE_ID_TYPES:
            resolved = payload.get(OPAQUE_ID_TYPES[entity_type])
            if not resolved:
                demisto.debug(
                    f"Skipping {entity_type}/{entity_id}: opaque id and enrichment did "
                    f"not supply '{OPAQUE_ID_TYPES[entity_type]}'"
                )
                continue
            value = resolved
        elif entity_type in NAMED_TYPES:
            # The id is a slug ("apt28"); the indicator uses the display name ("APT28").
            value = payload.get("name") or entity_id

        indicator_type = map_entity(entity_type, value, payload)
        if not indicator_type:
            demisto.debug(f"Skipping {entity_type}/{entity_id}: no CommonTypes mapping")
            continue

        fields = build_indicator_fields(entity_type, payload, tlp_color)
        if feed_tags:
            fields["tags"] = feed_tags

        # Route a File indicator into the field matching its algorithm.
        if entity_type == "hashValue":
            hash_type = str(payload.get("hashType") or "").upper()
            field_name = HASH_TYPE_TO_FIELD.get(hash_type)
            if field_name:
                fields[field_name] = value

        raw = dict(payload)
        raw["dataminr_ctti_entity_type"] = entity_type
        raw["dataminr_ctti_entity_id"] = entity_id

        indicator = {
            "value": value,
            "type": indicator_type,
            "service": VENDOR_NAME,
            "fields": fields,
            "rawJSON": raw,
            "reliability": reliability,
            "score": _cvss_score(payload, score) if score is not None and entity_type == "vulnerability" else score,
        }
        # `is not None`, not truthiness: a score of 0 (Unknown) is a real value.
        indicators.append({key: value for key, value in indicator.items() if value is not None})
    return indicators


def enrich_entities(
    client: DataminrCTTIClient, collected: dict[tuple[str, str], dict]
) -> tuple[dict[tuple[str, str], dict], list[str]]:
    """Enrich via /entity/bulk. Returns ``(enriched, failed_types)``.

    ``failed_types`` lets the caller distinguish "this cycle had nothing new to
    enrich" from "the enrichment call itself broke" -- the two used to look
    identical from the outside, since indicators still get created from stub data
    either way.

    The API lowercases the ids it echoes back, so results are re-associated
    case-insensitively. Ids it cannot resolve are omitted with no error, so the
    difference between requested and returned is logged rather than assumed empty.
    """
    enriched: dict[tuple[str, str], dict] = {}
    failed_types: list[str] = []
    by_type: dict[str, list[str]] = {}
    for entity_type, entity_id in collected:
        if entity_type in ENRICHABLE_TYPES:
            by_type.setdefault(entity_type, []).append(entity_id)

    for entity_type, ids in by_type.items():
        try:
            rows = client.bulk_entities(entity_type, ids)
        except Exception as exc:
            demisto.error(f"Enrichment failed for {entity_type}: {exc}")
            demisto.debug(traceback.format_exc())
            failed_types.append(entity_type)
            continue

        lookup = {i.lower(): i for i in ids}
        returned = set()
        for row in rows:
            echoed = str(row.get("entity") or "")
            original = lookup.get(echoed.lower())
            if not original:
                continue
            returned.add(original)
            enriched[(entity_type, original)] = row.get("payload") or {}

        missing = set(ids) - returned
        if missing:
            demisto.debug(
                f"/entity/bulk returned no match for {len(missing)} {entity_type} id(s); stub data will be used for those."
            )
    return enriched, failed_types


def _bulk_lookup(client: DataminrCTTIClient, entity_type: str, values: list[str]) -> dict[str, dict]:
    """One ``/entity/bulk`` call for a whole reputation-command batch, keyed
    case-insensitively since the API lowercases echoed ids."""
    rows = client.bulk_entities(entity_type, values)
    return {str(r.get("entity") or "").lower(): (r.get("payload") or {}) for r in rows}


def _cvss_score(payload: dict, default: int) -> int:
    """CVE reputation from the CVSS base score (>= 4.0 Bad, > 0 Suspicious);
    without a numeric score fall back to the configured reputation."""
    cvss = payload.get("cvss") or payload.get("cvssScore")
    if not isinstance(cvss, (int, float)) or cvss <= 0:
        return default
    return Common.DBotScore.BAD if cvss >= 4.0 else Common.DBotScore.SUSPICIOUS


def _reputation_score(found: bool, params: dict) -> int:
    """DBotScore derived from CTTI presence -- CTTI doesn't supply its own score, so
    "known to CTTI at all" maps onto the configured Indicator Reputation."""
    if not found:
        return Common.DBotScore.NONE
    reputation = (params.get("feedReputation") or DEFAULT_REPUTATION).lower()
    return {
        "bad": Common.DBotScore.BAD,
        "suspicious": Common.DBotScore.SUSPICIOUS,
        "good": Common.DBotScore.GOOD,
        "none": Common.DBotScore.NONE,
    }.get(reputation, Common.DBotScore.SUSPICIOUS)


""" COMMANDS """


def test_module(client: DataminrCTTIClient, params: dict) -> str:
    """Connection test: raise on a bad setting, otherwise return exactly
    "ok" (anything else fails the Test button).

    Uses the field catalogue: cheap, side-effect free, requires no prior state. Bad
    setting values surface here instead of on the next scheduled fetch.
    """
    client.get_filters()

    max_fetch_raw = params.get("max_fetch")
    max_events = arg_to_number(max_fetch_raw)
    if max_events is not None and max_events <= 0:
        raise ValueError(ERRORS["BAD_LIMIT"].format(max_fetch_raw))

    first_fetch = params.get("first_fetch") or "1 day"
    if not dateparser.parse(first_fetch, settings={"TIMEZONE": "UTC", "PREFER_DATES_FROM": "past"}):
        raise ValueError(ERRORS["BAD_FIRST_FETCH"].format(first_fetch))

    entity_types = argToList(params.get("entity_types"))
    bad_types = [t for t in entity_types if t not in SUPPORTED_ENTITY_TYPES]
    if bad_types:
        raise ValueError(ERRORS["BAD_ENTITY_TYPES"].format(", ".join(bad_types)))

    configured_searches = argToList(params.get("saved_searches"))
    if len(configured_searches) > 50:
        raise ValueError(ERRORS["TOO_MANY_SEARCHES"])
    if configured_searches:
        resolved = resolve_saved_search_details(client, configured_searches)
        known = {(s.get("name") or "").lower() for s in resolved} | {(s.get("id") or "").lower() for s in resolved}
        missing = [s.strip() for s in configured_searches if s.strip() and s.strip().lower() not in known]
        if missing:
            raise ValueError(ERRORS["UNRESOLVED_SEARCHES"].format(", ".join(missing)))
    if argToBoolean(params.get("isFetchEvents", False)):
        # When fetching is on, run a real one-alert fetch. With saved searches configured this
        # saves a "recent" search in the key owner's account (see ``search_alerts``).
        fetch_alerts(client, {}, {**params, "max_fetch": 1})
    return "ok"


def trim_spaces_from_args(args: dict) -> dict:
    """Trim spaces from the values of an args or params dict."""
    for key, val in args.items():
        if isinstance(val, str):
            args[key] = val.strip()
        elif isinstance(val, dict):
            args[key] = trim_spaces_from_args(val)
        elif isinstance(val, list):
            for i in range(len(val)):
                if isinstance(val[i], str):
                    val[i] = val[i].strip()
                elif isinstance(val[i], dict):
                    val[i] = trim_spaces_from_args(val[i])
    return args


def _alert_link(alert_id: str | None, url: str | None) -> str | None:
    """Alert ID as a link to the alert in CTTI."""
    return f"[{alert_id}]({url})" if alert_id and url else alert_id


def encode_cursor(next_run: dict) -> str:
    """The run state as an opaque string for the manual commands' ``cursor`` argument.
    The saved-search cache is left out to keep it short; the next call resolves the
    searches again (one ``GET /searches``)."""
    state = {k: v for k, v in next_run.items() if k != "saved_search_cache"}
    return base64.urlsafe_b64encode(json.dumps(state, separators=(",", ":")).encode()).decode()


def decode_cursor(cursor: str | None) -> dict:
    """The run state from a ``cursor`` argument; empty starts from scratch."""
    if not cursor:
        return {}
    try:
        state = json.loads(base64.urlsafe_b64decode(cursor.encode()))
    except ValueError as exc:
        raise ValueError(ERRORS["BAD_CURSOR"]) from exc
    if not isinstance(state, dict):
        raise ValueError(ERRORS["BAD_CURSOR"])
    return state


def cursor_result(prefix: str, next_run: dict) -> CommandResults:
    """The cursor for the next call, replacing the previous one in context."""
    cursor = encode_cursor(next_run)
    done = bool(next_run.get("backfill_done"))
    return CommandResults(
        outputs_prefix=prefix,
        outputs={"cursor": cursor, "backfill_done": done},
        replace_existing=True,
        readable_output=f'Pass `cursor="{cursor}"` to get the next page'
        + (" (backfill done: later pages hold new alerts only)." if done else "."),
    )


def get_events_command(client: DataminrCTTIClient, args: dict, params: dict) -> list[CommandResults]:
    """One fetch cycle per call. The returned cursor carries the run state, so the next
    call continues with the next backfill page or saved search, as the real fetch does."""
    limit = arg_to_number(args.get("limit"))
    limit = 50 if limit is None else limit
    if limit <= 0:
        raise ValueError(ERRORS["BAD_LIMIT_ARG"].format(args.get("limit")))
    local_params = dict(params)
    local_params["max_fetch"] = limit
    since = args.get("since")
    if since:
        # Validated here rather than left to the backfill's silent fallback.
        if not dateparser.parse(since, settings={"TIMEZONE": "UTC", "PREFER_DATES_FROM": "past"}):
            raise ValueError(ERRORS["BAD_SINCE"].format(since))
        local_params["first_fetch"] = since
    end_time = args.get("end_time")
    end = None
    if end_time:
        end = dateparser.parse(end_time, settings={"TIMEZONE": "UTC", "PREFER_DATES_FROM": "past"})
        if not end:
            raise ValueError(ERRORS["BAD_END_TIME"].format(end_time))
        end = end.replace(tzinfo=timezone.utc)

    events, next_run = fetch_events(client, decode_cursor(args.get("cursor")), local_params)
    if end:
        # Events whose alert time is unparseable are kept: only a known later time drops one.
        events = [e for e in events if not (parse_ctti_timestamp(e.get("alert_timestamp")) or end) > end]
    # Not truncated to limit: the cursor is already past every event of this cycle.
    rows = [
        {
            "Alert ID": _alert_link(e.get("alert_id"), e.get("alert_url")),
            "Alert Time": e.get("alert_timestamp"),
            "Severity": e.get("severity_name"),
            "Event Type": e.get("source_log_type"),
            "Alert Name": e.get("headline"),
        }
        for e in events
    ]
    return [
        CommandResults(
            outputs_prefix=OUTPUT_PREFIX_EVENT,
            outputs=events,
            readable_output=tableToMarkdown(
                "Events", rows, headers=["Alert ID", "Alert Name", "Alert Time", "Severity", "Event Type"], removeNull=True
            ),
            raw_response=events,
        ),
        cursor_result(OUTPUT_PREFIX_EVENTS_CURSOR, next_run),
    ]


def list_saved_searches_command(client: DataminrCTTIClient) -> CommandResults:
    """Look up real saved-search names/UUIDs, so operators can copy instead of retype."""
    searches = client.get_saved_searches()
    rows = [{"Saved Search ID": s.get("id"), "Saved Search Name": s.get("name")} for s in searches]
    return CommandResults(
        outputs_prefix=OUTPUT_PREFIX_SAVED_SEARCHES,
        outputs_key_field="id",
        outputs=searches,
        readable_output=tableToMarkdown(
            "Saved Searches", rows, headers=["Saved Search ID", "Saved Search Name"], removeNull=True
        ),
        raw_response=searches,
    )


def _parse_since(value: str) -> datetime:
    parsed = dateparser.parse(value, settings={"TIMEZONE": "UTC", "PREFER_DATES_FROM": "past"})
    if not parsed:
        raise ValueError(ERRORS["BAD_SINCE"].format(value))
    return parsed.replace(tzinfo=timezone.utc)


def _saved_searches(client: DataminrCTTIClient, names_or_ids: list[str]) -> list[dict]:
    """Resolve names or UUIDs; an unknown one is an error, not silently dropped."""
    resolved = resolve_saved_search_details(client, names_or_ids)
    known = {(s.get("name") or "").lower() for s in resolved} | {(s.get("id") or "").lower() for s in resolved}
    for entry in names_or_ids:
        if entry.strip() and entry.strip().lower() not in known:
            raise ValueError(ERRORS["UNKNOWN_SAVED_SEARCH"].format(entry))
    return resolved


def search_alerts_command(client: DataminrCTTIClient, args: dict) -> CommandResults:
    """With ``alert_id`` the alert is looked up by id alone, so it resolves at any age:
    ``since``/``until`` are ignored (their 24-hour default would hide older alerts), and
    ``saved_search`` is rejected (the API returns 400 for ``alertIds`` with ``filter``)."""
    limit = arg_to_number(args.get("limit"))
    limit = 50 if limit is None else limit
    if limit <= 0:
        raise ValueError(ERRORS["BAD_LIMIT_ARG"].format(args.get("limit")))
    limit = min(limit, MAX_SEARCH_PAGE)
    if args.get("alert_id"):
        if args.get("saved_search"):
            raise ValueError("alert_id cannot be combined with saved_search.")
        return _alerts_results(client.search_alerts(alert_ids=[args["alert_id"]], limit=limit))
    start = _parse_since(args.get("since") or "24 hours")
    end = _parse_since(args.get("until", "")) if args.get("until") else None
    if args.get("saved_search"):
        search = _saved_searches(client, [args.get("saved_search", "")])[0]
        response = client.search_alerts(
            search_filter=build_saved_search_filter(search, start, end),
            tokens=build_saved_search_tokens(search),
            limit=limit,
        )
    else:
        response = client.search_alerts(filters=build_date_filters(start, end), limit=limit)
    return _alerts_results(response)


def _alerts_results(response: dict) -> CommandResults:
    alerts = response.get("results") or []
    rows = [
        {
            "Alert ID": _alert_link(a.get("alertId"), (a.get("appLinks") or {}).get("detail")),
            "Alert Name": (a.get("coreAlert") or {}).get("headline"),
            "Alert Time": a.get("alertTimestamp"),
            "Severity": ((a.get("coreAlert") or {}).get("severity") or {}).get("label"),
        }
        for a in alerts
    ]
    return CommandResults(
        outputs_prefix=OUTPUT_PREFIX_ALERTS,
        outputs_key_field="alertId",
        outputs=alerts,
        readable_output=tableToMarkdown(
            "Alerts", rows, headers=["Alert ID", "Alert Name", "Alert Time", "Severity"], removeNull=True
        ),
        raw_response=response,
    )


def _match_values(matches: list) -> str:
    """Match entries are ``{value, label}`` or nested objects such as ``{name: {...}, aliases}``."""
    out = []
    for match in matches or []:
        if isinstance(match, dict):
            name = match.get("name")
            inner = name if isinstance(name, dict) else match
            out.append(str(inner.get("label") or inner.get("value") or ""))
        elif match is not None:
            out.append(str(match))
    return ", ".join(v for v in out if v)


def match_reason_rows(response: dict) -> list[dict]:
    """One row per matched field, per saved search (``savedSearchMatches[]``), plus any
    top-level ``queryMatches`` / ``objectMatches``."""
    groups = [(s.get("name") or s.get("id"), s) for s in response.get("savedSearchMatches") or []]
    groups.append((None, response))
    rows = []
    for search_name, group in groups:
        for q in group.get("queryMatches") or []:
            rows.append(
                {
                    "Saved Search": search_name,
                    "Field": q.get("fieldName"),
                    "Operator": q.get("operator"),
                    "Matches": _match_values(q.get("matches")),
                }
            )
        for o in group.get("objectMatches") or []:
            entities = [str(e.get("primaryKey") or "") for e in o.get("matchedEntities") or []]
            rows.append(
                {
                    "Saved Search": search_name,
                    "Field": o.get("objectTypeName") or o.get("objectTypeId"),
                    "Operator": "object",
                    "Matches": ", ".join(e for e in entities if e),
                }
            )
    return rows


# Arguments a command takes from the issue it is run in when left out: {command: {arg: issue field}}.
ISSUE_ARG_DEFAULTS = {
    "dataminrctti-match-reasons-get": {"alert_id": "dataminrcttialertid", "saved_search": "dataminrcttimatchedsavedsearches"},
    "dataminrctti-real-time-intelligence-get": {"event_id": "eventid"},
}


def fill_args_from_issue(command: str, args: dict) -> dict:
    """Fill missing arguments from the issue the command runs in (War Room); a typed value always wins."""
    defaults = ISSUE_ARG_DEFAULTS.get(command)
    if not defaults:
        return args  # fetch-events and the other commands have no issue to read
    issue = demisto.incident() or {}
    fields = {**issue, **(issue.get("CustomFields") or {})}
    for arg, field in defaults.items():
        if not args.get(arg) and fields.get(field):
            args[arg] = fields[field]
    return args


def get_match_reasons_command(client: DataminrCTTIClient, args: dict) -> CommandResults:
    alert_id = args.get("alert_id", "")
    if not alert_id or not args.get("saved_search"):
        raise ValueError("alert_id and saved_search are required (outside an issue's War Room).")
    searches = _saved_searches(client, argToList(args.get("saved_search")))
    response = client.get_match_reasons(alert_id, [s["id"] for s in searches])
    output = {"alertId": alert_id, **response}
    return CommandResults(
        outputs_prefix=OUTPUT_PREFIX_MATCH_REASONS,
        outputs_key_field="alertId",
        outputs=output,
        readable_output=tableToMarkdown(
            f"Match Reasons for {alert_id}",
            match_reason_rows(response),
            headers=["Saved Search", "Field", "Operator", "Matches"],
            removeNull=True,
        ),
        raw_response=response,
    )


def get_real_time_intelligence_command(client: DataminrCTTIClient, args: dict) -> CommandResults:
    event_ids = argToList(args.get("event_id"))
    if not event_ids or len(event_ids) > 100:
        raise ValueError(ERRORS["BAD_EVENT_IDS"])
    if len(event_ids) == 1:
        try:
            items = [{"eventId": event_ids[0], **client.get_real_time_intelligence(event_ids[0])}]
        except DemistoException as exc:
            if getattr(exc.res, "status_code", None) != 404:
                raise
            raise DemistoException(ERRORS["NOT_EVENT_ID"].format(event_ids[0])) from exc
    else:
        items = client.get_real_time_intelligence_bulk(event_ids)
    rows = [
        {
            "Event ID": i.get("eventId"),
            "Updated At": i.get("updatedAt"),
            "Live Brief": (i.get("tailoredLiveBrief") or {}).get("summary"),
            "Intel Agents": any(block.get("summary") for block in i.get("agenticContext") or []),
            "Predictive Intelligence": bool(i.get("tacticalPredictiveIntelligence")),
        }
        for i in items
    ]
    return CommandResults(
        outputs_prefix=OUTPUT_PREFIX_RTI,
        outputs_key_field="eventId",
        outputs=items,
        readable_output=tableToMarkdown(
            "Real-Time Intelligence",
            rows,
            headers=["Event ID", "Updated At", "Intel Agents", "Predictive Intelligence", "Live Brief"],
            removeNull=True,
        ),
        raw_response=items,
    )


def tim_indicators_from_alerts(client: DataminrCTTIClient, alerts: list, params: dict) -> tuple[list[dict], list[str]]:
    """Turn the entities on a fetch cycle's alerts into TIM indicator dicts.

    Returns ``(indicators, failed_enrichment_types)``. Works from the raw alerts, so
    it is unaffected by the event-side context stripping and entity filtering.
    """
    keep_types = argToList(params.get("entity_types")) or list(SUPPORTED_ENTITY_TYPES)
    collected = collect_entities([alert for _, alert in alerts], keep_types)

    enriched: dict[tuple[str, str], dict] = {}
    failed_types: list[str] = []
    if collected:
        enriched, failed_types = enrich_entities(client, collected)

    indicators = build_indicators(
        collected,
        enriched,
        argToList(params.get("feedTags")),
        params.get("tlp_color"),
        params.get("integrationReliability") or DEFAULT_RELIABILITY,
        score=_reputation_score(True, params),
    )
    return indicators, failed_types


def fetch_indicators(
    client: DataminrCTTIClient,
    params: dict,
    last_run: dict | None = None,
) -> tuple[list[dict], list[str], dict]:
    """Returns ``(indicators, failed_enrichment_types, next_run)`` for one standalone pass."""
    alerts, next_run = fetch_alerts(client, last_run or {}, params)
    indicators, failed_types = tim_indicators_from_alerts(client, alerts, params)
    return indicators, failed_types, next_run


def create_tim_indicators(client: DataminrCTTIClient, alerts: list, params: dict) -> tuple[int, str | None]:
    """TIM step of a fetch cycle. Never raises: events are already sent and the cursor
    must still advance. Returns ``(indicators created, error or None)``; the caller saves
    the cursor and then fails the command on an error, so the instance shows it."""
    try:
        indicators, failed_types = tim_indicators_from_alerts(client, alerts, params)
        for indicator_batch in batch(indicators, batch_size=2000):
            demisto.createIndicators(indicator_batch)
        if failed_types:
            demisto.updateModuleHealth(ERRORS["ENRICH_FAILED"].format(", ".join(sorted(set(failed_types)))))
        return len(indicators), None
    except Exception as exc:
        demisto.error(traceback.format_exc())
        return 0, ERRORS["TIM_FAILED"].format(exc)


def run_fetch_events(client: DataminrCTTIClient, params: dict, last_run: dict) -> tuple[list[dict], dict, str | None]:
    """One full fetch-events cycle. Order matters: send events, then the TIM step,
    then the caller saves the cursor. A send failure raises (cursor not advanced,
    cycle retried). A TIM failure is returned: the caller saves the cursor first and
    then fails the command, so the error shows without re-sending events."""
    demisto.debug(f"[Fetch] Starting fetch, cursor={last_run.get('cursor')}, backfill_done={last_run.get('backfill_done')}")
    alerts, next_run = fetch_alerts(client, last_run, params)
    events = build_events(alerts, next_run, params)
    send_events_to_xsiam(events, vendor=VENDOR, product=PRODUCT)
    created, tim_error = 0, None
    if argToBoolean(params.get("create_tim_indicators", False)):
        created, tim_error = create_tim_indicators(client, alerts, params)
    demisto.info(f"Sent {len(events)} CTTI events to XSIAM; created {created} TIM indicators")
    return events, next_run, tim_error


def _entity_rows(entity_type: str, items: list[dict]) -> list[dict]:
    return [{"type": entity_type, "entity": i.get("entity"), "payload": i.get("payload")} for i in items]


def get_entity_command(client: DataminrCTTIClient, args: dict) -> CommandResults:
    entity_type = args.get("entity_type", "")
    items = _entity_rows(entity_type, client.bulk_entities(entity_type, [args.get("entity_id", "")]))
    return CommandResults(
        outputs_prefix=OUTPUT_PREFIX_ENTITY,
        outputs_key_field=["type", "entity"],
        outputs=items,
        readable_output=tableToMarkdown(
            f"Entity: {args['entity_id']}",
            [i["payload"] for i in items] or [{"Found": False}],
            removeNull=True,
        ),
        raw_response=items,
    )


def bulk_get_entities_command(client: DataminrCTTIClient, args: dict) -> CommandResults:
    entity_type = args.get("entity_type", "")
    ids = argToList(args.get("entity_ids"))
    if not ids or len(ids) > BULK_CHUNK_SIZE:
        raise ValueError(ERRORS["BAD_ENTITY_IDS"].format(BULK_CHUNK_SIZE))
    items = _entity_rows(entity_type, client.bulk_entities(entity_type, ids))
    return CommandResults(
        outputs_prefix=OUTPUT_PREFIX_ENTITY,
        outputs_key_field=["type", "entity"],
        outputs=items,
        readable_output=tableToMarkdown(
            f"Entities ({len(items)} of {len(ids)} found)",
            [{"Entity": i["entity"], "Type": entity_type} for i in items],
            headers=["Entity", "Type"],
            removeNull=True,
        ),
        raw_response=items,
    )


def get_indicators_command(client: DataminrCTTIClient, args: dict, params: dict) -> list[CommandResults]:
    limit = arg_to_number(args.get("limit"))
    limit = 10 if limit is None else limit
    if limit <= 0:
        raise ValueError(ERRORS["BAD_LIMIT_ARG"].format(args.get("limit")))

    # A preview, one fetch cycle per call like dataminrctti-get-events: nothing is saved.
    indicators, _, next_run = fetch_indicators(client, {**params, "max_fetch": limit}, last_run=decode_cursor(args.get("cursor")))
    return [
        CommandResults(
            readable_output=tableToMarkdown(
                "Indicators",
                [{"Value": i["value"], "Type": i["type"]} for i in indicators],
                headers=["Value", "Type"],
                removeNull=True,
            ),
            raw_response=indicators,
        ),
        cursor_result(OUTPUT_PREFIX_INDICATORS_CURSOR, next_run),
    ]


def _lookup_hr(title: str, value: str, found: bool, fields: dict) -> str:
    """Reputation table: the indicator's plain fields. Table-valued fields (CVSS table,
    publications, products) and the TLP setting stay in context only."""
    shown = {
        k: v
        for k, v in fields.items()
        if k != "trafficlightprotocol" and not (isinstance(v, list) and v and isinstance(v[0], dict))
    }
    return tableToMarkdown(
        title, [{"Value": value, "Found": found, **shown}], headers=["Value", "Found", *shown], removeNull=True
    )


# The indicator fields each lookup command documents as context outputs. The rest of
# build_indicator_fields (TLP, cvssscore, cvsstable, ...) only feeds the TIM indicator.
CONTEXT_FIELDS = {
    "ipAddress": ("asn", "asowner", "geocountry", "region", "port"),
    "url": ("creationdate", "expirationdate", "registrarname", "nameservers", "sslcertificateissuedto"),
    "hashValue": (),
    "vulnerability": ("cvss", "cvssvector", "cvssversion", "description", "published", "vulnerableproducts", "publications"),
    "malware": ("description", "aliases"),
    "threatActor": ("description", "aliases"),
}


def _lookup_outputs(entity_type: str, value: str, found: bool, fields: dict) -> dict:
    """Context outputs: the documented keys only."""
    return {"value": value, "found": found, **{k: fields[k] for k in CONTEXT_FIELDS[entity_type] if k in fields}}


def ip_command(client: DataminrCTTIClient, values: list[str], params: dict, reliability: str) -> list[CommandResults]:
    by_value = _bulk_lookup(client, "ipAddress", values)
    results = []
    for value in values:
        payload = by_value.get(value.lower())
        found = payload is not None
        fields = build_indicator_fields("ipAddress", payload or {}, params.get("tlp_color"))
        dbot = Common.DBotScore(
            indicator=value,
            indicator_type=DBotScoreType.IP,
            integration_name=VENDOR_NAME,
            score=_reputation_score(found, params),
            reliability=reliability,
        )
        indicator = Common.IP(ip=value, dbot_score=dbot, asn=fields.get("asn"), geo_country=fields.get("geocountry"))
        results.append(
            CommandResults(
                readable_output=_lookup_hr("IP Address", value, found, fields),
                outputs_prefix=CUSTOM_OUTPUT_PREFIX.format("IP"),
                outputs_key_field="value",
                outputs=_lookup_outputs("ipAddress", value, found, fields),
                indicator=indicator,
                raw_response=payload,
            )
        )
    return results


def url_command(client: DataminrCTTIClient, values: list[str], params: dict, reliability: str) -> list[CommandResults]:
    by_value = _bulk_lookup(client, "url", values)
    results = []
    for value in values:
        payload = by_value.get(value.lower())
        found = payload is not None
        fields = build_indicator_fields("url", payload or {}, params.get("tlp_color"))
        dbot = Common.DBotScore(
            indicator=value,
            indicator_type=DBotScoreType.URL,
            integration_name=VENDOR_NAME,
            score=_reputation_score(found, params),
            reliability=reliability,
        )
        indicator = Common.URL(url=value, dbot_score=dbot)
        results.append(
            CommandResults(
                readable_output=_lookup_hr("URL", value, found, fields),
                outputs_prefix=CUSTOM_OUTPUT_PREFIX.format("URL"),
                outputs_key_field="value",
                outputs=_lookup_outputs("url", value, found, fields),
                indicator=indicator,
                raw_response=payload,
            )
        )
    return results


def file_command(client: DataminrCTTIClient, values: list[str], params: dict, reliability: str) -> list[CommandResults]:
    by_value = _bulk_lookup(client, "hashValue", values)
    results = []
    for value in values:
        payload = by_value.get(value.lower())
        found = payload is not None
        dbot = Common.DBotScore(
            indicator=value,
            indicator_type=DBotScoreType.FILE,
            integration_name=VENDOR_NAME,
            score=_reputation_score(found, params),
            reliability=reliability,
        )
        # A manual !file call carries no hashType -- infer the algorithm from length.
        indicator = Common.File(dbot_score=dbot, **{_hash_field_for(value): value})
        results.append(
            CommandResults(
                readable_output=_lookup_hr("File", value, found, {}),
                outputs_prefix=CUSTOM_OUTPUT_PREFIX.format("File"),
                outputs_key_field="value",
                outputs=_lookup_outputs("hashValue", value, found, {}),
                indicator=indicator,
                raw_response=payload,
            )
        )
    return results


def cve_command(client: DataminrCTTIClient, values: list[str], params: dict, reliability: str) -> list[CommandResults]:
    """``Common.CVE`` needs ``modified`` even when CTTI has nothing for it. The CVE id is
    uppercased, so ``cve-2020-1`` and ``CVE-2020-1`` give the same indicator."""
    by_value = _bulk_lookup(client, "vulnerability", values)
    results = []
    for raw_value in values:
        value = raw_value.upper()
        payload = by_value.get(value.lower())
        found = payload is not None
        fields = build_indicator_fields("vulnerability", payload or {}, params.get("tlp_color"))
        dbot = Common.DBotScore(
            indicator=value,
            indicator_type=DBotScoreType.CVE,
            integration_name=VENDOR_NAME,
            score=_cvss_score(payload or {}, _reputation_score(found, params)) if found else Common.DBotScore.NONE,
            reliability=reliability,
        )
        indicator = Common.CVE(
            id=value,
            cvss=fields.get("cvss"),
            published=fields.get("published"),
            modified=None,
            description=fields.get("description"),
            dbot_score=dbot,
            cvss_version=fields.get("cvssversion"),
            cvss_vector=fields.get("cvssvector"),
            cvss_table=fields.get("cvsstable"),
            # Common.CVE.to_context needs SDK objects here; the TIM fields are plain dicts.
            publications=[
                Common.Publications(source=pub["source"], title=pub["title"], link=pub["link"])
                for pub in fields.get("publications") or []
            ],
            vulnerable_products=[Common.CPE(product["CPE"]) for product in fields.get("vulnerableproducts") or []],
        )
        results.append(
            CommandResults(
                readable_output=_lookup_hr("Vulnerability", value, found, fields),
                outputs_prefix=CUSTOM_OUTPUT_PREFIX.format("CVE"),
                outputs_key_field="value",
                outputs=_lookup_outputs("vulnerability", value, found, fields),
                indicator=indicator,
                raw_response=payload,
            )
        )
    return results


def _entity_lookup_command(
    client: DataminrCTTIClient,
    values: list[str],
    params: dict,
    reliability: str,
    entity_type: str,
    indicator_type: str,
    prefix: str,
    title: str,
) -> list[CommandResults]:
    """Shared body of ``dataminrctti-malware-enrich`` and ``dataminrctti-threat-actor-enrich``.

    One ``/entity/bulk`` call for the whole list. There is no ``Common.Malware`` or
    ``Common.ThreatActor``, so the result is a ``Common.CustomIndicator`` of the
    CommonTypes indicator type with a ``DBotScoreType.CUSTOM`` score. That score only
    lands on an indicator that already exists, so found entities are also written with
    ``createIndicators`` when Create TIM Indicators is on (as in fetch); otherwise nothing
    is written to TIM.

    The input is CTTI's entity id, a slug of the name ("blackcat" for "BlackCat"). The
    indicator value is the display name, as in TIM creation.
    """
    by_value = _bulk_lookup(client, entity_type, values)
    found_entities = {(entity_type, v): by_value[v.lower()] for v in values if v.lower() in by_value}
    if found_entities and argToBoolean(params.get("create_tim_indicators", False)):
        tim = build_indicators(
            {key: {"id": key[1]} for key in found_entities},
            found_entities,
            argToList(params.get("feedTags")),
            params.get("tlp_color"),
            params.get("integrationReliability") or DEFAULT_RELIABILITY,
            score=_reputation_score(True, params),
        )
        demisto.createIndicators(tim)
    results = []
    for value in values:
        payload = by_value.get(value.lower())
        found = payload is not None
        name = (payload or {}).get("name") or value
        fields = build_indicator_fields(entity_type, payload or {}, params.get("tlp_color"))
        dbot = Common.DBotScore(
            indicator=name,
            indicator_type=DBotScoreType.CUSTOM,
            integration_name=VENDOR_NAME,
            score=_reputation_score(found, params),
            reliability=reliability,
        )
        indicator = Common.CustomIndicator(
            indicator_type=indicator_type,
            value=name,
            dbot_score=dbot,
            data={"value": name, **fields},
            context_prefix=f"DataminrCTTI{prefix}Indicator",
        )
        results.append(
            CommandResults(
                readable_output=_lookup_hr(title, name, found, fields),
                outputs_prefix=CUSTOM_OUTPUT_PREFIX.format(prefix),
                outputs_key_field="value",
                outputs=_lookup_outputs(entity_type, name, found, fields),
                indicator=indicator,
                raw_response=payload,
            )
        )
    return results


def malware_command(client: DataminrCTTIClient, values: list[str], params: dict, reliability: str) -> list[CommandResults]:
    return _entity_lookup_command(client, values, params, reliability, "malware", FeedIndicatorType.Malware, "Malware", "Malware")


def threat_actor_command(client: DataminrCTTIClient, values: list[str], params: dict, reliability: str) -> list[CommandResults]:
    return _entity_lookup_command(
        client, values, params, reliability, "threatActor", "Threat Actor", "ThreatActor", "Threat Actor"
    )


""" MAIN """


def main() -> None:  # pragma: no cover
    params = trim_spaces_from_args(demisto.params())
    remove_nulls_from_dictionary(params)
    command = demisto.command()

    base_url = params.get("url", "")
    api_key = (params.get("credentials") or {}).get("password", "")
    verify = not argToBoolean(params.get("insecure", False))
    proxy = argToBoolean(params.get("proxy", False))

    demisto.debug(f"The command being called is {command}.")

    # Commands that take only (client, args).
    demisto_commands: dict[str, Callable] = {
        "dataminrctti-saved-searches-get": lambda client, args: list_saved_searches_command(client),
        "dataminrctti-alerts-get": search_alerts_command,
        "dataminrctti-match-reasons-get": get_match_reasons_command,
        "dataminrctti-real-time-intelligence-get": get_real_time_intelligence_command,
        "dataminrctti-entity-get": get_entity_command,
        "dataminrctti-entity-bulk-get": bulk_get_entities_command,
    }
    # Indicator commands: (handler, argument name).
    indicator_commands: dict[str, tuple[Callable, str]] = {
        "ip": (ip_command, "ip"),
        "url": (url_command, "url"),
        "file": (file_command, "file"),
        "cve": (cve_command, "cve"),
        "dataminrctti-malware-enrich": (malware_command, "malware"),
        "dataminrctti-threat-actor-enrich": (threat_actor_command, "threat_actor"),
    }

    try:
        client = DataminrCTTIClient(base_url=base_url, api_key=api_key, verify=verify, proxy=proxy)
        reliability = DBotScoreReliability.get_dbot_score_reliability_from_str(
            params.get("integrationReliability") or DEFAULT_RELIABILITY
        )
        args = trim_spaces_from_args(demisto.args())
        remove_nulls_from_dictionary(args)
        args = fill_args_from_issue(command, args)

        if command == "test-module":
            return_results(test_module(client, params))
        elif command == "fetch-events":
            _, next_run, tim_error = run_fetch_events(client, params, demisto.getLastRun() or {})
            demisto.setLastRun(next_run)
            if tim_error:
                raise DemistoException(tim_error)  # after the save: events are not re-sent
        elif command == "dataminrctti-get-events":
            results = get_events_command(client, args, params)
            return_results(results)
            if argToBoolean(args.get("should_push_events", False)):
                send_events_to_xsiam(results[0].raw_response, vendor=VENDOR, product=PRODUCT)
        elif command == "dataminrctti-indicators-get":
            return_results(get_indicators_command(client, args, params))
        elif command in demisto_commands:
            return_results(demisto_commands[command](client, args))
        elif command in indicator_commands:
            handler, arg_name = indicator_commands[command]
            return_results(handler(client, argToList(args.get(arg_name)), params, reliability))
        else:
            raise NotImplementedError(f"The command {command} is not implemented.")

    except Exception as e:
        demisto.error(traceback.format_exc())
        return_error(f"Failed to execute {command} command.\nError: \n{str(e)}", error=e)


if __name__ in ("__main__", "__builtin__", "builtins"):  # pragma: no cover
    main()
