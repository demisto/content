"""Pre-processing script of the Group-IB ASM pack.

It writes an incoming record onto the open incidents of the same record and company, closes them when the record
carries a close reason, and tells XSOAR whether to create the incoming incident. A pre-processing script reads no
instance parameter, so the integration stamps the settings it needs on the record. A pre-processing rule runs before
the incident is created (Palo Alto, *Pre-process rules*), so on an incident that already exists the script was run
some other way, and it changes nothing.
"""

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime, UTC
from enum import StrEnum
from itertools import islice
from traceback import format_exc
from typing import Any, Self

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401


# Only the fields Group-IB ASM owns are copied onto a duplicate; owner, status, phase, due date and close
# notes stay the analyst's. `id` stays out: as a kwarg it would point `setIncident` at the incoming incident.
_ASM_FIELD_PREFIX = "gibasm"
_PROPAGATED_TOP_LEVEL_KEYS: frozenset[str] = frozenset({"name", "severity", "occurred", "details"})
# The Cortex fields the mapper fills from the record. `remediationsla` is not one: copying it would reset the timer.
_PROPAGATED_NATIVE_FIELDS: frozenset[str] = frozenset(
    {
        "externallink",
        "externalcategoryname",
        "subcategory",
        "assetname",
        "domainname",
        "deviceexternalips",
        "asn",
        "registrationemail",
        "affectedhosts",
        "mitretechniqueid",
        "mitretechniquename",
        "cveid",
        "vulnerableproduct",
        "alerttags",
        "externalstatus",
        "externalseverity",
        "externalsystemid",
    }
)

# The statuses the playbooks and analysts write. A record that comes back in one of them echoes that decision,
# so with its incident closed it opens no new one.
_DECISION_STATUSES: frozenset[str] = frozenset(
    {"under review", "solved", "manually solved", "ignored", "false positive", "confirmed", "false"}
)

# The most results one call reads in each search, and the page size of both searches.
MAX_INCIDENTS: int = 1000
PAGE_SIZE: int = 200

# For a record without the instance's stamp. A write of unchanged fields costs an audit entry per duplicate.
_SKIP_UNCHANGED_DEFAULT: bool = True
_SKIP_UNCHANGED_ARGUMENT = "skip_unchanged_updates"

NOT_RUN_BY_A_RULE = (
    "GIBASMIncidentUpdate works only as the script of a pre-processing rule, on an incident that is not created yet. "
    "Incident {incident_id} already exists, so the script changed nothing."
)


class AsmField(StrEnum):
    """The pack's incident fields the script reads, by cliName."""

    RECORD_ID = "gibasmid"
    COMPANY_ID = "gibasmcompanyid"
    STATUS = "gibasmstatus"
    # Stamped by the integration on each record.
    CLOSE_REASON = "gibasmclosereason"
    SKIP_UNCHANGED = "gibasmskipunchangedupdates"
    SOURCE_UNCHANGED = "gibasmsourceunchanged"
    OUTSIDE_FILTERS = "gibasmoutsidefilters"


class CloseReason(StrEnum):
    """The close reasons the integration stamps; any other value asks for no close."""

    RESOLVED = "Resolved"
    FALSE_POSITIVE = "False Positive"
    OTHER = "Other"

    @classmethod
    def from_field(cls, value: Any) -> Self | None:
        text = _normalize(value)
        return next((reason for reason in cls if reason.value == text), None)


class IncidentContextError(DemistoException):
    """The pre-processing context carried no incident object to work on."""


def _normalize(value: Any) -> str | None:
    """`value` as stripped text, or None when that is empty."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


@dataclass(frozen=True)
class IncomingRecord:
    """The ASM record an incoming incident carries, with the instance's stamps."""

    record_id: str
    company_id: str | None
    asm_status: str | None
    close_reason: CloseReason | None
    stamped_skip_unchanged: bool | None
    # Fetched again although its data in ASM did not change; false without the stamp.
    source_unchanged: bool
    # Read by a widened re-walk although the instance's filters leave it out; false without the stamp.
    outside_filters: bool
    update_fields: Mapping[str, Any]

    @classmethod
    def from_incident(cls, incident: dict[str, Any]) -> Self | None:
        """None for an incident that names no ASM record."""
        record_id = cls.find_record_id(incident)
        if record_id is None:
            return None
        return cls(
            record_id=record_id,
            company_id=_normalize(dict_safe_get(incident, ["CustomFields", AsmField.COMPANY_ID])),
            asm_status=_normalize(dict_safe_get(incident, ["CustomFields", AsmField.STATUS])),
            close_reason=CloseReason.from_field(dict_safe_get(incident, ["CustomFields", AsmField.CLOSE_REASON])),
            stamped_skip_unchanged=cls._stamped_boolean(dict_safe_get(incident, ["CustomFields", AsmField.SKIP_UNCHANGED])),
            source_unchanged=cls._stamped_boolean(dict_safe_get(incident, ["CustomFields", AsmField.SOURCE_UNCHANGED])) is True,
            outside_filters=cls._stamped_boolean(dict_safe_get(incident, ["CustomFields", AsmField.OUTSIDE_FILTERS])) is True,
            update_fields=cls._owned_fields(incident),
        )

    @classmethod
    def find_record_id(cls, incident: dict[str, Any]) -> str | None:
        """The first non-blank ASM identifier among the places an incident can carry it."""
        return next((text for text in map(_normalize, cls._record_id_candidates(incident)) if text), None)

    @property
    def records_a_decision(self) -> bool:
        return self.asm_status is not None and self.asm_status.lower() in _DECISION_STATUSES

    @property
    def refreshes_a_closed_incident(self) -> bool:
        """Whether the record is no new finding, so that without an open incident it refreshes the newest closed one."""
        return self.records_a_decision or self.source_unchanged or self.outside_filters

    @property
    def arrival(self) -> str:
        if self.records_a_decision:
            return f"arrived as '{self.asm_status}'"
        return "arrived unchanged in ASM" if self.source_unchanged else "arrived outside the integration instance's filters"

    @property
    def status_phrase(self) -> str:
        return f"as '{self.asm_status}'" if self.asm_status else "in a status the integration instance closes on"

    @property
    def close_note(self) -> str:
        # No record ID: a 32-character hex string in a close note is extracted as an MD5 indicator.
        return f"Group-IB ASM reports the record {self.status_phrase}, so the incident was closed automatically."

    def skips_unchanged(self, arguments: Mapping[str, Any]) -> bool:
        """Whether a duplicate that already matches is left untouched: the stamp decides, the argument only without one.

        An argument that is no boolean keeps the default, so it cannot fail the rule.
        """
        if self.stamped_skip_unchanged is not None:
            return self.stamped_skip_unchanged
        argument = arguments.get(_SKIP_UNCHANGED_ARGUMENT, _SKIP_UNCHANGED_DEFAULT)
        try:
            return argToBoolean(argument)
        except ValueError:
            demisto.debug(
                f"[GIB-ASM-dedup] {_SKIP_UNCHANGED_ARGUMENT}={argument!r} is not a boolean; "
                f"the default ({_SKIP_UNCHANGED_DEFAULT}) applies"
            )
            return _SKIP_UNCHANGED_DEFAULT

    @staticmethod
    def _record_id_candidates(incident: dict[str, Any]) -> Iterator[Any]:
        yield dict_safe_get(incident, ["CustomFields", AsmField.RECORD_ID])
        yield incident.get(AsmField.RECORD_ID)

        raw_json = incident.get("rawJSON")
        if isinstance(raw_json, str) and raw_json:
            try:
                parsed = json.loads(raw_json)
            except ValueError:
                demisto.debug("[GIB-ASM-dedup] rawJSON is not valid JSON; skipping that source")
            else:
                if isinstance(parsed, dict):
                    yield parsed.get("id")

        yield incident.get("dbotMirrorId")

    @staticmethod
    def _stamped_boolean(value: Any) -> bool | None:
        stamped = _normalize(value)
        if stamped is not None and stamped.lower() in ("true", "false"):
            return stamped.lower() == "true"
        return None

    @staticmethod
    def _owned_fields(incident: dict[str, Any]) -> dict[str, Any]:
        """The fields that may overwrite a duplicate, flattened into the kwargs `setIncident` takes."""
        updates: dict[str, Any] = {}
        for key, value in (incident.get("CustomFields") or {}).items():
            if value is None:
                continue
            if key.startswith(_ASM_FIELD_PREFIX) or key in _PROPAGATED_NATIVE_FIELDS:
                updates[key] = value
        for key in _PROPAGATED_TOP_LEVEL_KEYS:
            value = incident.get(key)
            if value is not None:
                updates[key] = value
        return updates


@dataclass(frozen=True)
class ExistingIncident:
    """An incident `getIncidents` returned."""

    incident_id: str
    search_result: Mapping[str, Any]

    @classmethod
    def from_search_result(cls, result: Mapping[str, Any]) -> Self | None:
        incident_id = _normalize(result.get("id"))
        return cls(incident_id, result) if incident_id else None

    def belongs_to(self, company_id: str | None) -> bool:
        """Whether the incident is the company's; every incident is when the record names no company."""
        if company_id is None:
            return True
        return _normalize((self.search_result.get("CustomFields") or {}).get(AsmField.COMPANY_ID)) == company_id

    def held_values(self) -> dict[str, Any]:
        values = dict(self.search_result.get("CustomFields") or {})
        for key in _PROPAGATED_TOP_LEVEL_KEYS:
            if key in self.search_result:
                values[key] = self.search_result[key]
        return values


class FieldComparator:
    """Tells a changed field from the same value in the shape `getIncidents` returns it in.

    A timestamp comes back with another offset, a number as text, a multi-select reordered.
    """

    def changed_fields(self, incident: ExistingIncident, updates: Mapping[str, Any]) -> dict[str, Any]:
        """The `updates` that differ from what the incident holds; a field it does not hold counts as changed."""
        current = incident.held_values()
        return {key: value for key, value in updates.items() if key not in current or not self.values_match(current[key], value)}

    def values_match(self, stored: Any, incoming: Any) -> bool:
        """Whether two field values carry the same content.

        Two strings match when equal after stripping or when they name the same instant, never as numbers:
        `1.20` and `1.2` are different software versions.
        """
        if isinstance(stored, list) != isinstance(incoming, list):
            # A multi-select: the mapper writes a comma-joined string, `getIncidents` returns a list.
            stored_options, incoming_options = self._selection(stored), self._selection(incoming)
            return stored_options is not None and stored_options == incoming_options
        if isinstance(stored, list | dict) or isinstance(incoming, list | dict):
            return self._collection_key(stored) == self._collection_key(incoming)
        if stored is None or incoming is None:
            return stored is incoming
        if isinstance(stored, bool) or isinstance(incoming, bool):
            return str(stored).strip().lower() == str(incoming).strip().lower()

        if isinstance(stored, str) and isinstance(incoming, str):
            left, right = stored.strip(), incoming.strip()
            if left == right:
                return True
            left_instant, right_instant = self._as_utc_timestamp(left), self._as_utc_timestamp(right)
            return left_instant is not None and left_instant == right_instant

        # XSOAR may store a number as text.
        stored_number, incoming_number = self._numeric(stored), self._numeric(incoming)
        if stored_number is not None and incoming_number is not None:
            return stored_number == incoming_number
        return str(stored).strip() == str(incoming).strip()

    @classmethod
    def _collection_key(cls, value: Any) -> Any:
        """An order-insensitive key for a list or grid field; a grid row without a value is no row.

        A grid that was never filled can be stored as one empty row, which matches an empty grid.
        """
        if isinstance(value, list):
            rows = (item for item in value if not (isinstance(item, dict) and not cls._carries_a_value(item)))
            return sorted(json.dumps(cls._collection_key(item), sort_keys=True, default=str) for item in rows)
        if isinstance(value, dict):
            return {key: cls._collection_key(item) for key, item in value.items()}
        return value

    @staticmethod
    def _carries_a_value(row: Mapping[str, Any]) -> bool:
        return any(item not in (None, "") and str(item).strip() for item in row.values())

    @staticmethod
    def _selection(value: Any) -> list[str] | None:
        """The values of a multi-select, sorted; None for a value no multi-select holds. An empty string is no value."""
        if isinstance(value, list):
            if any(isinstance(item, list | dict) for item in value):
                return None
            parts = [str(item) for item in value]
        elif value is None or isinstance(value, dict):
            return None
        else:
            parts = str(value).split(",")
        return sorted(text for text in (part.strip() for part in parts) if text)

    @staticmethod
    def _as_utc_timestamp(text: str) -> float | None:
        """`text` as a UTC epoch when it is an ISO 8601 instant; `arg_to_datetime` would read dates into any text."""
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        # XSOAR stores incident dates in UTC.
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.timestamp()

    @staticmethod
    def _numeric(value: Any) -> float | None:
        if isinstance(value, int | float):
            return float(value)
        try:
            return float(str(value).strip())
        except ValueError:
            return None


class IncidentStore:
    """The incident commands the script runs: `getIncidents`, `setIncident` and `closeInvestigation`.

    A failed command is logged, not raised, so one duplicate's failure does not stop the others.
    """

    def __init__(self, max_incidents: int = MAX_INCIDENTS, page_size: int = PAGE_SIZE) -> None:
        self._max_incidents = max_incidents
        self._page_size = page_size

    def open_duplicates(self, record_id: str, company_id: str | None = None) -> Iterator[ExistingIncident]:
        """The open incidents of a record and company, newest first, from at most `max_incidents` results."""
        results = self._results(self._query(record_id, "-status:Closed"), self._page_size)
        for seen, result in enumerate(results):
            if seen == self._max_incidents:
                demisto.debug(
                    f"[GIB-ASM-dedup] reached max_incidents={self._max_incidents} for gibasmid={record_id}; "
                    "remaining duplicates skipped"
                )
                return
            incident = ExistingIncident.from_search_result(result)
            if incident is not None and incident.belongs_to(company_id):
                yield incident

    def newest_closed(self, record_id: str, company_id: str | None = None) -> ExistingIncident | None:
        """The newest closed incident of a record and company, from at most `max_incidents` results."""
        results = islice(self._results(self._query(record_id, "status:Closed"), self._page_size), self._max_incidents)
        incidents = map(ExistingIncident.from_search_result, results)
        return next((incident for incident in incidents if incident is not None and incident.belongs_to(company_id)), None)

    def holds(self, incident_id: str) -> bool:
        """Whether an incident with this ID exists. A search that cannot tell raises, so nothing is written on a guess."""
        res = demisto.executeCommand("getIncidents", {"id": incident_id, "size": 1})
        failed = bool(res) and is_error(res)
        contents = res[0].get("Contents") if res and not failed and isinstance(res[0], dict) else None
        if not isinstance(contents, dict):
            reason = get_error(res) if failed else "no result object"
            raise DemistoException(f"getIncidents could not tell whether incident {incident_id} exists: {reason}")
        return any(isinstance(row, dict) and _normalize(row.get("id")) == incident_id for row in contents.get("data") or [])

    def update(self, incident_id: str, fields: Mapping[str, Any]) -> bool:
        return self._run("setIncident", {"id": incident_id, **fields})

    def close(self, incident_id: str, reason: CloseReason, notes: str) -> bool:
        return self._run("closeInvestigation", {"id": incident_id, "closeReason": reason.value, "closeNotes": notes})

    def _run(self, command: str, arguments: dict[str, Any]) -> bool:
        res = demisto.executeCommand(command, arguments)
        if is_error(res):
            demisto.error(f"[GIB-ASM-dedup] {command} failed for {arguments['id']}: {get_error(res)}")
            return False
        return True

    def _results(self, query: str, page_size: int) -> Iterator[dict[str, Any]]:
        for page in range(self._max_incidents // page_size + 1):
            data = self._search_page(query, page, page_size)
            yield from data
            if len(data) < page_size:
                return

    def _search_page(self, query: str, page: int, page_size: int) -> list[dict[str, Any]]:
        res = demisto.executeCommand("getIncidents", {"query": query, "sort": "created.desc", "size": page_size, "page": page})
        if not res or is_error(res):
            demisto.error(f"[GIB-ASM-dedup] getIncidents error or empty on page={page}: {res!r}")
            return []
        contents = res[0].get("Contents") if isinstance(res[0], dict) else None
        if not isinstance(contents, dict):
            demisto.debug(f"[GIB-ASM-dedup] getIncidents answered page={page} without a result object; taken as no data")
            return []
        return contents.get("data") or []

    @classmethod
    def _query(cls, record_id: str, status_clause: str) -> str:
        """A search on `gibasmid`, the one searchable field of the pack."""
        return f'{AsmField.RECORD_ID}:"{cls._escape_lucene_phrase(record_id)}" and {status_clause}'

    @staticmethod
    def _escape_lucene_phrase(value: str) -> str:
        text = value.replace("\x00", "")
        text = text.replace("\r", " ").replace("\n", " ")
        return text.replace("\\", "\\\\").replace('"', '\\"')


@dataclass
class DuplicateTally:
    """What one pass over a record's open duplicates did."""

    considered: int = 0
    updated: int = 0
    unchanged: int = 0
    closed: int = 0

    def describe(self) -> str:
        return (
            f"updated {self.updated}/{self.considered} existing duplicates "
            f"({self.unchanged} already up to date), closed {self.closed}"
        )


@dataclass(frozen=True)
class Verdict:
    """The answer to the rule: `keep` lets XSOAR create the incoming incident."""

    keep: bool
    reason: str | None = None


class IncomingRecordHandler:
    """Updates the incidents of an incoming record and decides whether XSOAR creates a new one."""

    def __init__(self, store: IncidentStore, comparator: FieldComparator, arguments: Mapping[str, Any]) -> None:
        self._store = store
        self._comparator = comparator
        self._arguments = arguments

    def evaluate(self, incident: dict[str, Any]) -> Verdict:
        """An incident that names no ASM record is kept untouched."""
        record = IncomingRecord.from_incident(incident)
        demisto.debug(f"[GIB-ASM-dedup] gibasmid={record.record_id if record else None}")
        if record is None:
            return Verdict(keep=True)

        tally = self._update_open_duplicates(record)
        if tally.considered:
            verdict = Verdict(keep=False, reason=tally.describe())
        else:
            verdict = self._verdict_without_open_incident(record)
        if verdict.reason:
            demisto.debug(f"[GIB-ASM-dedup] {verdict.reason}")
        return verdict

    def _update_open_duplicates(self, record: IncomingRecord) -> DuplicateTally:
        skip_unchanged = record.skips_unchanged(self._arguments)
        close_reason = record.close_reason
        tally = DuplicateTally()
        to_close: list[str] = []
        for duplicate in self._store.open_duplicates(record.record_id, record.company_id):
            tally.considered += 1
            fields = self._comparator.changed_fields(duplicate, record.update_fields) if skip_unchanged else record.update_fields
            if not fields:
                tally.unchanged += 1
            elif self._store.update(duplicate.incident_id, fields):
                tally.updated += 1
            if close_reason is not None:
                to_close.append(duplicate.incident_id)
        # Closed after the search: a closed incident would drop out of the open search and shift its pages.
        if close_reason is not None:
            tally.closed = sum(self._store.close(incident_id, close_reason, record.close_note) for incident_id in to_close)
        return tally

    def _verdict_without_open_incident(self, record: IncomingRecord) -> Verdict:
        # A finding that comes back changed after a close opens a new incident.
        if record.refreshes_a_closed_incident and self._refresh_closed_incident(record):
            return Verdict(
                keep=False,
                reason=f"gibasmid={record.record_id} {record.arrival} and its incident is closed; dropped",
            )
        # A record in a closing status with no incident opens none.
        if record.close_reason is not None:
            return Verdict(
                keep=False,
                reason=(
                    f"gibasmid={record.record_id} arrived {record.status_phrase}, which closes an incident, "
                    "and has none; dropped"
                ),
            )
        # Nor does a record the instance's filters leave out.
        if record.outside_filters:
            return Verdict(keep=False, reason=f"gibasmid={record.record_id} {record.arrival} and has no incident; dropped")
        demisto.info(
            f"[GIB-ASM-dedup] gibasmid={record.record_id} has no incident the script can read; a new incident is created. "
            "An incident that carries roles is read only when the script's Run as role may read it."
        )
        return Verdict(keep=True)

    def _refresh_closed_incident(self, record: IncomingRecord) -> bool:
        """Write the record onto its newest closed incident, which stays closed; whether there is one."""
        closed = self._store.newest_closed(record.record_id, record.company_id)
        if closed is None:
            return False
        if record.update_fields:
            self._store.update(closed.incident_id, record.update_fields)
        return True


def main() -> None:
    try:
        incident = demisto.incident()
        if not isinstance(incident, dict):
            raise IncidentContextError(f"The pre-processing context carried no incident object; got {type(incident).__name__}.")
        store = IncidentStore()
        incident_id = _normalize(incident.get("id"))
        if incident_id is not None and store.holds(incident_id):
            demisto.info(f"[GIB-ASM-dedup] incident {incident_id} already exists, so no rule ran the script; nothing is changed")
            return_results(NOT_RUN_BY_A_RULE.format(incident_id=incident_id))
            return
        handler = IncomingRecordHandler(store, FieldComparator(), demisto.args() or {})
        return_results(handler.evaluate(incident).keep)
    except Exception as exc:  # noqa: BLE001 - a failure of the rule must not cost the incoming incident
        demisto.error(f"[GIB-ASM-dedup] failed, the incoming incident is kept: {exc}\n{format_exc()}")
        return_results(True)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
