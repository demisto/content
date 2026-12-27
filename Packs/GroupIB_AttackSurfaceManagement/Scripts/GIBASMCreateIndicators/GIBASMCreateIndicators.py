"""Creates the indicators of a Group-IB ASM incident from its GIB ASM Indicator Data field.

Each entry becomes an indicator through `createNewIndicator`, linked to the incident, so the indicators exist whether
or not the server extracts the incident's fields. The server saves a relationship only between two indicators and only
from a script's own entry, so the far side of each relationship is created first and the relationships go out in an
entry of their own.
"""

import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from traceback import format_exc
from typing import Any, ClassVar

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

OUTPUT_PREFIX = "GIBASM.Indicator"
DATA_FIELD = "gibasmindicatordata"
DATA_ARGUMENT = "indicator_data"


class IndicatorDataError(DemistoException):
    """The indicator data is not a JSON list."""


class NothingCreated(DemistoException):
    """Every entry failed; the message names each one and why."""


@dataclass(frozen=True)
class Relationship:
    """A relationship from an indicator to the host or the domain its record names."""

    name: str
    entity_b: str
    entity_b_type: str

    @classmethod
    def from_entry(cls, raw: Any) -> "Relationship | None":
        """None for an entry that does not name all three parts."""
        if not isinstance(raw, dict):
            return None
        parts = [str(raw.get(key) or "").strip() for key in ("name", "entity_b", "entity_b_type")]
        return cls(*parts) if all(parts) else None

    def entity(self, indicator: "IndicatorSpec") -> EntityRelationship:
        return EntityRelationship(
            name=self.name,
            entity_a=indicator.value,
            entity_a_type=indicator.type,
            entity_b=self.entity_b,
            entity_b_type=self.entity_b_type,
            brand=indicator.source,
            fields=assign_params(firstSeenBySource=indicator.first_seen, lastSeenBySource=indicator.last_seen),
        )


@dataclass(frozen=True)
class IndicatorSpec:
    """One indicator as the integration describes it, under the argument names of `createNewIndicator`."""

    value: str
    type: str
    source: str = ""
    reputation: str = ""
    tags: tuple[str, ...] = ()
    description: str = ""
    fields: Mapping[str, Any] | None = None
    first_seen: str | None = None
    last_seen: str | None = None
    relationships: tuple[Relationship, ...] = ()
    # Why the entry's relationships could not be read; reported in the indicator's outcome.
    relationships_error: str = ""

    @classmethod
    def from_entry(cls, raw: Any) -> "IndicatorSpec | None":
        """None for an entry that names no value and type."""
        if not isinstance(raw, dict):
            return None
        value, kind = (str(raw.get(key) or "").strip() for key in ("value", "type"))
        if not value or not kind:
            return None
        fields = raw.get("fields")
        relationships, relationships_error = cls._relationships(raw.get("relationships"))
        return cls(
            value=value,
            type=kind,
            source=str(raw.get("source") or ""),
            reputation=str(raw.get("reputation") or ""),
            tags=tuple(str(tag) for tag in argToList(raw.get("tags")) if tag),
            description=str(raw.get("description") or ""),
            fields=fields if isinstance(fields, dict) else {},
            first_seen=raw.get("firstseenbysource") or None,
            last_seen=raw.get("lastseenbysource") or None,
            relationships=relationships,
            relationships_error=relationships_error,
        )

    @staticmethod
    def _relationships(raw: Any) -> tuple[tuple[Relationship, ...], str]:
        """The relationships an entry lists, and why none could be read."""
        if not raw:
            return (), ""
        if not isinstance(raw, list):
            return (), "The entry's relationships are not a list, so none was sent."
        return tuple(relationship for relationship in map(Relationship.from_entry, raw) if relationship is not None), ""

    def arguments(self, incident_id: str) -> dict[str, Any]:
        """The arguments of `createNewIndicator`: the indicator fields by CLI name, then the indicator itself."""
        fields = {name: value for name, value in (self.fields or {}).items() if value not in (None, "")}
        return {
            **fields,
            **assign_params(
                value=self.value,
                type=self.type,
                source=self.source,
                reputation=self.reputation,
                tags=",".join(self.tags),
                description=self.description,
                firstseenbysource=self.first_seen,
                lastseenbysource=self.last_seen,
                relatedIncidents=incident_id,
            ),
        }


@dataclass(frozen=True)
class Outcome:
    """What became of one entry."""

    value: str
    type: str
    created: bool
    relationships: int = 0
    error: str = ""

    def output(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "type": self.type,
            "created": self.created,
            "relationships": self.relationships,
            "error": self.error,
        }


class IndicatorData:
    """The entries of the `indicator_data` argument, or else of the incident's GIB ASM Indicator Data field."""

    FIELD_NAME: ClassVar[str] = "GIB ASM Indicator Data"

    @classmethod
    def entries(cls, incident: Mapping[str, Any], arguments: Mapping[str, Any]) -> list[Any]:
        source, raw = DATA_ARGUMENT, arguments.get(DATA_ARGUMENT)
        if raw in (None, ""):
            source, raw = cls.FIELD_NAME, (incident.get("CustomFields") or {}).get(DATA_FIELD)
        if raw in (None, ""):
            return []
        entries = raw if isinstance(raw, list | dict) else cls._parsed(source, raw)
        if isinstance(entries, dict):
            raise IndicatorDataError(f"{source} must be a JSON list of indicator objects, not a single object.")
        if not isinstance(entries, list):
            raise IndicatorDataError(f"{source} is not a JSON list of indicators.")
        return entries

    @staticmethod
    def _parsed(source: str, raw: Any) -> Any:
        try:
            return json.loads(str(raw))
        except ValueError as exc:
            raise IndicatorDataError(f"{source} is not a JSON list of indicators: {exc}") from None


class Commands:
    """The server commands the script runs; a failure is returned, never raised."""

    def __init__(self, execute: Callable[[str, dict[str, Any]], Any] | None = None) -> None:
        self.execute = execute or demisto.executeCommand

    def failure(self, command: str, arguments: dict[str, Any]) -> str:
        try:
            responses = self.execute(command, arguments)
        except Exception as exc:  # noqa: BLE001 - one indicator's failure must not cost the others
            demisto.debug(f"[GIBASM][GIBASMCreateIndicators] {command} raised: {exc}")
            return str(exc)
        return get_error(responses) if is_error(responses) else ""


class FarSides:
    """The hosts and domains the relationships point at, created without a verdict when a search does not find them.

    When the search fails every value is created: creating an existing indicator keeps it.
    """

    SEARCH_BATCH: ClassVar[int] = 100

    def __init__(self, commands: Commands) -> None:
        self.commands = commands

    def create_missing(self, sides: Iterable[tuple[str, str]]) -> dict[str, str]:
        """The creation failure of each far side, by value."""
        wanted = dict.fromkeys(sides)
        existing = self._existing([value for value, _ in wanted])
        failures: dict[str, str] = {}
        for value, kind in wanted:
            if value.casefold() not in existing:
                failure = self.commands.failure("createNewIndicator", {"value": value, "type": kind})
                if failure:
                    failures[value] = failure
        return failures

    def _existing(self, values: list[str]) -> set[str]:
        found: set[str] = set()
        try:
            for start in range(0, len(values), self.SEARCH_BATCH):
                batch = values[start : start + self.SEARCH_BATCH]
                query = " or ".join(f'value:"{self._escape_lucene_phrase(value)}"' for value in batch)
                for page in IndicatorsSearcher(query=query, size=self.SEARCH_BATCH):
                    found.update(str(ioc.get("value") or "").casefold() for ioc in page.get("iocs") or [])
        except (Exception, SystemExit) as exc:  # noqa: BLE001 - IndicatorsSearcher exits on an answer without a total
            demisto.debug(
                f"[GIBASM][GIBASMCreateIndicators] the indicator search failed, so every host and domain is created: {exc}"
            )
            return set()
        return found

    @staticmethod
    def _escape_lucene_phrase(value: str) -> str:
        return value.replace("\\", "\\\\").replace('"', '\\"')


class IndicatorCreator:
    """Creates the indicators of one incident and the relationships of the ones created; a failure costs only its entry."""

    NO_INDICATOR: ClassVar[str] = "The entry names no indicator value and type."

    def __init__(self, incident_id: str, commands: Commands | None = None) -> None:
        self.incident_id = incident_id
        self.commands = commands or Commands()

    def run(self, entries: Sequence[Any]) -> "CreationReport":
        attempts = [self._create(entry) for entry in entries]
        created = [attempt for attempt in attempts if isinstance(attempt, IndicatorSpec)]
        failures = FarSides(self.commands).create_missing(
            (relationship.entity_b, relationship.entity_b_type) for spec in created for relationship in spec.relationships
        )
        outcomes: list[Outcome] = []
        relationships: list[EntityRelationship] = []
        for attempt in attempts:
            if isinstance(attempt, Outcome):
                outcomes.append(attempt)
                continue
            sent = [relationship for relationship in attempt.relationships if relationship.entity_b not in failures]
            relationships += [relationship.entity(attempt) for relationship in sent]
            outcomes.append(self._outcome(attempt, len(sent), failures))
        return CreationReport(outcomes, relationships)

    @staticmethod
    def _outcome(spec: IndicatorSpec, sent: int, failures: Mapping[str, str]) -> Outcome:
        errors = [spec.relationships_error] if spec.relationships_error else []
        errors += [
            f"The indicator {relationship.entity_b} could not be created, so its relationship was not sent: "
            f"{failures[relationship.entity_b]}"
            for relationship in spec.relationships
            if relationship.entity_b in failures
        ]
        return Outcome(spec.value, spec.type, True, sent, " ".join(errors))

    def _create(self, entry: Any) -> IndicatorSpec | Outcome:
        spec = IndicatorSpec.from_entry(entry)
        if spec is None:
            return Outcome("", "", False, error=self.NO_INDICATOR)
        failure = self.commands.failure("createNewIndicator", spec.arguments(self.incident_id))
        if failure:
            return Outcome(spec.value, spec.type, False, error=f"createNewIndicator failed: {failure}")
        return spec


class CreationReport:
    """The War Room entries and the outcomes of one run."""

    HEADERS: ClassVar[list[str]] = ["value", "type", "created", "relationships", "error"]

    def __init__(self, outcomes: Sequence[Outcome], relationships: Sequence[EntityRelationship] = ()) -> None:
        self.outcomes = outcomes
        self.relationships = relationships

    @property
    def created(self) -> int:
        return sum(outcome.created for outcome in self.outcomes)

    def outputs(self) -> list[dict[str, Any]]:
        return [outcome.output() for outcome in self.outcomes]

    def failed_entirely(self) -> bool:
        return bool(self.outcomes) and not self.created

    def failure(self) -> str:
        reasons = "; ".join(f"{outcome.value or 'an entry'}: {outcome.error}" for outcome in self.outcomes)
        return f"GIBASMCreateIndicators created none of the {len(self.outcomes)} indicators: {reasons}"

    def results(self) -> list[CommandResults]:
        if not self.outcomes:
            return [
                CommandResults(
                    readable_output=(
                        "This incident carries no Group-IB ASM indicator data: its record yields no indicator of the types "
                        "the integration instance creates."
                    ),
                    ignore_auto_extract=True,
                )
            ]
        summary = f"Created {self.created} of {len(self.outcomes)} indicators and linked them to this incident"
        if self.relationships:
            summary += f", and sent {len(self.relationships)} relationship(s) for the server to save"
        table = tableToMarkdown("Group-IB ASM indicators", self.outputs(), headers=self.HEADERS, removeNull=True)
        results = [
            CommandResults(
                readable_output=f"{summary}.\n{table}",
                ignore_auto_extract=True,
            )
        ]
        if self.relationships:
            results.append(
                CommandResults(
                    readable_output=(
                        f"Sent {len(self.relationships)} relationship(s) between this incident's indicators and the hosts "
                        "and domains they concern, for the server to save."
                    ),
                    relationships=list(self.relationships),
                )
            )
        return results


def main() -> None:
    outputs: list[dict[str, Any]] = []
    try:
        incident = demisto.incident() or {}
        entries = IndicatorData.entries(incident, demisto.args() or {})
        report = IndicatorCreator(str(incident.get("id") or "")).run(entries)
        outputs = report.outputs()
        if report.failed_entirely():
            raise NothingCreated(report.failure())
        return_results(report.results())
    except NothingCreated as exc:
        return_error(str(exc))
    except Exception as exc:  # noqa: BLE001 - the automation boundary
        demisto.debug(format_exc())
        return_error(f"GIBASMCreateIndicators failed: {exc}", error=exc)
    finally:
        # Replaced, not merged: an earlier run's outcomes would read as this run's.
        demisto.setContext(OUTPUT_PREFIX, outputs)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
