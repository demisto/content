"""Dashboard widget of the Group-IB ASM pack: where the fetch of each instance stands, per company and collection.

Each fetch leaves its state for `gibasm-get-fetch-state`. The widget runs that command on the enabled instances and
shows the rows that need attention first.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from traceback import format_exc
from typing import Any, Self

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401


ASM_BRAND = "Group-IB Attack Surface Management"
COMMAND = "gibasm-get-fetch-state"
CONTEXT_KEY = "GIBASM.FetchState"
DEFAULT_MAX_ROWS = 30
FAILURE_LIMIT = 200
# The value the command gives a walk in progress.
WALK_IN_PROGRESS = "in progress"
NO_ANSWER = "the instance returned no fetch state."
# The server's prefix of an integration's error entry.
ERROR_PREFIX = re.compile(r"^Failed to execute .+?\. (?:Unexpected )?[Ee]rror: ")
# A gateway's error page can reach a failure text.
MARKUP = re.compile(r"<[^>]*>")
HEADERS = ["Company", "Collection", "Read up to", "Walk", "Last read", "Incidents", "Last failure"]


def as_time(value: Any) -> str:
    """A time to the minute in UTC, from epoch seconds or an ISO text; `-` for no time, any other text as it is."""
    if isinstance(value, int | float) and not isinstance(value, bool):
        moment = datetime.fromtimestamp(value, UTC)
    elif isinstance(value, str) and value.strip():
        try:
            moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return value
    else:
        return "-"
    return (moment if moment.tzinfo else moment.replace(tzinfo=UTC)).astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def as_text(text: Any, limit: int = FAILURE_LIMIT) -> str:
    """A text on one line, without HTML markup, cut to `limit`; `tableToMarkdown` escapes what a table cell needs."""
    plain = " ".join(MARKUP.sub(" ", ERROR_PREFIX.sub("", str(text or "").strip())).split())
    return plain if len(plain) <= limit else plain[: limit - 3] + "..."


@dataclass(frozen=True)
class WidgetSettings:
    """The widget's arguments: the instance to ask, the companies to show and the most rows per instance."""

    instance: str | None = None
    company_ids: tuple[str, ...] = ()
    max_rows: int = DEFAULT_MAX_ROWS

    @classmethod
    def from_args(cls, args: Mapping[str, Any]) -> Self:
        companies = tuple(text for text in (str(value).strip() for value in argToList(args.get("company_id"))) if text)
        return cls((args.get("instance") or "").strip() or None, companies, cls._max_rows(args.get("max_rows")))

    @staticmethod
    def _max_rows(value: Any) -> int:
        if value is None or (isinstance(value, str) and not value.strip()):
            return DEFAULT_MAX_ROWS
        text = str(value).strip()
        if isinstance(value, bool) or not text.isdigit() or int(text) < 1:
            raise DemistoException(f"`max_rows` must be a whole number, 1 or greater; got {value!r}.")
        return int(text)


@dataclass(frozen=True)
class TargetRow:
    """One company and collection of an instance's fetch state."""

    company: str
    collection: str
    watermark: str
    walk: str
    last_read: str
    incidents: str
    failure: str

    @classmethod
    def from_context(cls, value: Mapping[str, Any]) -> Self:
        name, company_id = str(value.get("company_name") or "").strip(), str(value.get("company_id") or "").strip()
        read, total = value.get("walk_records_read"), value.get("walk_records_total")
        walk = str(value.get("walk") or "-")
        if read is not None and total is not None:
            walk += f", {read} of {total}"
        incidents = value.get("last_incidents")
        return cls(
            company=as_text(f"{name} ({company_id})" if name and company_id else name or company_id or "-"),
            collection=as_text(value.get("collection") or "-"),
            watermark=as_time(value.get("watermark")),
            walk=as_text(walk),
            last_read=as_time(value.get("last_read")),
            incidents="-" if incidents is None else str(incidents),
            failure=as_text(value.get("last_failure")),
        )

    @property
    def attention_first(self) -> tuple[bool, bool, str, str]:
        """Failed reads first, then walks in progress, then by company and collection."""
        return (not self.failure, not self.walk.startswith(WALK_IN_PROGRESS), self.company.lower(), self.collection)

    def cells(self) -> dict[str, str]:
        return dict(
            zip(
                HEADERS,
                (self.company, self.collection, self.watermark, self.walk, self.last_read, self.incidents, self.failure),
                strict=True,
            )
        )


@dataclass(frozen=True)
class InstanceState:
    """What one instance answered: the rows and summary of its last fetch, or `note` saying why it has none."""

    instance: str | None
    rows: tuple[TargetRow, ...] = ()
    summary: Mapping[str, Any] | None = None
    note: str = ""
    unread: bool = False

    @classmethod
    def from_entry(cls, entry: Mapping[str, Any]) -> Self:
        instance = cls._instance(entry)
        if is_error(entry):
            return cls(instance, note=f"the fetch state could not be read: {as_text(entry.get('Contents'))}", unread=True)
        rows = tuple(TargetRow.from_context(value) for value in cls._rows(entry))
        summary = entry.get("Contents")
        summary = summary if isinstance(summary, dict) else None
        if not rows:
            return cls(instance, summary=summary, note=as_text(entry.get("HumanReadable") or NO_ANSWER, limit=400))
        return cls(instance, rows, summary)

    @staticmethod
    def _instance(entry: Mapping[str, Any]) -> str | None:
        metadata = entry.get("Metadata")
        name = (metadata.get("instance") if isinstance(metadata, dict) else None) or entry.get("ModuleName")
        return str(name) if name else None

    @staticmethod
    def _rows(entry: Mapping[str, Any]) -> list[dict[str, Any]]:
        """The rows under the command's context key, which can carry a merge rule in parentheses."""
        rows: list[dict[str, Any]] = []
        for key, value in (entry.get("EntryContext") or {}).items():
            if key == CONTEXT_KEY or key.startswith(f"{CONTEXT_KEY}("):
                rows.extend(item for item in (value if isinstance(value, list) else [value]) if isinstance(item, dict))
        return rows

    @property
    def failure(self) -> str:
        """Why the last fetch failed, with its time, when it failed after the rows shown were kept; empty otherwise."""
        failed, reason = (self.summary or {}).get("failed"), as_text((self.summary or {}).get("failure"), limit=600)
        return f"**The last fetch failed** at {as_time(failed)}: {reason}" if failed and reason else ""

    @property
    def needs_attention(self) -> bool:
        return self.unread or bool(self.failure) or any(row.failure for row in self.rows)

    @property
    def omitted(self) -> int:
        omitted = (self.summary or {}).get("omitted")
        return omitted if isinstance(omitted, int) and not isinstance(omitted, bool) and omitted > 0 else 0


class FetchStateReader:
    """Runs `gibasm-get-fetch-state` on one named instance or on every enabled one."""

    def read(self, settings: WidgetSettings) -> tuple[InstanceState, ...]:
        args: dict[str, Any] = {}
        if settings.company_ids:
            args["company_id"] = ",".join(settings.company_ids)
        if settings.instance:
            args["using"] = settings.instance
        try:
            responses = demisto.executeCommand(COMMAND, args) or []
        except Exception as exc:  # noqa: BLE001 - the server raised rather than answered; its words are reported
            demisto.debug(f"[GIBASM][GIBASMFetchStateWidget] {COMMAND} raised: {exc}")
            raise DemistoException(
                f"The server did not run {COMMAND}: {exc}. Check that an enabled {ASM_BRAND} instance exists."
            ) from None
        states = tuple(InstanceState.from_entry(entry) for entry in responses if isinstance(entry, dict))
        if not states:
            raise DemistoException(f"{COMMAND} returned nothing. Check that an enabled {ASM_BRAND} instance exists.")
        return states


@dataclass(frozen=True)
class FetchStateWidget:
    """The widget entry: per instance, when it last fetched, a fetch that failed since, and the table of its rows.

    Instances whose state could not be read, whose last fetch failed or that hold a failed read come first.
    """

    states: tuple[InstanceState, ...]
    max_rows: int = DEFAULT_MAX_ROWS

    def entry(self) -> dict[str, Any]:
        markdown = self.markdown()
        return {
            "Type": EntryType.NOTE,
            "ContentsFormat": EntryFormat.MARKDOWN,
            "Contents": markdown,
            "HumanReadable": markdown,
        }

    def markdown(self) -> str:
        named = len(self.states) > 1
        ordered = sorted(self.states, key=lambda state: not state.needs_attention)
        return "## ASM fetch state\n" + "\n\n".join(self._section(state, named) for state in ordered)

    def _section(self, state: InstanceState, named: bool) -> str:
        heading = f"**{as_text(state.instance or 'Instance')}**: " if named else ""
        if not state.rows:
            return f"{heading}{state.failure or state.note}"
        fetched = (state.summary or {}).get("fetched")
        lines = [f"{heading}last fetch {as_time(fetched)}."]
        if state.failure:
            lines.append(state.failure)
        ordered = sorted(state.rows, key=lambda row: row.attention_first)
        table = tableToMarkdown("", [row.cells() for row in ordered[: self.max_rows]], headers=HEADERS)
        hidden = max(0, len(ordered) - self.max_rows) + state.omitted
        if hidden:
            table += f"\n{hidden} more row(s) are not shown; `!{COMMAND}` lists the rows the instance keeps."
        return ("\n".join(lines) + "\n" + table).rstrip("\n")


def main() -> None:
    try:
        settings = WidgetSettings.from_args(demisto.args())
        return_results(FetchStateWidget(FetchStateReader().read(settings), settings.max_rows).entry())
    except Exception as exc:  # noqa: BLE001 - the widget boundary
        demisto.debug(format_exc())
        return_error(f"GIBASMFetchStateWidget failed: {exc}", error=exc)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
