"""The dynamic section of the Leaks & Darkweb tab of the GIB ASM Issue layout.

A layout cannot hide a section by a field value, so the section says what the tab holds: the leak and the accounts it
names for a leaked-credential issue, the posts for a darkweb-mentions issue, and why the tab is empty for any other.
It never shows a password or a post's text, and it escapes every value: forums, nicknames and logins are third-party
text.
"""

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from traceback import format_exc
from typing import Any

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

SCRIPT_NAME = "GIBASMLeaksSummary"
ISSUE_TYPE = "GIB ASM Issue"
TAB_NAME = "Leaks & Darkweb"
LEAKED_CREDENTIALS = "Leaked Credentials"
DARKWEB_MENTIONS = "Darkweb mentions"
CATEGORY_FIELD = "gibasmcategory"
LEAK_TYPE_FIELD = "gibasmleaktype"
LEAK_COUNT_FIELD = "gibasmleakcount"
LEAK_ACCOUNTS_FIELD = "gibasmleakaccounts"
LEAK_DOMAINS_FIELD = "gibasmleakdomains"
LEAK_RECORDS_FIELD = "gibasmleakrecords"
MENTIONS_FIELD = "gibasmdarkwebmentions"
# Under `full` and `signature` every grid row carries both columns, under `redacted` neither.
CREDENTIAL_KEYS = ("login", "password")
WITHHELD = "withheld by the instance's Leaked credential rows setting"
# A count with an empty grid comes from `omit` or from rows that never reached the grid, which look alike.
NOT_HERE = "not in this incident"
ROWS_NOT_HERE = "none in this incident (withheld by the Leaked credential rows setting, or not received)"
# A grid shorter than the count: the row limit cut it, or rows never reached it.
REST_NOT_HERE = "the rest not copied by the Maximum credential rows per record setting, or not received"
LIST_CAP = 10
# The integration's dates and timestamps order as text.
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")
# Values render inside a line, so only the inline Markdown characters need escaping.
MARKDOWN_SPECIALS = re.compile(r"[\\`*_~\[\]<>]")


@dataclass(frozen=True)
class IncidentFields:
    """The incident's fields by CLI name; a grid may come as JSON text and a multi-select as comma-joined text."""

    values: Mapping[str, Any]

    @classmethod
    def of(cls, incident: Mapping[str, Any]) -> "IncidentFields":
        custom = incident.get("CustomFields")
        return cls(custom if isinstance(custom, Mapping) else {})

    def text(self, name: str) -> str:
        return self.as_text(self.values.get(name))

    def texts(self, name: str) -> list[str]:
        """The text values of a multi-select field, each once, in order."""
        value = self.values.get(name)
        parts = value if isinstance(value, list) else value.split(",") if isinstance(value, str) else []
        return list(dict.fromkeys(part for part in (self.as_text(item) for item in parts if isinstance(item, str)) if part))

    def grid(self, name: str) -> "Grid":
        return Grid.of(self.values.get(name))

    def whole_number(self, name: str) -> int | None:
        return self.as_whole_number(self.values.get(name))

    @staticmethod
    def as_text(value: Any) -> str:
        return "" if value is None else str(value).strip()

    @classmethod
    def as_whole_number(cls, value: Any) -> int | None:
        """A number field's value as an int; None for anything that is no number."""
        if isinstance(value, bool):
            return None
        if isinstance(value, int | float):
            return int(value)
        try:
            return int(float(cls.as_text(value))) if cls.as_text(value) else None
        except (ValueError, OverflowError):
            return None


@dataclass(frozen=True)
class Grid:
    """The rows of a grid field that hold a value: a grid never filled can be stored as `[{}]`."""

    rows: tuple[Mapping[str, Any], ...] = ()

    @classmethod
    def of(cls, value: Any) -> "Grid":
        parsed = value
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
            except ValueError:
                return cls()
        if not isinstance(parsed, list):
            return cls()
        rows = (row for row in parsed if isinstance(row, dict))
        return cls(tuple(row for row in rows if any(IncidentFields.as_text(value) for value in row.values())))

    def __len__(self) -> int:
        return len(self.rows)

    def column(self, key: str) -> list[str]:
        return list(dict.fromkeys(value for value in (IncidentFields.as_text(row.get(key)) for row in self.rows) if value))

    def filled(self, key: str) -> int:
        return sum(1 for row in self.rows if IncidentFields.as_text(row.get(key)))

    def lacks(self, keys: Sequence[str]) -> bool:
        """Whether the grid has rows and none carries any of `keys`, even empty."""
        return bool(self.rows) and not any(key in row for row in self.rows for key in keys)


@dataclass(frozen=True)
class LeaksSection:
    """The Markdown of the section for one incident."""

    incident_type: str
    fields: IncidentFields

    @classmethod
    def of(cls, incident: Mapping[str, Any]) -> "LeaksSection":
        return cls(IncidentFields.as_text(incident.get("type")), IncidentFields.of(incident))

    def markdown(self) -> str:
        if self.incident_type and self.incident_type != ISSUE_TYPE:
            return (
                f"{SCRIPT_NAME} renders the {TAB_NAME} tab of {ISSUE_TYPE} incidents; "
                f"this incident is of type {self.incident_type}."
            )
        category = self.fields.text(CATEGORY_FIELD)
        # The server matches a category in any letter case.
        if category.casefold() == LEAKED_CREDENTIALS.casefold():
            return self._leaked_credentials()
        if category.casefold() == DARKWEB_MENTIONS.casefold():
            return self._darkweb_mentions()
        return self._not_applicable(category)

    def _leaked_credentials(self) -> str:
        records = self.fields.grid(LEAK_RECORDS_FIELD)
        total = self.fields.whole_number(LEAK_COUNT_FIELD)
        if total is None:
            total = len(records)
        leak_type = self._as_markdown(self.fields.text(LEAK_TYPE_FIELD)) or "leak of an unknown type"
        accounts = self.fields.texts(LEAK_ACCOUNTS_FIELD) or records.column("login")
        domains = self.fields.texts(LEAK_DOMAINS_FIELD) or records.column("domain")
        rows_missing = not records and total > 0
        rows_partial = 0 < len(records) < total
        missing = NOT_HERE if rows_missing else WITHHELD if records.lacks(CREDENTIAL_KEYS) else ""
        heading = f"**{LEAKED_CREDENTIALS}** - {leak_type}: {self._counted(total, 'record')}"
        if rows_missing:
            heading += f", {ROWS_NOT_HERE}"
        elif rows_partial:
            heading += f", {len(records)} of them in this incident ({REST_NOT_HERE})"
        elif len(records) > total:
            heading += f", {len(records)} rows in the Leaked Records grid"
        # The accounts and domains fields cover every record; the grid covers its own rows only.
        in_grid = f" (of the {self._counted(len(records), 'record')} in this incident)" if rows_partial else ""
        lines = [
            heading,
            self._named("Accounts", accounts, missing),
            self._named("Domains", domains, NOT_HERE if rows_missing else ""),
        ]
        leaks = records.column("leak_name")
        if leaks:
            lines.append(f"- **Leaks ({len(leaks)}):** {self._listed(leaks)}{in_grid}")
        dates = records.column("date")
        if dates:
            lines.append(f"- **Dates:** {self._date_span(dates)}{in_grid}")
        if records or rows_missing:
            lines.append(f"- **Passwords:** {missing or self._passwords(records)}")
        return "\n".join(lines)

    def _darkweb_mentions(self) -> str:
        mentions = self.fields.grid(MENTIONS_FIELD)
        if not mentions:
            return f"**{DARKWEB_MENTIONS}** - no post is recorded on this issue."
        lines = [f"**{DARKWEB_MENTIONS}** - {self._counted(len(mentions), 'post')}"]
        posted = sorted(value for value in mentions.column("datetime") if ISO_DATE.match(value))
        if posted:
            oldest = "" if posted[0] == posted[-1] else f" (oldest {self._as_markdown(posted[0])})"
            lines.append(f"- **Newest post:** {self._as_markdown(posted[-1])}{oldest}")
        for label, key in (("Forums", "forum"), ("Nicknames", "nickname"), ("Topics", "topic")):
            values = mentions.column(key)
            lines.append(f"- **{label} ({len(values)}):** {self._listed(values)}")
        return "\n".join(lines)

    @classmethod
    def _not_applicable(cls, category: str) -> str:
        filled = f"{LEAKED_CREDENTIALS} and {DARKWEB_MENTIONS} issues only"
        if not category:
            return f"This issue carries no ASM category; the {TAB_NAME} tab is filled for {filled}."
        shown = cls._as_markdown(category)
        return f"**{shown}** issues carry no leaked credentials or darkweb mentions; this tab is filled for {filled}."

    @classmethod
    def _named(cls, label: str, values: Sequence[str], missing: str = "") -> str:
        if missing and not values:
            return f"- **{label}:** {missing}"
        return f"- **{label} ({len(values)}):** {cls._listed(values)}"

    @classmethod
    def _passwords(cls, records: Grid) -> str:
        """Whether the records carry passwords; never the passwords themselves."""
        present = records.filled("password")
        if not present:
            return f"absent from the {cls._counted(len(records), 'record')}"
        return f"present in {present} of {cls._counted(len(records), 'record')} (not shown here)"

    @classmethod
    def _date_span(cls, values: Sequence[str]) -> str:
        """`<earliest> to <latest>` of the ISO dates; the values themselves when none is one."""
        dated = sorted(value for value in values if ISO_DATE.match(value))
        if not dated:
            return cls._listed(values)
        earliest, latest = cls._as_markdown(dated[0]), cls._as_markdown(dated[-1])
        return earliest if dated[0] == dated[-1] else f"{earliest} to {latest}"

    @classmethod
    def _listed(cls, values: Sequence[str], cap: int = LIST_CAP) -> str:
        if not values:
            return "none"
        shown = ", ".join(cls._as_markdown(value) for value in values[:cap])
        return shown if len(values) <= cap else f"{shown} +{len(values) - cap} more"

    @staticmethod
    def _as_markdown(value: str) -> str:
        """A value on one line, with its inline Markdown escaped."""
        return MARKDOWN_SPECIALS.sub(r"\\\g<0>", " ".join(value.split()))

    @staticmethod
    def _counted(number: int, noun: str) -> str:
        return f"{number} {noun}{'' if number == 1 else 's'}"


def main() -> None:
    try:
        incident = demisto.incident()
        section = LeaksSection.of(incident if isinstance(incident, Mapping) else {})
        return_results(CommandResults(readable_output=section.markdown()))
    except Exception as exc:  # noqa: BLE001 - the section boundary
        demisto.debug(format_exc())
        return_error(f"{SCRIPT_NAME} failed: {exc}", error=exc)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
