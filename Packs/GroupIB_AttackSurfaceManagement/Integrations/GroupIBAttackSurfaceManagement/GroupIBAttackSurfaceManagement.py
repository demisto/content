"""Group-IB Attack Surface Management integration for Cortex.

Fetches ASM issues, assets and leaks as incidents and runs the `gibasm-` commands, all through one `ciaops.ASMPoller`.
"""

import demistomock as demisto
from CommonServerPython import *
from CommonServerUserPython import *

import hashlib
import ipaddress
import logging
import math
import re
import time
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, UTC
from enum import Enum, StrEnum, auto
from json import dumps as json_dumps, loads as json_loads
from string import Formatter
from traceback import format_exc, format_exception
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from types import MappingProxyType
from typing import Any, ClassVar, TypeGuard, TypeVar, cast
from urllib.parse import quote
from urllib3 import disable_warnings as urllib3_disable_warnings
from urllib3.exceptions import InsecureRequestWarning, ProtocolError, ReadTimeoutError
from urllib3.util.retry import Retry

from ciaops import ASMCollections, ASMDashboardScores, ASMPoller, ASMRequestParams
from ciaops.const import ASMRequestConsts, RequestConsts
from ciaops.exception import ConnectionException, InputException, ParserException

urllib3_disable_warnings(InsecureRequestWarning)

OptionT = TypeVar("OptionT", bound=StrEnum)


DEFAULT_BASE_URL = "https://asm.group-ib.com"
# The pack version this code ships in, named in the user agent. A check of the pre-processing rule by
# `gibasm-check-preprocessing-rule` counts for the fetch only under the same version, since an update of the pack can
# empty the rule's script.
PACK_VERSION = "1.0.0"

SECONDS_IN_DAY = 86_400
SECONDS_IN_HOUR = 3_600
SECONDS_IN_MINUTE = 60


class Collection(StrEnum):
    """The ASM feeds by endpoint name; the classifier keys on these values."""

    ISSUES = ASMCollections.ISSUES_UPDATED
    ASSETS = ASMCollections.ASSETS_UPDATED
    LEAKS = ASMCollections.LEAKS_UPDATED

    @classmethod
    def selected(cls, params: Mapping[str, Any]) -> list[str]:
        """The collections to fetch; the issues when none is selected."""
        raw = params.get("collections_to_fetch")
        if raw in (None, "", []):
            return [cls.ISSUES]
        return Vocabulary.of(cls).select(raw, "`Collections to fetch`") or [cls.ISSUES]


class IssueCategory(StrEnum):
    """The issue categories, spelled as the API spells them."""

    SSL_TLS_SECURITY = "SSL/TLS Security"
    VULNERABILITIES = "Vulnerabilities"
    LEAKED_CREDENTIALS = "Leaked Credentials"
    NETWORK_SECURITY = "Network Security"
    DNS_AND_DOMAINS = "DNS & Domains"
    DARKWEB_MENTIONS = "Darkweb mentions"
    MALWARE_SECURITY = "Malware Security"
    EMAIL_SECURITY = "Email Security"

    @classmethod
    def select(cls, value: Any, field_name: str) -> list[str]:
        """The categories `value` names, in the API's spelling and in the order given.

        The API answers an unknown category with an empty page instead of an error, so a misspelling is refused here.
        """
        by_lower = {category.lower(): category.value for category in cls}
        chosen: dict[str, None] = {}
        unknown: list[str] = []
        for token in text_list(value):
            canonical = by_lower.get(token.lower())
            if canonical is None:
                unknown.append(token)
            else:
                chosen[canonical] = None
        if unknown:
            supported = ", ".join(category.value for category in cls)
            raise ConfigurationError(f"Unknown {field_name} value(s): " + ", ".join(unknown) + ". Supported values: " + supported)
        return list(chosen)


class LeakRecordsMode(StrEnum):
    """How much of a leak's credential rows the integration discloses, from the most to the least.

    `full` copies the rows unchanged, with passwords partly masked by ASM; `signature` writes each password as its length
    and its count of masked characters; `redacted` also drops the login; `omit` keeps only the row count.
    """

    FULL = "full"
    SIGNATURE = "signature"
    REDACTED = "redacted"
    OMIT = "omit"


class RegistrantKind(StrEnum):
    """The kinds of registrant data `Mask registrant data` can mask."""

    LOOKALIKE_DOMAINS = "Look-alike domains"
    OWN_DOMAINS = "Own domains"
    ISSUE_EVIDENCE = "Issue evidence"


class AssetSeverityMode(StrEnum):
    """The `Asset incident severity` options: follow the asset's health label, or pin every asset incident to one level."""

    BY_FINDINGS = "by findings"
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class LookalikeSeverityChoice(StrEnum):
    """The `Look-alike domain severity` options; a selection holds at most one plain option and one `Active:` level."""

    AS_OTHER_ASSETS = "As other assets"
    INFORMATIONAL = "Informational"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"
    ACTIVE_LOW = "Active: Low"
    ACTIVE_MEDIUM = "Active: Medium"
    ACTIVE_HIGH = "Active: High"
    ACTIVE_CRITICAL = "Active: Critical"


class AssetHealth(StrEnum):
    """An asset's health when its label names no severity level; the severity mapping can override these too."""

    CLEAN = "clean"
    HAS_ISSUES = "has issues"


class CompanyStatus(StrEnum):
    """The values of the `status` filter of `GET companies`."""

    ACTIVE = "active"
    DELETED = "deleted"


class UserRole(StrEnum):
    """The roles a `users/create` body takes."""

    ADMIN = "admin"
    USER = "user"
    READ_ONLY = "read only"


class AccessType(StrEnum):
    """Whether a new user belongs to a client or a partner, which a `users/create` body must name."""

    CLIENT = "client"
    PARTNER = "partner"


class LastRunKey(StrEnum):
    """Top-level keys of the fetch state in `lastRun`; each deduplication cache sits under its parser's key.

    `FEEDS` is keyed by company, then by collection. `SEEN_SCHEMA` holds the `SeenCache.SCHEMA` the caches were written under.
    `RULE_CHECKED` is when a fetch last looked at the pack's pre-processing rule, and `RULE_STATE` what it found (`RuleState`).
    """

    FEEDS = "feeds"
    COMPANIES = "companies_last_resolved"
    TARGET_OFFSET = "next_target"
    SEEN_SCHEMA = "gib_asm_seen_schema"
    RULE_CHECKED = "rule_checked"
    RULE_STATE = "rule_state"


class FeedStateKey(StrEnum):
    """Keys of the state kept per (company, collection) under `LastRunKey.FEEDS`."""

    WATERMARK = "watermark"
    FLOOR = "floor"
    WALK = "walk"
    LAST_FULL_WALK = "last_full_walk"


class WalkStop(Enum):
    """Why a fetch's part of a walk ended.

    `COMPLETED` promotes the walk's newest instant to the watermark, `STALLED` drops the walk, and any other stop keeps it
    and its cursor for the next fetch. `TRUNCATED` means the SDK ended the walk before the server's count reached its total.
    """

    COMPLETED = auto()
    STALLED = auto()
    TRUNCATED = auto()
    REQUEST_LIMIT = auto()
    BUDGET = auto()
    TIME = auto()
    REQUEST_FAILED = auto()


class AsmError(DemistoException):
    """An expected failure with a message to act on; `main` reports it as an error, not an unexpected one."""


class ConfigurationError(AsmError):
    """An instance setting or a command argument the integration cannot use."""


class ApiError(AsmError):
    """A request the ASM API or the SDK did not complete."""

    # The SDK's message for a 400 ends with the answer the server gave, when it gave one.
    SERVER_ANSWER: ClassVar[re.Pattern[str]] = re.compile(r"^(HTTP 400): .*? Server said: (.+)$", re.DOTALL)
    SDK_400: ClassVar[str] = "HTTP 400: Bad Credentials or Wrong request."

    @classmethod
    def describe(cls, exc: Exception, *, names_a_company: bool = True) -> str:
        """The SDK's message: a 400 as the server's own answer, a 403 on a request that names a company with a hint.

        On this API such a 403 usually means a company ID the account cannot see, not the allowlist or key the SDK names.
        """
        text = str(exc)
        answered = cls.SERVER_ANSWER.match(text)
        if answered:
            text = f"{answered[1]}: {answered[2]}"
        elif text.startswith(cls.SDK_400):
            text = "HTTP 400: ASM gave no reason"
        if names_a_company and "HTTP 403" in text:
            text += (
                " On the ASM API a 403 usually means a company ID this account cannot see; check the company ID "
                "against `!gibasm-list-companies` before suspecting the key or the network."
            )
        return text


class ApiRefusal(ApiError):
    """A write the API refused; the message is the server's."""


class RequestHeldBack(AsmError):
    """A request not sent: no answer is kept, and the last request for it is younger than `max_age` and in flight or failed.

    The message starts with `MARK`, which the score widget reads to tell a held-back call from a failed one.
    """

    MARK: ClassVar[str] = "No request went out: "


# How the API refuses a request as made: an ID the key cannot reach, an unknown record, a body it does not take.
REFUSAL_STATUSES: re.Pattern[str] = re.compile(r"\bHTTP (?:400|403|404)\b")


def is_refusal(exc: BaseException) -> bool:
    """Whether `exc` turns down the operator's request rather than reports a failure; a refusal is logged without a traceback."""
    if isinstance(exc, ConfigurationError | ApiRefusal | RequestHeldBack):
        return True
    if isinstance(exc, ApiError):
        return any(REFUSAL_STATUSES.search(str(error)) for error in (exc, exc.__cause__) if error is not None)
    return False


# The API's "no value" markers in text fields; a dash forwarded to a date field breaks sorting on `occurred`.
# The dashes are escapes because an em or en dash looks like a hyphen in source.
_PLACEHOLDER_SCALARS: frozenset[str] = frozenset({"-", "\u2014", "\u2013", "n/a", "none", "null", "no context", "no description"})


def clean_text(value: Any) -> str:
    """A field as stripped text; the API's "no value" markers become empty."""
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text.lower() in _PLACEHOLDER_SCALARS else text


def first_non_empty(*values: Any) -> str:
    for value in values:
        cleaned = clean_text(value)
        if cleaned:
            return cleaned
    return ""


def first_present(mapping: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def text_list(value: Any) -> list[str]:
    if isinstance(value, str):
        value = value.replace("\n", ",")
    return [text for text in (str(item).strip() for item in argToList(value)) if text]


def whole_number(value: Any, name: str) -> int | None:
    """An integer setting or argument; None when it is not given, and a fraction or a word is refused."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    try:
        number = float(str(value).strip())
    except ValueError:
        number = float("nan")
    if isinstance(value, bool) or not number.is_integer():
        raise ConfigurationError(f"{name} must be a whole number; got {value!r}.")
    return int(number)


def flag_setting(value: Any, name: str, default: bool = False) -> bool:
    if value in (None, ""):
        return default
    try:
        return argToBoolean(value)
    except ValueError:
        raise ConfigurationError(f"{name} must be `true` or `false`; got {value!r}.") from None


def bool_or_none(value: Any, name: str) -> bool | None:
    if value in (None, ""):
        return None
    return flag_setting(value, name)


@dataclass(frozen=True)
class Vocabulary:
    """A closed set of lowercase values a setting or a command argument may take."""

    # The option of a multi-select that selects nothing.
    NONE_OPTION: ClassVar[str] = "None"

    members: frozenset[str]

    @classmethod
    def of(cls, values: Iterable[str]) -> "Vocabulary":
        return cls(frozenset(str(value) for value in values))

    def select(self, value: Any, field_name: str, also_supported: Sequence[str] = ()) -> list[str]:
        """The members `value` names, lowercased and sorted so that request bodies are stable."""
        if value in (None, "", []):
            return []
        if not isinstance(value, str | list):
            raise ConfigurationError(f"{field_name} must be a list or comma-separated string.")
        # text_list also parses the JSON array an XSOAR multi-select sends.
        normalized = {token.lower() for token in text_list(value)}
        unknown = normalized - self.members
        if unknown:
            raise ConfigurationError(
                f"Unknown {field_name} value(s): "
                + ", ".join(sorted(unknown))
                + ". Supported values: "
                + ", ".join([*also_supported, *sorted(self.members)])
            )
        return sorted(normalized)

    def select_or_none(self, value: Any, field_name: str) -> list[str]:
        """The members `value` names; none when it names `NONE_OPTION` alone.

        XSOAR restores the default of a cleared multi-select, so `NONE_OPTION` is the only way to select nothing.
        """
        tokens = text_list(value) if isinstance(value, str | list) else []
        if self.NONE_OPTION.lower() not in {token.lower() for token in tokens}:
            return self.select(value, field_name, also_supported=(self.NONE_OPTION,))
        others = list(dict.fromkeys(token for token in tokens if token.lower() != self.NONE_OPTION.lower()))
        if others:
            raise ConfigurationError(
                f"{field_name}: `{self.NONE_OPTION}` selects nothing and cannot be combined with other values; "
                f"got {', '.join([self.NONE_OPTION, *others])}."
            )
        return []

    def choose(self, value: Any, field_name: str) -> str:
        token = str(value).strip().lower()
        if token not in self.members:
            raise ConfigurationError(f"Unknown {field_name}: {value!r}. Supported: {', '.join(sorted(self.members))}.")
        return token

    @classmethod
    def option(cls, options: type[OptionT], value: Any, field_name: str, default: OptionT) -> OptionT:
        """The dropdown option `value` names, in any letter case; `default` when the value is empty."""
        if value in (None, ""):
            return default
        by_token = {option.lower(): option for option in options}
        return by_token[cls.of(by_token).choose(value, field_name)]

    @classmethod
    def options(cls, options: type[OptionT], value: Any, field_name: str, *, none_option: bool = False) -> list[OptionT]:
        """The multi-select options `value` names, in any letter case; with `none_option`, `None` selects nothing."""
        by_token = {option.lower(): option for option in options}
        vocabulary = cls.of(by_token)
        chosen = vocabulary.select_or_none(value, field_name) if none_option else vocabulary.select(value, field_name)
        return [by_token[token] for token in chosen]


class ApiVocabulary:
    """The value sets the ASM API validates on filters and status writes, as the SDK publishes them.

    They are checked here so that an error names the setting or argument; the SDK does not check `status` or `type` at all.
    """

    # Issues and leaks share one status set; the SDK publishes it but leaves `status` out of `ALLOWED_VALUES`.
    ISSUE_STATUSES = Vocabulary.of(ASMCollections.LEAK_STATUS_OPTIONS)
    # A status write takes the title-cased form the SDK validates; arguments take the lowercase filter form.
    ISSUE_STATUS_WRITE_FORM: Mapping[str, str] = MappingProxyType(
        {status.lower(): status for status in ASMCollections.ISSUE_STATUS_OPTIONS}
    )
    # The request filter uses `crit`; `body.status` renders it as "Critical severity".
    ISSUE_SEVERITIES = Vocabulary.of(ASMRequestConsts.ALLOWED_VALUES["severity"])
    # The API takes the same values, `integration` among them, for `assetDiscovered[]` on issues and `discover[]` on assets.
    # The SDK refuses `integration` for `discover`, so `FeedQuery.to_params` sends it past the SDK's check.
    ASSET_DISCOVERY = Vocabulary.of(ASMRequestConsts.ALLOWED_VALUES["asset_discovered"])
    SDK_ASSET_DISCOVER: frozenset[str] = frozenset(ASMRequestConsts.ALLOWED_VALUES["discover"])
    ASSET_DISCOVER = Vocabulary.of((*SDK_ASSET_DISCOVER, "integration"))
    ASSET_HAS_ISSUES = Vocabulary.of(ASMRequestConsts.ALLOWED_VALUES["has_issues"])
    ASSET_STATUSES = Vocabulary.of(ASMRequestConsts.ALLOWED_VALUES["asset_status"])
    # The API also serves look-alike domains, as type `typosq`, which the SDK does not list.
    ASSET_TYPE_TYPOSQUAT = "typosq"
    INVENTORY_ASSET_TYPES: tuple[str, ...] = tuple(ASMCollections.ASSET_TYPE_OPTIONS)
    ASSET_TYPES = Vocabulary.of((*INVENTORY_ASSET_TYPES, ASSET_TYPE_TYPOSQUAT))

    @classmethod
    def asset_types(cls, value: Any, field_name: str) -> list[str]:
        """The asset types `value` selects; the inventory types when it selects none.

        A request without `type[]` also returns look-alike domains, which can outnumber the inventory and change at every scan.
        """
        return cls.ASSET_TYPES.select(value, field_name) or list(cls.INVENTORY_ASSET_TYPES)


class FeedDate:
    """Feed timestamps, and the two date forms a request takes: a day or a UTC instant."""

    DAY_FORMAT = "%Y-%m-%d"
    INSTANT_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
    # Feed timestamps and window filters are whole seconds.
    RESOLUTION = timedelta(seconds=1)

    @staticmethod
    def parse(value: Any) -> datetime | None:
        """A feed timestamp in UTC; None for a placeholder or a value that is not a date."""
        text = clean_text(value)
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            # A date at the edge of the calendar overflows when it is moved to UTC.
            return parsed.astimezone(UTC)
        except (ValueError, OverflowError):
            return None

    @classmethod
    def format(cls, moment: datetime) -> str:
        return moment.astimezone(UTC).strftime(cls.INSTANT_FORMAT)

    @classmethod
    def of_epoch(cls, seconds: float) -> str:
        return cls.format(datetime.fromtimestamp(seconds, UTC))

    @classmethod
    def normalize(cls, value: Any, field_name: str = "date") -> str | None:
        """A date argument as a day or a UTC instant, the two forms the feeds take; None when empty or before 1970.

        The feeds answer any other form with a 422 that names no field, so it is refused here.
        An unset incident date field renders as a date before 1970.
        """
        text = clean_text(value)
        if not text:
            return None
        try:
            day: datetime | None = datetime.strptime(text, cls.DAY_FORMAT)
        except ValueError:
            day = None
        if day is not None:
            return day.strftime(cls.DAY_FORMAT) if day.year >= 1970 else None
        moment = cls.parse(text)
        if moment is None:
            raise ConfigurationError(
                f"Invalid {field_name} {text!r}: use YYYY-MM-DD or an ISO 8601 timestamp such as 2025-04-01T00:00:00Z."
            )
        return cls.format(moment) if moment.year >= 1970 else None

    @classmethod
    def day(cls, value: Any, field_name: str) -> str | None:
        """A date argument as `YYYY-MM-DD`, the form the log and dashboard endpoints take; an instant gives its UTC day."""
        normalized = cls.normalize(value, field_name)
        return normalized[:10] if normalized else None

    @classmethod
    def calendar_day(cls, value: Any) -> str:
        """The UTC day of a feed timestamp as `YYYY-MM-DD`; empty when the value is not a date."""
        moment = cls.parse(value)
        return moment.strftime(cls.DAY_FORMAT) if moment is not None else ""

    @classmethod
    def utc_or_text(cls, value: Any) -> str:
        moment = cls.parse(value)
        return cls.format(moment) if moment is not None else clean_text(value)

    @classmethod
    def first_of(cls, *values: Any) -> str | None:
        """The first value that is a date, as the API sent it; None when none is.

        An unparsable value in a `date` incident field, the empty string included, makes XSOAR drop the whole fetch
        without an error and read the same page again forever. A missing date therefore reaches the mapper as null.
        """
        for value in values:
            text = clean_text(value)
            if text and cls.parse(text) is not None:
                return text
        return None


@dataclass(frozen=True)
class SeverityMap:
    """ASM severity labels mapped to XSOAR severities, with the operator's overrides applied."""

    # The severity names an override or the asset severity mode may use.
    NAMES: ClassVar[Mapping[str, float]] = MappingProxyType(
        {
            "unknown": IncidentSeverity.UNKNOWN,
            "informational": IncidentSeverity.INFO,
            "info": IncidentSeverity.INFO,
            "low": IncidentSeverity.LOW,
            "medium": IncidentSeverity.MEDIUM,
            "high": IncidentSeverity.HIGH,
            "critical": IncidentSeverity.CRITICAL,
        }
    )
    # Record labels before any override. A record says `critical`, the issue filter `crit`; an override of either sets both.
    DEFAULTS: ClassVar[Mapping[str, float]] = MappingProxyType(
        {
            **{name: severity for name, severity in NAMES.items() if name != "unknown"},
            "crit": IncidentSeverity.CRITICAL,
            AssetHealth.CLEAN.value: IncidentSeverity.INFO,
            AssetHealth.HAS_ISSUES.value: IncidentSeverity.LOW,
        }
    )

    # The severities Cortex XSOAR has, as numbers; an override may name no other.
    XSOAR_SEVERITIES: ClassVar[tuple[float, ...]] = (
        IncidentSeverity.UNKNOWN,
        IncidentSeverity.INFO,
        IncidentSeverity.LOW,
        IncidentSeverity.MEDIUM,
        IncidentSeverity.HIGH,
        IncidentSeverity.CRITICAL,
    )

    ALIASES: ClassVar[Mapping[str, str]] = MappingProxyType({"crit": "critical", "critical": "crit"})
    # The levels a record names: an issue in `body.status`, an asset in `hasIssues`.
    LEVELS: ClassVar[frozenset[str]] = frozenset({"low", "medium", "high", "critical", "crit"})
    # What an override may name: a level or an asset health.
    RECORD_LABELS: ClassVar[frozenset[str]] = LEVELS | frozenset(health.value for health in AssetHealth)

    table: Mapping[str, float] = field(default_factory=lambda: SeverityMap.DEFAULTS)

    @staticmethod
    def label(value: Any) -> str:
        """An ASM severity as a bare token: "Critical severity" in `body.status` becomes `critical`."""
        if isinstance(value, dict):
            value = value.get("level") or value.get("name")
        if not isinstance(value, str):
            return ""
        label = value.strip().lower()
        if label.endswith(" severity"):
            label = label[: -len(" severity")].strip()
        return label

    @classmethod
    def parse(cls, raw: Any) -> "SeverityMap":
        """The default table with `label=severity` overrides applied; the severity is an XSOAR number or name."""
        table = dict(cls.DEFAULTS)
        for text in text_list(raw):
            label, severity = cls._override(text)
            table[label] = severity
            if label in cls.ALIASES:
                table[cls.ALIASES[label]] = severity
        return cls(table)

    @classmethod
    def _override(cls, text: str) -> tuple[str, float]:
        if "=" not in text:
            raise ConfigurationError(f"Invalid severity mapping entry {text!r}. Use `label=severity`, for example `medium=1`.")
        label, _, target = text.partition("=")
        label = cls.label(label)
        target = target.strip().lower()
        if not label:
            raise ConfigurationError(f"Invalid severity mapping entry {text!r}: the ASM label is empty.")
        if label not in cls.RECORD_LABELS:
            raise ConfigurationError(
                f"Invalid severity mapping entry: {label!r} is no severity an ASM record carries; "
                f"use one of {', '.join(sorted(cls.RECORD_LABELS))}."
            )
        if target in cls.NAMES:
            return label, cls.NAMES[target]
        allowed = ", ".join(str(severity) for severity in cls.XSOAR_SEVERITIES)
        try:
            numeric = float(target)
        except ValueError:
            raise ConfigurationError(
                f"Invalid severity mapping entry {text!r}: {target!r} is neither a severity name "
                f"({', '.join(sorted(cls.NAMES))}) nor one of the numbers {allowed}."
            ) from None
        # `nan` parses as a float and equals nothing, so this refuses it too.
        if numeric not in cls.XSOAR_SEVERITIES:
            raise ConfigurationError(
                f"Invalid severity mapping entry {text!r}: {target!r} is no XSOAR severity; use one of {allowed}."
            )
        return label, int(numeric) if numeric.is_integer() else numeric

    @classmethod
    def asset_pin(cls, setting: Any) -> float | None:
        """The severity every asset incident is pinned to; None to follow the health label."""
        mode = (setting or AssetSeverityMode.BY_FINDINGS).strip().lower()
        Vocabulary.of(AssetSeverityMode).choose(mode, "`Asset incident severity`")
        return None if mode == AssetSeverityMode.BY_FINDINGS else cls.NAMES[mode]

    def severity(self, label: str) -> float:
        return self.table.get(label, IncidentSeverity.UNKNOWN)


@dataclass(frozen=True)
class LookalikeSeverity:
    """The severity of a look-alike domain incident: `active` for an active domain, else `level`, else the asset severity."""

    DISPLAY: ClassVar[str] = "`Look-alike domain severity`"
    ACTIVE_PREFIX: ClassVar[str] = "Active:"
    ANSWERING: ClassVar[range] = range(200, 400)

    level: float | None = None
    active: float | None = None

    @classmethod
    def from_setting(cls, value: Any) -> "LookalikeSeverity":
        chosen = Vocabulary.options(LookalikeSeverityChoice, value, cls.DISPLAY)
        actives = [choice for choice in chosen if choice.startswith(cls.ACTIVE_PREFIX)]
        levels = [choice for choice in chosen if choice not in actives]
        for kind, selected in (("every look-alike domain", levels), ("an active look-alike domain", actives)):
            if len(selected) > 1:
                ordered = [choice for choice in LookalikeSeverityChoice if choice in selected]
                raise ConfigurationError(f"{cls.DISPLAY} takes one level for {kind}; got {', '.join(ordered)}.")
        level = next((choice for choice in levels if choice is not LookalikeSeverityChoice.AS_OTHER_ASSETS), None)
        return cls(
            level=SeverityMap.NAMES[level.lower()] if level else None,
            active=SeverityMap.NAMES[actives[0].removeprefix(cls.ACTIVE_PREFIX).strip().lower()] if actives else None,
        )

    @classmethod
    def is_active(cls, parsed: Mapping[str, Any]) -> bool:
        status = clean_text(parsed.get("typosquat_http_status"))
        answers = status.isdecimal() and int(status) in cls.ANSWERING
        return answers or bool(parsed.get("typosquat_threats") or parsed.get("typosquat_mx"))

    def severity(self, parsed: Mapping[str, Any], asset_severity: float) -> float:
        if self.active is not None and self.is_active(parsed):
            return self.active
        return self.level if self.level is not None else asset_severity


@dataclass(frozen=True)
class NameTemplate:
    """An incident-name template, rendered from a parsed record."""

    text: str

    class _NoneSafe(dict):
        """A `format_map` mapping that renders a missing or None value as empty.

        It overrides `__getitem__` because `__missing__` never sees a key whose value is None.
        """

        def __getitem__(self, key: str) -> Any:
            value = self.get(key)
            return "" if value is None else value

    # What `str.format` raises for a template it cannot render.
    FORMAT_ERRORS: ClassVar[tuple[type[Exception], ...]] = (KeyError, IndexError, ValueError, AttributeError, TypeError)
    # A literal that only joins two placeholders: spaces around at most one punctuation mark.
    JOINER: ClassVar[re.Pattern[str]] = re.compile(r"\s*[-:|/,;]?\s*")

    def render(self, values: Mapping[str, Any], fallback: str) -> str:
        """The rendered name; `fallback` when the template is empty, invalid or renders only separators.

        An empty field drops the joiner beside it: `{type} - {asset}:{port_text}` renders `type - asset` without a port.
        """
        if not self.text:
            return fallback
        try:
            rendered = "".join(self._pieces(values))
        except self.FORMAT_ERRORS as exc:
            demisto.debug(f"[GIBASM] incident name template {self.text!r} is invalid: {exc}")
            return fallback
        return rendered.strip(" -|/:") or fallback

    def _pieces(self, values: Mapping[str, Any]) -> Iterator[str]:
        """The literals and rendered placeholders in order, without the joiner next to an empty field.

        An empty field drops the joiner before it, or the joiner after it when there is none before.
        """
        safe = self._NoneSafe(values)
        skip_joiner = False
        for literal, placeholder in self.parts(self.text):
            if skip_joiner and self.JOINER.fullmatch(literal):
                literal = ""
            skip_joiner = False
            if placeholder is None:
                yield literal
                continue
            text = f"{{{placeholder}}}".format_map(safe)
            if text:
                yield literal + text
            elif literal and self.JOINER.fullmatch(literal):
                continue
            else:
                yield literal
                skip_joiner = True

    def check(self, field_name: str, values: Mapping[str, Any]) -> None:
        """Refuse a template that names a field `values` lacks or that cannot be rendered from them.

        `render` treats an unknown field as empty, so only this check catches a misspelled placeholder.
        """
        if not self.text:
            return
        try:
            parts = self.parts(self.text)
        except ValueError:
            raise ConfigurationError(f"{field_name} cannot be rendered: a `{{` or `}}` is unpaired.") from None
        safe = self._NoneSafe(values)
        for _, placeholder in parts:
            if placeholder is None:
                continue
            root = self.root(placeholder)
            if root not in values:
                raise ConfigurationError(f"{field_name} cannot be rendered: {{{root}}} is not a placeholder.")
            try:
                f"{{{placeholder}}}".format_map(safe)
            except self.FORMAT_ERRORS:
                raise ConfigurationError(f"{field_name} cannot be rendered: {{{placeholder}}} is not a placeholder.") from None

    @staticmethod
    def parts(text: str) -> list[tuple[str, str | None]]:
        """The template as `(literal, placeholder)` pairs, the placeholder as written inside its braces; None after the last."""
        parts: list[tuple[str, str | None]] = []
        for literal, name, spec, conversion in Formatter().parse(text):
            if name is None:
                parts.append((literal, None))
                continue
            placeholder = name + (f"!{conversion}" if conversion else "") + (f":{spec}" if spec else "")
            parts.append((literal, placeholder))
        return parts

    @staticmethod
    def root(placeholder: str) -> str:
        """The field a placeholder reads: `asset` for `asset`, `asset.name`, `asset[0]` and `asset!r`."""
        return re.split(r"[.\[!:]", placeholder, maxsplit=1)[0]

    @classmethod
    def placeholders(cls, text: str) -> list[str]:
        """The fields a template names, by root, each once and in order."""
        names = (cls.root(placeholder) for _, placeholder in cls.parts(text) if placeholder)
        return list(dict.fromkeys(names))


@dataclass(frozen=True)
class PortalSection:
    """A collection's page in the ASM portal and the query parameter that opens one record on it."""

    path: str
    id_param: str


@dataclass(frozen=True)
class PortalLink:
    """A record's link into the ASM portal, rendered from a template.

    A link with an empty value is left out: without a company ID the portal would open the wrong page.
    """

    DEFAULT_TEMPLATE: ClassVar[str] = "{base}/{section}?companyId={company_id}&{id_param}={id}"

    base_url: str = DEFAULT_BASE_URL
    template: str = DEFAULT_TEMPLATE

    @classmethod
    def from_params(cls, params: Mapping[str, Any], base_url: str) -> "PortalLink":
        template = params.get("portal_link_template")
        portal_url = (params.get("portal_url") or base_url or "").strip().rstrip("/")
        return cls(
            # The documented URL ends in an API path, which opens no portal page.
            base_url=ConnectionSettings.API_PATH.sub("", portal_url),
            # Absent means the default; cleared means no link.
            template=cls.DEFAULT_TEMPLATE if template is None else str(template).strip(),
        )

    def link(self, section: PortalSection, record_id: str, company_id: str) -> str:
        if not self.base_url or not self.template:
            return ""
        values = self._values(self.base_url, section, record_id, company_id)
        try:
            if any(name in values and not values[name] for name in NameTemplate.placeholders(self.template)):
                return ""
            return self.template.format(**values)
        except NameTemplate.FORMAT_ERRORS as exc:
            demisto.debug(f"[GIBASM] portal link template {self.template!r} is invalid: {exc}")
            return ""

    def check(self) -> None:
        """Refuse a template that cannot render a record's link."""
        values = self._values(DEFAULT_BASE_URL, PortalSection("issues", "issueId"), "record-id", "company-id")
        NameTemplate(self.template).check("`Portal link template`", values)

    @staticmethod
    def _values(base_url: str, section: PortalSection, record_id: str, company_id: str) -> dict[str, str]:
        return {
            "base": base_url,
            "section": section.path,
            "id_param": section.id_param,
            "id": quote(record_id, safe=""),
            "company_id": quote(company_id, safe=""),
        }


@dataclass(frozen=True)
class LeakDisclosure:
    """Leaked credential rows under one disclosure mode, wherever they are copied.

    Every copy follows the mode and a command can only make it stricter, so no path gets around the setting.
    """

    CREDENTIAL_KEYS: ClassVar[frozenset[str]] = frozenset({"login", "password"})
    # From the mode that discloses the most to the one that discloses the least.
    STRICTNESS: ClassVar[tuple[LeakRecordsMode, ...]] = (
        LeakRecordsMode.FULL,
        LeakRecordsMode.SIGNATURE,
        LeakRecordsMode.REDACTED,
        LeakRecordsMode.OMIT,
    )
    MASK_CHARACTER: ClassVar[str] = "*"

    mode: LeakRecordsMode = LeakRecordsMode.SIGNATURE

    @classmethod
    def from_setting(cls, value: Any, field_name: str = "`Leaked credential rows`") -> "LeakDisclosure":
        mode = (value or LeakRecordsMode.SIGNATURE).strip().lower()
        return cls(LeakRecordsMode(Vocabulary.of(LeakRecordsMode).choose(mode, field_name)))

    @property
    def is_full(self) -> bool:
        return self.mode == LeakRecordsMode.FULL

    @property
    def keeps_logins(self) -> bool:
        return self.mode in (LeakRecordsMode.FULL, LeakRecordsMode.SIGNATURE)

    def password(self, value: Any) -> str:
        text = clean_text(value)
        if not text or self.is_full:
            return text
        return f"<pwd:len={len(text)},stars={text.count(self.MASK_CHARACTER)}>"

    def narrowed_by(self, requested: "LeakDisclosure") -> "LeakDisclosure":
        """The stricter of this mode and `requested`: a call can withhold more than the instance, never less."""
        return requested if self.STRICTNESS.index(requested.mode) > self.STRICTNESS.index(self.mode) else self

    @staticmethod
    def row_count(body: Mapping[str, Any]) -> int | None:
        """How many credential rows a record carries; None when it does not say."""
        for key in ("leaksCount", "count"):
            value = body.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                return value
        rows = body.get("leaks")
        return len(rows) if isinstance(rows, list) else None

    def rows(self, rows: Any) -> list[dict[str, str]]:
        if self.mode == LeakRecordsMode.OMIT or not isinstance(rows, list):
            return []
        rendered: list[dict[str, str]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            entry = {
                "domain": clean_text(row.get("domain")),
                "leak_name": clean_text(row.get("leak_name")),
                "date": clean_text(row.get("date")),
            }
            if self.keeps_logins:
                entry["login"] = clean_text(row.get("login"))
                entry["password"] = self.password(row.get("password"))
            rendered.append(entry)
        return rendered

    def identifiers(self, rows: Any) -> dict[str, list[str]]:
        """The logins and hosts the credential rows name, each once, for a playbook to act on."""
        logins: dict[str, None] = {}
        hosts: dict[str, None] = {}
        if self.mode != LeakRecordsMode.OMIT and isinstance(rows, list):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                host = clean_text(row.get("domain"))
                if host:
                    hosts[host] = None
                if self.keeps_logins:
                    login = clean_text(row.get("login"))
                    if login:
                        logins[login] = None
        return {"leak_logins": list(logins), "leak_domains": list(hosts)}

    def raw(self, node: Any) -> Any:
        """A copy of a raw payload with every credential row under the mode; the payload itself under `full`.

        A `leaks` list is rewritten as `rows` writes it; any other row is found by its `login` or `password` key.
        """
        return node if self.is_full else self._masked(node, rewrites_leaks=True)

    def evidence_answer(self, node: Any) -> Any:
        """A copy of an evidence answer with every credential row under the mode; the answer itself under `full`.

        A row is any object with a `login` or `password` key, at any depth. The answers vary in shape,
        so masking by position would let a password through.
        """
        return node if self.is_full else self._masked(node, rewrites_leaks=False)

    def _masked(self, node: Any, rewrites_leaks: bool) -> Any:
        if isinstance(node, list):
            return [self._masked(element, rewrites_leaks) for element in node if not self._withholds(element)]
        if isinstance(node, dict):
            row = self._credential_row(node) if self._is_credential_row(node) else node
            return {
                key: self._leaks(value) if rewrites_leaks and key == "leaks" else self._masked(value, rewrites_leaks)
                for key, value in row.items()
                if not self._withholds(value)
            }
        return node

    def _leaks(self, value: Any) -> Any:
        """A record's `leaks` in a raw payload; a value with data but no readable row, or an object under `omit`, becomes `[]`."""
        if isinstance(value, list):
            return self.rows(value)
        if isinstance(value, dict) and self.mode != LeakRecordsMode.OMIT:
            return self._masked(value, rewrites_leaks=True)
        return [] if KeyMask.holds_data(value) else value

    def _is_credential_row(self, node: Any) -> TypeGuard[dict[str, Any]]:
        return isinstance(node, dict) and not self.CREDENTIAL_KEYS.isdisjoint(node)

    def _withholds(self, node: Any) -> bool:
        return self.mode == LeakRecordsMode.OMIT and self._is_credential_row(node)

    def _credential_row(self, row: Mapping[str, Any]) -> dict[str, Any]:
        if self.keeps_logins:
            return {key: self.password(value) if key == "password" else value for key, value in row.items()}
        return {key: value for key, value in row.items() if key not in self.CREDENTIAL_KEYS}


@dataclass(frozen=True)
class CredentialRowLimit:
    """How many credential rows of a record are copied: the first `maximum`; `0` copies every row.

    A mass leak has thousands of rows. The count and the logins and hosts are still taken from every row.
    """

    DEFAULT: ClassVar[int] = 1000
    DISPLAY: ClassVar[str] = "Maximum credential rows per record"

    maximum: int = DEFAULT

    @classmethod
    def from_setting(cls, value: Any) -> "CredentialRowLimit":
        maximum = whole_number(value, f"`{cls.DISPLAY}`")
        if maximum is None:
            return cls()
        if maximum < 0:
            raise ConfigurationError(f"`{cls.DISPLAY}` must be 0 or greater; got {maximum}.")
        return cls(maximum)

    def kept(self, rows: Any) -> Any:
        """The first `maximum` entries of a `leaks` list or object; any other value unchanged."""
        if not self.maximum:
            return rows
        if isinstance(rows, list):
            return rows[: self.maximum]
        if isinstance(rows, dict):
            return dict(list(rows.items())[: self.maximum])
        return rows

    def left_out(self, rows: Any) -> int:
        """How many rows the parsed record loses to the limit: the objects past the first `maximum` of a `leaks` list.

        A `leaks` object and an entry that is not an object parse to no row, so they do not count.
        """
        if not self.maximum or not isinstance(rows, list):
            return 0
        return sum(1 for row in rows[self.maximum :] if isinstance(row, dict))

    def payload(self, node: Any) -> Any:
        """A copy of a raw payload with every `leaks` in it, at any depth, cut to the limit."""
        return self._cut(node) if self.maximum else node

    def _cut(self, node: Any) -> Any:
        if isinstance(node, list):
            return [self._cut(element) for element in node]
        if isinstance(node, dict):
            return {key: self.kept(value) if key == "leaks" else self._cut(value) for key, value in node.items()}
        return node


class KeyMask:
    """Masks personal data by the key that carries it, at any depth of a payload, whatever the value looks like."""

    MASK: ClassVar[str] = "[masked]"

    @classmethod
    def apply(cls, node: Any, keys: frozenset[str]) -> Any:
        """A copy of `node` with every value under `keys` replaced by `MASK`, unless it holds no data."""
        if isinstance(node, list):
            return [cls.apply(element, keys) for element in node]
        if isinstance(node, dict):
            return {
                key: (cls.MASK if cls.holds_data(value) else value) if key in keys else cls.apply(value, keys)
                for key, value in node.items()
            }
        return node

    @staticmethod
    def holds_data(value: Any) -> bool:
        """Whether a value holds data: a non-empty list or object, or text that is not a placeholder."""
        if isinstance(value, list | dict):
            return bool(value)
        return bool(clean_text(value))


@dataclass(frozen=True)
class RegistrantMask:
    """The registrant data an instance masks, and the keys that carry each kind.

    The registrar beside `owner` and `email` is a company and is never masked.
    """

    MASK: ClassVar[str] = KeyMask.MASK
    # Each kind's keys and the collections they are masked in; only on an asset do `owner` and `email` name a registrant.
    RECORD_KEYS: ClassVar[Mapping[RegistrantKind, tuple[frozenset[str], frozenset[str]]]] = MappingProxyType(
        {
            RegistrantKind.LOOKALIKE_DOMAINS: (frozenset({"typosqOwner"}), frozenset(Collection)),
            RegistrantKind.OWN_DOMAINS: (frozenset({"owner", "email"}), frozenset({Collection.ASSETS})),
        }
    )
    EVIDENCE_KEYS: ClassVar[frozenset[str]] = frozenset({"whois", "whoisHistory"})

    kinds: frozenset[RegistrantKind] = frozenset({RegistrantKind.LOOKALIKE_DOMAINS})

    @classmethod
    def from_setting(cls, value: Any) -> "RegistrantMask":
        """A missing setting keeps the default; an empty selection, like `None`, masks nothing."""
        if value is None:
            return cls()
        return cls(frozenset(Vocabulary.options(RegistrantKind, value, "`Mask registrant data`", none_option=True)))

    def field(self, kind: RegistrantKind, value: Any) -> str:
        text = clean_text(value)
        return self.MASK if text and kind in self.kinds else text

    def payload(self, node: Any, collection: str) -> Any:
        """A raw payload of `collection` records with every selected kind masked."""
        keys = frozenset(
            key
            for kind, (kind_keys, collections) in self.RECORD_KEYS.items()
            if kind in self.kinds and collection in collections
            for key in kind_keys
        )
        return KeyMask.apply(node, keys) if keys else node

    def evidence(self, node: Any) -> Any:
        return KeyMask.apply(node, self.EVIDENCE_KEYS) if RegistrantKind.ISSUE_EVIDENCE in self.kinds else node


@dataclass(frozen=True)
class AccountContactMask:
    """The personal data the account commands mask while `Mask account contacts` is on.

    `managerEmail` is an account manager's address. In the user log, `userId` is the API user's login
    and `x_real_ip` the address a portal sign-in came from.
    """

    MANAGER_KEYS: ClassVar[frozenset[str]] = frozenset({"managerEmail"})
    USER_LOG_KEYS: ClassVar[frozenset[str]] = frozenset({"userId", "x_real_ip"})

    enabled: bool = True

    @classmethod
    def from_setting(cls, value: Any) -> "AccountContactMask":
        return cls(flag_setting(value, "`Mask account contacts`", default=True))

    def managers(self, answer: Any) -> Any:
        return KeyMask.apply(answer, self.MANAGER_KEYS) if self.enabled else answer

    def user_log(self, answer: Any) -> Any:
        return KeyMask.apply(answer, self.USER_LOG_KEYS) if self.enabled else answer


@dataclass(frozen=True)
class RawPayloadFilter:
    """The credential row limit, the disclosure mode and the registrant mask, applied to a raw payload.

    Every raw payload the pack writes goes through it. The evidence commands skip the row limit and use their own `limit`.
    """

    disclosure: LeakDisclosure = field(default_factory=LeakDisclosure)
    registrant: RegistrantMask = field(default_factory=RegistrantMask)
    row_limit: CredentialRowLimit = field(default_factory=CredentialRowLimit)

    def apply(self, payload: Any, collection: str) -> Any:
        return self.registrant.payload(self.disclosure.raw(self.row_limit.payload(payload)), collection)

    def evidence_rows(self, rows: list[Any]) -> list[Any]:
        return self.registrant.evidence(cast(list[Any], self.disclosure.evidence_answer(rows)))

    def evidence_answer(self, answer: Any) -> Any:
        return self.registrant.evidence(self.disclosure.evidence_answer(answer))


class HostName:
    """The Cortex indicator type of a host named in an ASM record: an address, a domain name, or none.

    Only an address or a domain name fills a host field or an indicator relationship; an asset can also be a range,
    a URL, a certificate or software.
    """

    IPV4: ClassVar[str] = "IP"
    IPV6: ClassVar[str] = "IPv6"
    DOMAIN: ClassVar[str] = "Domain"
    # RFC 1123 labels and an alphabetic or punycode top-level label, so `999.1.1.1` is not a domain name.
    _LABEL: ClassVar[str] = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    DOMAIN_NAME: ClassVar[re.Pattern[str]] = re.compile(
        rf"^(?=.{{1,253}}$)(?:{_LABEL}\.)+(?:xn--[A-Za-z0-9-]{{1,59}}|[A-Za-z]{{2,63}})\.?$"
    )

    @classmethod
    def indicator_type(cls, value: Any) -> str | None:
        """`IP`, `IPv6` or `Domain` for a value that is one, None for anything else."""
        text = clean_text(value)
        if not text:
            return None
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return cls.DOMAIN if cls.DOMAIN_NAME.match(text) else None
        return cls.IPV4 if address.version == 4 else cls.IPV6

    @classmethod
    def split(cls, values: Iterable[Any]) -> dict[str, list[str]]:
        domains: dict[str, None] = {}
        addresses: dict[str, None] = {}
        for value in values:
            kind = cls.indicator_type(value)
            if kind == cls.DOMAIN:
                domains[clean_text(value)] = None
            elif kind is not None:
                addresses[clean_text(value)] = None
        return {"asset_domains": list(domains), "asset_ips": list(addresses)}


@dataclass(frozen=True)
class AttributionPath:
    """The chain of nodes ASM gives as the reason a record belongs to the company."""

    # A node type without a row here yields no identifier.
    IOC_TYPE_BUCKETS: ClassVar[Mapping[str, str]] = MappingProxyType(
        {
            "ip": "ips",
            "ipv4": "ips",
            "ipv6": "ips",
            "ip subnet": "ips",
            "domain": "domains",
            "subdomain": "domains",
            "ssl": "certificates",
            "certificate": "certificates",
        }
    )
    IOC_BUCKETS: ClassVar[tuple[str, ...]] = ("ips", "domains", "certificates")

    nodes: tuple[Mapping[str, Any], ...] = ()

    @classmethod
    def of(cls, raw: Any) -> "AttributionPath":
        if not isinstance(raw, list):
            return cls()
        return cls(tuple(node for node in raw if isinstance(node, dict)))

    def iocs(self) -> dict[str, list[str]]:
        buckets: dict[str, dict[str, None]] = {name: {} for name in self.IOC_BUCKETS}
        for node in self.nodes:
            bucket = self.IOC_TYPE_BUCKETS.get(str(node.get("type") or "").lower())
            value = clean_text(node.get("name"))
            if bucket and value:
                buckets[bucket][value] = None
        return {name: list(values) for name, values in buckets.items()}

    def graph(self) -> list[dict[str, str]]:
        """Each node's name and type; `degree`, an opaque number that is not a distance, is left out."""
        return [{"name": clean_text(node.get("name")), "type": clean_text(node.get("type"))} for node in self.nodes]


@dataclass(frozen=True)
class MentionExcerpt:
    """One line of at most `LENGTH` characters from a darkweb post, around the first mention of the asset.

    A post can run to hundreds of kilobytes and quote leaked data. A post that does not name the asset shows its opening.
    """

    LENGTH: ClassVar[int] = 300
    ELLIPSIS: ClassVar[str] = "\u2026"

    post: str
    asset: str = ""

    @classmethod
    def of(cls, message: Any, asset: Any = "") -> "MentionExcerpt":
        return cls(" ".join(clean_text(message).split()), clean_text(asset))

    @property
    def text(self) -> str:
        post = self.post
        if len(post) <= self.LENGTH:
            return post
        # Room is kept for an ellipsis at both ends.
        width = self.LENGTH - 2 * len(self.ELLIPSIS)
        found = re.search(re.escape(self.asset), post, re.IGNORECASE) if self.asset else None
        first, last = found.span() if found else (0, 0)
        start = max(0, min((first + last - width) // 2, len(post) - width))
        end = start + width
        # Each cut moves inwards to the nearest space that keeps the asset inside the excerpt.
        if start > 0 and post[start - 1] != " ":
            space = post.find(" ", start, first)
            start = start if space < 0 else space + 1
        if end < len(post) and post[end] != " ":
            space = post.rfind(" ", max(start, last), end)
            end = end if space < 0 else space
        lead = self.ELLIPSIS if start > 0 else ""
        trail = self.ELLIPSIS if end < len(post) else ""
        return f"{lead}{post[start:end].strip()}{trail}"


class FindingDetails:
    """An issue's `additionInfo` as label and text rows: known keys first in `LABELS` order, then the rest in API order.

    Values are text because their types vary by issue type: `Port` can be a number or a list of numbers and texts.
    """

    LABELS: ClassVar[Mapping[str, str]] = MappingProxyType(
        {
            "Cve": "CVE",
            "Score": "ASM score",
            "Software": "Software",
            "Version": "Version",
            "Port": "Port",
            "Exploits Count": "Known exploits",
            "Value": "Value",
            "Domain": "Domain",
            "Common": "Common name",
            "Issuer": "Issuer",
            "NotBefore": "Valid from",
            "NotAfter": "Valid until",
            "CountSSLHosts": "Hosts with this certificate",
            "Leak Name": "Leak",
            "Count": "Records",
        }
    )
    # The API marks a missing value with an em dash or a hyphen; any other text, `none` included, is kept.
    PLACEHOLDERS: ClassVar[frozenset[str]] = frozenset({"\u2014", "-"})

    @classmethod
    def rows(cls, addition_info: Any) -> list[dict[str, str]]:
        if not isinstance(addition_info, dict):
            return []
        keys = [key for key in cls.LABELS if key in addition_info]
        keys += [key for key in addition_info if key not in cls.LABELS]
        rows: list[dict[str, str]] = []
        for key in keys:
            value = cls.render(addition_info[key])
            if value:
                rows.append({"name": cls.LABELS.get(key, str(key)), "value": value})
        return rows

    @classmethod
    def render(cls, value: Any) -> str:
        if isinstance(value, bool):
            return "yes" if value else "no"
        if isinstance(value, list):
            return ", ".join(text for text in map(cls.render, value) if text)
        if isinstance(value, dict):
            pairs = ((key, cls.render(item)) for key, item in value.items())
            return "; ".join(f"{key}: {text}" for key, text in pairs if text)
        text = "" if value is None else str(value).strip()
        return "" if text in cls.PLACEHOLDERS else text


class ContentHash:
    """SHA-256 of what the fetch emits for a record, without the fields that move while the record does not.

    A change to an excluded field reaches an open incident only together with a change to a hashed field. Fields a
    setting shapes per record (close reason, masks, row limit) are hashed: where incidents are updated, a changed
    setting re-emits the records it changes, and `SourceHash` marks them unchanged in ASM.
    """

    EXCLUDED_FIELDS: frozenset[str] = frozenset(
        {
            # derived
            "title",
            "portal_link",
            "occurred",
            "gibType",
            "details",
            "summary",
            "alert_tags",
            "cve_label",
            "port_text",
            "headline",
            "asset_label",
            "count_text",
            "leak_date",
            "short_id",
            "leaks_not_copied",
            # the indicator specs
            "indicator_data",
            # raw dumps
            "evidence",
            "graph_path",
            # recency only
            "detected",
            "last_seen",
            "last_scan",
            "scanner_last_seen",
            # policy
            "skip_unchanged_updates",
            # what the fetch found about the record
            "source_unchanged",
            "outside_filters",
        }
    )

    @classmethod
    def of(cls, record: Mapping[str, Any]) -> str:
        payload = {name: cls._canonical(value) for name, value in record.items() if name not in cls.EXCLUDED_FIELDS}
        serialized = json_dumps(payload, sort_keys=True, default=str, ensure_ascii=False)
        # `surrogatepass` encodes the lone surrogate an unpaired JSON escape decodes to; strict UTF-8 refuses it.
        return hashlib.sha256(serialized.encode("utf-8", "surrogatepass")).hexdigest()

    @classmethod
    def _canonical(cls, value: Any) -> Any:
        """The value with its lists sorted: the API does not keep list order stable, and a reordering is not a change."""
        if isinstance(value, list):
            return sorted(json_dumps(cls._canonical(item), sort_keys=True, default=str) for item in value)
        if isinstance(value, dict):
            # `json_dumps(sort_keys=True)` orders the keys.
            return {key: cls._canonical(item) for key, item in value.items()}
        return value


@dataclass
class SeenCache:
    """A collection's deduplication cache: `{company: {record: "<content head>:<source head>:<day>"}}`.

    The content head tells whether what the fetch emits changed, the source head (`SourceHash`) whether ASM changed the
    record. Each read refreshes the entry, so the lookback bounds only how long a record that left the feed is remembered.
    """

    # The cache travels in `lastRun`; 64 bits suffice to compare the hashes of one record.
    HASH_LENGTH: ClassVar[int] = 16
    # Bump it with any change that moves the source hash of a record ASM did not change: what a parser emits,
    # what `ContentHash` covers, the `SourceHash` baseline. Entries of another schema lose their source head.
    SCHEMA: ClassVar[int] = 6
    # Both heads of a forgotten entry: the record's next read is a first sighting, but the cache still holds the record.
    FORGOTTEN: ClassVar[str] = "-" * HASH_LENGTH

    entries: dict[str, dict[str, str]] = field(default_factory=dict)

    @classmethod
    def load(cls, raw_cache: Any, retention_seconds: int, *, now: float | None = None, schema: Any = None) -> "SeenCache":
        """Read the persisted cache, dropping stale and malformed entries.

        An entry of another `schema` keeps only its content head: an older pack may have emitted the record differently.
        """
        if retention_seconds <= 0 or not isinstance(raw_cache, dict):
            return cls()
        oldest_day = cls.day_of((time.time() if now is None else now) - retention_seconds)
        keeps_sources = schema == cls.SCHEMA
        cache = cls()
        for company_id, records in raw_cache.items():
            kept = cls._fresh_entries(records, oldest_day, keeps_sources)
            if kept:
                cache.entries[str(company_id)] = kept
        return cache

    @classmethod
    def _fresh_entries(cls, records: Any, oldest_day: int, keeps_sources: bool) -> dict[str, str]:
        """The entries from `oldest_day` on, as `<content>:<source>:<day>` or `<content>:<day>`.

        A forgotten entry holds no hash, so it keeps both heads under any schema.
        """
        kept: dict[str, str] = {}
        if not isinstance(records, dict):
            return kept
        for record_id, entry in records.items():
            if not isinstance(entry, str):
                continue
            *heads, day = entry.split(":")
            if not 1 <= len(heads) <= 2 or not all(heads) or not day.isdigit() or int(day) < oldest_day:
                continue
            kept[str(record_id)] = entry if keeps_sources or heads[0] == cls.FORGOTTEN else f"{heads[0]}:{day}"
        return kept

    @staticmethod
    def retention_seconds(lookback_days: int) -> int:
        """How long an entry is kept; zero turns the cache off."""
        if lookback_days <= 0:
            return 0
        return lookback_days * SECONDS_IN_DAY

    @staticmethod
    def day_of(moment: float) -> int:
        return int(moment // SECONDS_IN_DAY)

    @classmethod
    def entry(cls, content_hash: str, source_hash: str, day: int) -> str:
        return f"{content_hash[: cls.HASH_LENGTH]}:{source_hash[: cls.HASH_LENGTH]}:{day}"

    @staticmethod
    def hash_of(entry: str) -> str:
        return entry.partition(":")[0]

    @staticmethod
    def source_of(entry: str) -> str | None:
        """The entry's source head; None for a `<content>:<day>` entry."""
        heads = entry.split(":")[:-1]
        return heads[1] if len(heads) == 2 else None

    @classmethod
    def source_unchanged(cls, previous: str | None, entry: str) -> bool:
        """Whether the content head moved while the source head did not; an entry without a source head counts as not moved."""
        if previous is None or cls.hash_of(previous) == cls.hash_of(entry):
            return False
        source = cls.source_of(previous)
        return source is None or source == cls.source_of(entry)

    def lookup(self, company_id: str, record_id: str) -> str | None:
        return self.entries.get(company_id, {}).get(record_id)

    @staticmethod
    def without(raw_cache: Any, record_ids: frozenset[str]) -> Any:
        """The raw `lastRun` cache without the entries of `record_ids`, in every company."""
        if not isinstance(raw_cache, dict):
            return raw_cache
        return {
            company_id: {record_id: entry for record_id, entry in records.items() if record_id not in record_ids}
            if isinstance(records, dict)
            else records
            for company_id, records in raw_cache.items()
        }

    @classmethod
    def forgetting(cls, raw_cache: Any, record_ids: frozenset[str]) -> Any:
        """The raw `lastRun` cache with the entries of `record_ids` forgotten; each keeps its day, so it ages out as before."""
        if not isinstance(raw_cache, dict):
            return raw_cache
        return {
            company_id: {
                record_id: f"{cls.FORGOTTEN}:{cls.FORGOTTEN}:{entry.rpartition(':')[2]}"
                if record_id in record_ids and isinstance(entry, str)
                else entry
                for record_id, entry in records.items()
            }
            if isinstance(records, dict)
            else records
            for company_id, records in raw_cache.items()
        }

    def merge(self, company_id: str, staged: Mapping[str, str], released: Iterable[str] = ()) -> None:
        records = self.entries.setdefault(company_id, {})
        records.update(staged)
        for record_id in released:
            records.pop(record_id, None)
        if not records:
            del self.entries[company_id]

    def describe(self) -> str:
        """The cache's size in `lastRun`, for the log."""
        records = sum(len(entries) for entries in self.entries.values())
        size = len(json_dumps(self.entries, separators=(",", ":"), ensure_ascii=False))
        return f"{records} record(s) of {len(self.entries)} company(ies), {size} bytes"


@dataclass
class SeenCacheBatch:
    """One company's writes to the deduplication cache, published only when its fetch succeeds.

    A fetch that raises discards its incidents; had its writes reached the shared cache, those records would never be emitted.
    """

    cache: SeenCache
    company_id: str
    entries: dict[str, str] = field(default_factory=dict)
    released: set[str] = field(default_factory=set)

    def lookup(self, record_id: str) -> str | None:
        """The staged or published entry; None when the cache holds none or this fetch released it."""
        if record_id in self.released:
            return None
        return self.entries.get(record_id) or self.cache.lookup(self.company_id, record_id)

    def stage(self, record_id: str, entry: str) -> str | None:
        """Stage an entry and return the one it replaces; None for a new record."""
        previous = self.lookup(record_id)
        self.released.discard(record_id)
        self.entries[record_id] = entry
        return previous

    def release(self, record_id: str) -> None:
        """Stage the removal of the record's entry; it takes effect on `publish`."""
        self.entries.pop(record_id, None)
        self.released.add(record_id)

    def publish(self) -> None:
        self.cache.merge(self.company_id, self.entries, self.released)


@dataclass(frozen=True)
class FeedQuery:
    """One feed request, as the ciaops request model and as a JSON body.

    The issue booleans are sent only when true: the API reads `false` as unset.
    """

    company_id: str
    date_from: str | None = None
    date_to: str | None = None
    count: int | None = None
    status: list[str] | None = None
    asset_type: list[str] | None = None
    category: list[str] | None = None
    filter_string: str | None = None
    manual_review: bool | None = None
    active_scan: bool | None = None
    manual_severity: bool | None = None
    cloud_issue: bool | None = None
    test_name: list[str] | None = None
    exceeded_asset: bool | None = None
    severity: list[str] | None = None
    asset_discovered: list[str] | None = None
    asset_status: list[str] | None = None
    discover: list[str] | None = None
    has_issues: list[str] | None = None

    def to_params(self) -> ASMRequestParams:
        """The SDK request model, which validates the enumerated filters.

        The SDK does not know the `discover` value `integration`, so it is set after validation with `ignore_validation`.
        That also skips the SDK's checks of the collection name and the dates, which the pack builds itself.
        """
        discover = self.discover or []
        sdk_discover = [value for value in discover if value in ApiVocabulary.SDK_ASSET_DISCOVER]
        checked = self._params(sdk_discover)
        if sdk_discover == discover:
            return checked
        return replace(checked, discover=discover, ignore_validation=True)

    def _params(self, discover: list[str]) -> ASMRequestParams:
        return ASMRequestParams(
            company_id=self.company_id,
            date_from=self.date_from,
            date_to=self.date_to,
            count=self.count,
            status=self.status or None,
            type=self.asset_type or None,
            category=self.category or None,
            filter_string=self.filter_string or None,
            manual_review=self.manual_review or None,
            active_scan=self.active_scan or None,
            manual_severity=self.manual_severity or None,
            cloud_issue=self.cloud_issue or None,
            test_name=self.test_name or None,
            exceeded_asset=self.exceeded_asset or None,
            severity=self.severity or None,
            asset_discovered=self.asset_discovered or None,
            asset_status=self.asset_status or None,
            discover=discover or None,
            has_issues=self.has_issues or None,
        )

    def to_body(self) -> dict[str, Any]:
        """The JSON body, under the SDK's wire names; the caller adds the cursor.

        The dates go on every page: the server reads a cursor page without them against its default window.
        """
        request_params = self.to_params()
        body: dict[str, Any] = {"companyId": request_params.company_id}
        if request_params.date_from:
            body["dateFrom"] = request_params.date_from
        if request_params.date_to:
            body["dateTo"] = request_params.date_to
        if request_params.count:
            body["count"] = request_params.count

        for field_name, body_key in ASMRequestConsts.BODY_FIELD_MAP.items():
            value = getattr(request_params, field_name)
            if value is None:
                continue
            if isinstance(value, list | str) and not value:
                continue
            body[body_key] = value
        return body


class FeedPage:
    """Reads a feed page: its records in either envelope, its count and its cursor."""

    # Grouping buckets carry the company identity that leak records omit.
    COMPANY_CONTEXT_KEYS: tuple[str, ...] = ("companyName", "companyWebsite", "clientId", "clientName")
    # Assets nest deepest, by type and then status; a deeper or circular body yields no record.
    MAX_DEPTH: ClassVar[int] = 3

    @classmethod
    def flatten(cls, raw_items: Any) -> list[dict[str, Any]]:
        """A page's `items` as a flat record list, from a list or from the form nested by company.

        The nested form keeps the company only in its grouping key (leak records carry no `companyId`), and
        `ASMParser.records` drops it, so each record gets it here.
        """
        records: list[dict[str, Any]] = []
        if isinstance(raw_items, dict):
            for company_id, bucket in raw_items.items():
                context: dict[str, Any] = {"companyId": company_id}
                if isinstance(bucket, dict):
                    for key in cls.COMPANY_CONTEXT_KEYS:
                        if bucket.get(key):
                            context[key] = bucket[key]
                    cls._collect(bucket.get("items", bucket), context, records)
                else:
                    cls._collect(bucket, context, records)
            return records
        cls._collect(raw_items, {}, records)
        return records

    @classmethod
    def _collect(cls, node: Any, context: dict[str, Any], records: list[dict[str, Any]], depth: int = 0) -> None:
        if depth > cls.MAX_DEPTH:
            return
        if isinstance(node, list):
            for element in node:
                if isinstance(element, dict):
                    records.append({**context, **element})
                elif isinstance(element, list):
                    cls._collect(element, context, records, depth + 1)
            return
        if isinstance(node, dict):
            for value in node.values():
                cls._collect(value, context, records, depth + 1)

    @staticmethod
    def count_total(value: Any) -> int | None:
        """The total in a page's `count`, which the feeds send as `"<served> of <total>"`; an integer is a page size."""
        if isinstance(value, str) and " of " in value:
            _, _, total = value.partition(" of ")
            if total.strip().isdigit():
                return int(total)
        return None

    @staticmethod
    def count_progress(value: Any) -> tuple[int, int] | None:
        """A page's `count` as `(served, total)`, served counted from the window's newest record; None for any other form."""
        if isinstance(value, str):
            served, separator, total = value.partition(" of ")
            if separator and served.strip().isdigit() and total.strip().isdigit():
                return int(served), int(total)
        return None

    @staticmethod
    def normalize_cursor(value: Any) -> Any:
        """The cursor as the API types it: an integer when it is all digits; None when blank."""
        if isinstance(value, str):
            text = value.strip()
            if not text:
                return None
            return int(text) if text.isdigit() else text
        return value


class ApiPayload:
    """Readers for the answers of the endpoints other than the feeds."""

    @staticmethod
    def items(payload: Any) -> list[Any]:
        """Normalize the API's `[...]`, `{"items": [...]}` and bare-object shapes."""
        if isinstance(payload, dict):
            payload = payload.get("items", payload)
        if isinstance(payload, list):
            return payload
        # An empty object means no records, not one blank record.
        return [payload] if payload else []

    @staticmethod
    def company_log_rows(payload: Any) -> list[dict[str, Any]]:
        """Rows of a `companies/logs` response, each carrying its company."""
        rows: list[dict[str, Any]] = []
        items = payload.get("items") if isinstance(payload, dict) else None
        if not isinstance(items, dict):
            return rows
        for company_id, bucket in items.items():
            if not isinstance(bucket, dict):
                continue
            for entry in bucket.get("logs") or []:
                if isinstance(entry, dict):
                    rows.append({"companyId": company_id, "companyName": bucket.get("companyName"), **entry})
        return rows

    @staticmethod
    def file_extension(content: bytes) -> str:
        if content[:1] in (b"{", b"["):
            return ".json"
        return ".bin"


@dataclass(frozen=True)
class AdminWriteResponse:
    """An administration endpoint's answer to a write: a refusal, or the record it acknowledged."""

    REFUSAL_TEXT_LIMIT: ClassVar[int] = 500
    # 207 is a bulk request applied in part.
    ACCEPTED_STATUSES: ClassVar[tuple[int, ...]] = (200, 207)

    body: Any

    @property
    def envelope(self) -> Mapping[str, Any]:
        return self.body if isinstance(self.body, dict) else {}

    def refusal(self, *, bulk: bool = False, status: int | None = None) -> str | None:
        """Why the API refused the write, in its words; None when the body acknowledges it.

        A bulk create's `errors` list the companies it refused, and refuse the request only when they name a field.
        A `status` outside `ACCEPTED_STATUSES` refuses the write even when the body acknowledges it.
        """
        reason = self._body_reason(bulk)
        if reason is None and status is not None and status not in self.ACCEPTED_STATUSES:
            return f"HTTP {status}: {self._excerpt()}"
        return reason

    def _excerpt(self) -> str:
        text = self.body if isinstance(self.body, str) else json_dumps(self.body, default=str)
        return text.strip()[: self.REFUSAL_TEXT_LIMIT] or "an empty answer"

    def _body_reason(self, bulk: bool) -> str | None:
        """The refusal the body states; None when it states none."""
        if not isinstance(self.body, dict):
            return self._excerpt()
        for key in ("error", "message"):
            reason = self.body.get(key)
            if isinstance(reason, str) and reason.strip():
                return reason.strip()[: self.REFUSAL_TEXT_LIMIT]
        detail = self.body.get("detail")
        if detail:
            return (detail if isinstance(detail, str) else json_dumps(detail, default=str))[: self.REFUSAL_TEXT_LIMIT]
        errors = self.body.get("errors")
        listed: list[Any] = errors if isinstance(errors, list) else []
        field_errors = [
            f"{entry['field']}: {entry.get('message')}" for entry in listed if isinstance(entry, dict) and entry.get("field")
        ]
        if field_errors:
            return "; ".join(field_errors)
        if listed and not bulk:
            return "; ".join(self._entry_text(entry) for entry in listed)
        return None

    @staticmethod
    def _entry_text(entry: Any) -> str:
        if isinstance(entry, dict):
            return ", ".join(f"{key}: {value}" for key, value in entry.items())
        return str(entry)

    def record(self, *id_keys: str) -> dict[str, Any]:
        """The record in `result`, with its ID copied to `id` and the answer's `status` as `response_status`.

        The context merges it into the entry the list commands keep under that `id`, where `status` is the record's own.
        """
        body = self.envelope
        result = body.get("result")
        record: dict[str, Any] = dict(result) if isinstance(result, dict) else {}
        for key in (*id_keys, "id"):
            if record.get(key):
                record["id"] = record[key]
                break
        if body.get("status") is not None:
            record["response_status"] = body["status"]
        return record

    def created(self) -> list[dict[str, Any]]:
        """The companies a bulk create lists under `items` or `result`, each bare or wrapped in its own `result`."""
        body = self.envelope
        return [
            entry["result"] if isinstance(entry.get("result"), dict) else entry
            for entry in body.get("items") or body.get("result") or []
            if isinstance(entry, dict)
        ]

    def entry_errors(self) -> list[dict[str, Any]]:
        """The per-company refusals of a bulk create."""
        return [entry for entry in self.envelope.get("errors") or [] if isinstance(entry, dict)]


@dataclass(frozen=True)
class IssueEvidence:
    """One issue's evidence, as the evidence commands report it.

    `rows` keep the incident's disclosure mode and registrant mask: credential rows are the credentials themselves.
    `served` is what the API sent, kept to count the withheld rows. `reason` is ASM's own text for an issue the bulk
    endpoint does not serve.
    """

    issue_id: Any
    category: str
    test_name: str
    supported: bool
    served: list[Any]
    rows: list[Any]
    reason: str = ""

    @classmethod
    def of_issue(cls, issue_id: Any, answer: Any, payloads: RawPayloadFilter) -> "IssueEvidence":
        payload = answer if isinstance(answer, dict) else {}
        rows = payload.get("items")
        served: list[Any] = rows if isinstance(rows, list) else []
        return cls(
            issue_id=issue_id,
            category=clean_text(payload.get("category")),
            test_name=clean_text(payload.get("testName")),
            supported=True,
            served=served,
            rows=payloads.evidence_rows(served),
        )

    @classmethod
    def of_bulk(cls, answer: Any, payloads: RawPayloadFilter) -> list["IssueEvidence"]:
        """The entries of a bulk answer: a list, a mapping by issue ID, or one entry."""
        if cls._is_entry(answer):
            return [cls._of_bulk_entry(answer, payloads)]
        raw_items = answer.get("items") if isinstance(answer, dict) else answer
        if isinstance(raw_items, dict):
            entries = [{"issueId": key, **value} if isinstance(value, dict) else value for key, value in raw_items.items()]
        else:
            entries = ApiPayload.items(answer)
        return [cls._of_bulk_entry(entry, payloads) for entry in entries if isinstance(entry, dict)]

    @staticmethod
    def _is_entry(answer: Any) -> bool:
        return isinstance(answer, dict) and "issueId" in answer and isinstance(answer.get("items"), list)

    @classmethod
    def _of_bulk_entry(cls, entry: Mapping[str, Any], payloads: RawPayloadFilter) -> "IssueEvidence":
        entry_items = entry.get("items")
        served: list[Any] = entry_items if isinstance(entry_items, list) else []
        return cls(
            issue_id=clean_text(entry.get("issueId")),
            category=clean_text(entry.get("category")),
            test_name=clean_text(entry.get("testName")),
            supported=entry.get("supported") is not False,
            served=served,
            rows=payloads.evidence_rows(served),
            reason=clean_text(entry.get("reason")),
        )

    @property
    def withheld(self) -> int:
        """How many served rows the disclosure mode keeps back."""
        return len(self.served) - len(self.rows)

    def output(self, limit: int) -> dict[str, Any]:
        """The context entry, with at most `limit` rows, and with `reason` when ASM gave one."""
        entry = {
            "issue_id": self.issue_id,
            "category": self.category,
            "test_name": self.test_name,
            "supported": self.supported,
            "count": len(self.served),
            "truncated": len(self.rows) > limit,
            "items": self.shown(limit),
        }
        if self.reason:
            entry["reason"] = self.reason
        return entry

    def shown(self, limit: int) -> list[Any]:
        """The first `limit` rows for the context and the War Room, each text bounded; the raw response keeps them whole.

        A darkweb post is untrusted and may quote third-party leaks, so only an excerpt of its opening is shown.
        """
        return [RecordParser.bounded(self._excerpted(row)) for row in self.rows[:limit]]

    @staticmethod
    def _excerpted(row: Any) -> Any:
        if isinstance(row, dict) and isinstance(row.get("message"), str):
            return {**row, "message": MentionExcerpt.of(row["message"]).text}
        return row


class RequestPacer:
    """Waits the instance's delay before each request of one run except the first.

    The API allows one request per second per account. Separate runs do not share a pacer; the 429 retry covers them.
    """

    def __init__(self, delay: float) -> None:
        self.delay = delay
        self.sent = 0

    def before_request(self) -> None:
        if self.sent and self.delay:
            time.sleep(self.delay)
        self.sent += 1


class FetchBudget:
    """The incident cap shared by every company and collection of one fetch."""

    def __init__(self, limit: int) -> None:
        self.limit = max(0, int(limit))
        self.spent = 0

    @property
    def exhausted(self) -> bool:
        """Whether the cap is reached; a limit of zero is no cap."""
        return self.exhausted_with(0)

    def exhausted_with(self, pending: int) -> bool:
        """Whether the cap is reached once `pending` uncharged incidents are counted."""
        return self.limit > 0 and self.spent + pending >= self.limit

    def consume(self, amount: int = 1) -> None:
        self.spent += amount


@dataclass
class WalkState:
    """One walk of a collection for one company: where it started and how far it got.

    `cursor` is the SDK's page cursor, only ever echoed back; `high`, the newest record instant seen, is the watermark once
    the walk completes, unless the walk is `widened`. `head_due` sends a one-request fetch to the head of the feed instead
    of the walk. A `widened` walk asks without the volatile filters to its end: its cursor is a position among the records
    that request selects.
    """

    date_from: str
    full: bool
    cursor: Any = None
    high: str | None = None
    pages: int = 0
    total: int | None = None
    served: int | None = None
    head_due: bool = False
    widened: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Any) -> "WalkState | None":
        if not isinstance(raw, dict) or not raw.get("date_from"):
            return None
        return cls(
            date_from=str(raw["date_from"]),
            full=bool(raw.get("full")),
            cursor=raw.get("cursor") or None,
            high=raw.get("high") or None,
            pages=int(raw.get("pages") or 0),
            total=cls._count(raw.get("total")),
            served=cls._count(raw.get("served")),
            head_due=bool(raw.get("head_due")),
            widened=bool(raw.get("widened")),
        )

    @staticmethod
    def _count(value: Any) -> int | None:
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    @property
    def truncated(self) -> bool:
        """Whether the last page's count reports fewer records served than the window holds."""
        return self.served is not None and self.total is not None and self.served < self.total

    def advance(self, cursor: Any, high: datetime | None) -> None:
        self.cursor = cursor
        self.pages += 1
        self.high = FeedDate.format(high) if high is not None else None


@dataclass
class WalkProgress:
    """One fetch's part of a walk: its requests, the incidents they gave and the newest feed instant among them.

    The head of the feed counts among the requests, but its incidents are kept apart: a completed walk's watermark follows
    from the walk's own records only. `stop` is why the part ended; None while it runs.
    """

    walk: WalkState
    clock: datetime
    high: datetime | None = None
    incidents: list[dict[str, Any]] = field(default_factory=list)
    head_incidents: list[dict[str, Any]] = field(default_factory=list)
    requests: int = 0
    stop: WalkStop | None = None

    @classmethod
    def of(cls, walk: WalkState, now: float) -> "WalkProgress":
        return cls(walk=walk, clock=datetime.fromtimestamp(now, tz=UTC), high=FeedDate.parse(walk.high))

    @property
    def emitted(self) -> list[dict[str, Any]]:
        return self.head_incidents + self.incidents

    def observe(self, moment: datetime | None) -> None:
        """Take a record's feed instant into `high`, capped at the clock: a future date would push every later window ahead."""
        if moment is None:
            return
        moment = min(moment, self.clock)
        if self.high is None or moment > self.high:
            self.high = moment

    def advance(self, cursor: Any) -> None:
        self.walk.advance(cursor, self.high)


@dataclass(frozen=True)
class FetchTarget:
    """One company and collection a fetch walks."""

    company_id: str
    collection: str

    def __str__(self) -> str:
        return f"{self.company_id}/{self.collection}"


@dataclass(frozen=True)
class TargetRotation:
    """The targets of one fetch in order, starting with the first one the previous fetch did not start.

    A fetch cut short by the incident budget or the time allowance stores that position, so the first companies do not
    starve the last.
    """

    targets: tuple[FetchTarget, ...]
    offset: int = 0

    @classmethod
    def of(cls, companies: Sequence[str], collections: Sequence[str], stored_offset: Any) -> "TargetRotation":
        targets = tuple(FetchTarget(company_id, collection) for company_id in companies for collection in collections)
        stored = isinstance(stored_offset, int) and not isinstance(stored_offset, bool)
        return cls(targets, stored_offset % len(targets) if stored else 0)

    def in_order(self) -> list[FetchTarget]:
        return [*self.targets[self.offset :], *self.targets[: self.offset]]

    def offset_of(self, position: int) -> int:
        """The offset that puts the target at `position` of this order first next time."""
        return (self.offset + position) % len(self.targets)


@dataclass(frozen=True)
class ConnectionSettings:
    """How an instance reaches the ASM API: URL, credentials, TLS, proxy and the dashboard and report timeout."""

    # The SDK appends `api/v1/<route>` itself, and the API documentation writes the base URL with that path.
    API_PATH: ClassVar[re.Pattern[str]] = re.compile(r"/api(?:/v\d+)?$")
    # ASM builds dashboard scores and reports on request, taking up to a quarter of an hour on a loaded platform. The default
    # leaves a command time to report a slow answer within a five-minute command timeout.
    DEFAULT_REPORT_TIMEOUT: ClassVar[int] = 270
    MAX_REPORT_TIMEOUT: ClassVar[int] = 1800
    REPORT_TIMEOUT_NAME: ClassVar[str] = "`Dashboard and report timeout (seconds)`"

    base_url: str = DEFAULT_BASE_URL
    username: str = ""
    api_key: str = field(default="", repr=False)
    proxy: bool = False
    verify: bool = True
    report_timeout: int = DEFAULT_REPORT_TIMEOUT

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "ConnectionSettings":
        """The instance's connection; a URL that is not https is refused, since the API key travels with every request."""
        credentials = params.get("credentials") or {}
        url = (params.get("url") or DEFAULT_BASE_URL).strip()
        if not url.lower().startswith("https://"):
            raise ConfigurationError(f"`GIB ASM URL` must be an https:// URL; got {url!r}.")
        return cls(
            base_url=cls.API_PATH.sub("", url.rstrip("/")),
            username=credentials.get("identifier", ""),
            api_key=credentials.get("password", ""),
            proxy=flag_setting(params.get("proxy"), "`Use system proxy settings`"),
            verify=not flag_setting(params.get("insecure"), "`Trust any certificate (not secure)`"),
            report_timeout=cls.wait_seconds(params.get("report_timeout"), cls.REPORT_TIMEOUT_NAME) or cls.DEFAULT_REPORT_TIMEOUT,
        )

    @classmethod
    def wait_seconds(cls, value: Any, name: str) -> int | None:
        """A wait in whole seconds from 1 to `MAX_REPORT_TIMEOUT`; None when it is not given."""
        seconds = whole_number(value, name)
        if seconds is not None and not 1 <= seconds <= cls.MAX_REPORT_TIMEOUT:
            raise ConfigurationError(f"{name} must be 1..{cls.MAX_REPORT_TIMEOUT}; got {seconds}.")
        return seconds


@dataclass(frozen=True)
class RequestLimits:
    """The page size ceiling and the pause between requests, shared by the fetch and the commands."""

    DEFAULT_PAGE_SIZE: ClassVar[int] = ASMRequestConsts.DEFAULT_COUNT
    # The API answers a `count` above 5000 with HTTP 400.
    MAX_PAGE_SIZE: ClassVar[int] = ASMRequestConsts.MAX_COUNT
    # The API allows one request per calendar second per account and answers a breach with a 429 without Retry-After.
    # The SDK paces its pages at half a second; this delay after each page keeps two requests out of one second.
    DEFAULT_REQUEST_DELAY: ClassVar[float] = 1.1
    MAX_REQUEST_DELAY: ClassVar[float] = 60.0

    page_size_limit: int = MAX_PAGE_SIZE
    request_delay: float = DEFAULT_REQUEST_DELAY

    def __post_init__(self) -> None:
        if not 1 <= self.page_size_limit <= self.MAX_PAGE_SIZE:
            raise ConfigurationError(f"`API page size ceiling` must be 1..{self.MAX_PAGE_SIZE}; got {self.page_size_limit}.")
        if not 0 <= self.request_delay <= self.MAX_REQUEST_DELAY:
            raise ConfigurationError(
                f"`Delay between API requests (seconds)` must be 0..{self.MAX_REQUEST_DELAY:g}; got {self.request_delay:g}."
            )

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "RequestLimits":
        return cls(page_size_limit=cls.page_size_limit_from(params), request_delay=cls.request_delay_from(params))

    @classmethod
    def page_size_limit_from(cls, params: Mapping[str, Any]) -> int:
        configured = whole_number(params.get("api_page_size_limit"), "`API page size ceiling`")
        return cls.MAX_PAGE_SIZE if configured is None else min(configured, cls.MAX_PAGE_SIZE)

    @classmethod
    def request_delay_from(cls, params: Mapping[str, Any]) -> float:
        raw: Any = params.get("rate_limit_delay")
        if raw in (None, ""):
            return cls.DEFAULT_REQUEST_DELAY
        try:
            return float(raw)
        except (TypeError, ValueError):
            raise ConfigurationError(f"`Delay between API requests (seconds)` must be a number; got {raw!r}.") from None

    def pacer(self) -> RequestPacer:
        return RequestPacer(self.request_delay)


@dataclass(frozen=True)
class IncidentPolicy:
    """What the pre-processing rule does with a record's incident, as the instance sets it.

    The rule's script reads no instance parameter, so the policy travels on every record in two incident fields no layout shows.
    """

    # The XSOAR close reason for each ASM status that ends the work on a record.
    ISSUE_CLOSE_REASONS: ClassVar[Mapping[str, str]] = MappingProxyType(
        {"solved": "Resolved", "false positive": "False Positive", "ignored": "Other"}
    )
    ASSET_CLOSE_REASONS: ClassVar[Mapping[str, str]] = MappingProxyType({"confirmed": "Resolved", "false": "False Positive"})
    CLOSABLE_ISSUE_STATUSES: ClassVar[Vocabulary] = Vocabulary.of(ISSUE_CLOSE_REASONS)
    CLOSABLE_ASSET_STATUSES: ClassVar[Vocabulary] = Vocabulary.of(ASSET_CLOSE_REASONS)
    # A solve made by a person or through the API reads back as `Manually solved`.
    STATUS_ALIASES: ClassVar[Mapping[str, str]] = MappingProxyType({"manually solved": "solved"})

    close_issue_statuses: frozenset[str] = frozenset()
    close_asset_statuses: frozenset[str] = frozenset()
    skip_unchanged_updates: bool = True

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "IncidentPolicy":
        return cls(
            close_issue_statuses=frozenset(
                cls.CLOSABLE_ISSUE_STATUSES.select_or_none(
                    params.get("close_on_issue_statuses"), "`Close the incident when the issue is`"
                )
            ),
            close_asset_statuses=frozenset(
                cls.CLOSABLE_ASSET_STATUSES.select_or_none(
                    params.get("close_on_asset_statuses"), "`Close the incident when the asset is`"
                )
            ),
            skip_unchanged_updates=flag_setting(
                params.get("skip_unchanged_updates"), "`Write only changed fields to an existing incident`", default=True
            ),
        )

    def close_reason(self, collection: str, status: Any) -> str:
        """The XSOAR close reason for a record in `status`; empty for none."""
        token = clean_text(status).lower()
        token = self.STATUS_ALIASES.get(token, token)
        if collection == Collection.ASSETS:
            return self.ASSET_CLOSE_REASONS.get(token, "") if token in self.close_asset_statuses else ""
        return self.ISSUE_CLOSE_REASONS.get(token, "") if token in self.close_issue_statuses else ""

    def stamp(self, collection: str, record: dict[str, Any]) -> dict[str, Any]:
        """The record with the close reason and the update switch added.

        The close reason is hashed: selecting a status closes the incidents of records already in it at the next full re-walk.
        """
        return {
            **record,
            "close_reason": self.close_reason(collection, record.get("status")),
            "skip_unchanged_updates": self.skip_unchanged_updates,
        }

    def with_closing_statuses(self, collection: str, chosen: list[str] | None) -> list[str] | None:
        """The operator's status filter plus the closing statuses; an empty filter, which selects every status, stays empty.

        A record that moves into a status the filter leaves out is never served again; asking for the closing statuses
        brings it back once, so the rule can close its incident.
        """
        if not chosen:
            return chosen
        closing = self.close_asset_statuses if collection == Collection.ASSETS else self.close_issue_statuses
        return sorted({*chosen, *closing})


class IndicatorType(StrEnum):
    """The options of `Create indicators`."""

    CVE = "CVE"
    LOOKALIKE_DOMAIN = "Look-alike domain"


class LookalikeVerdict(StrEnum):
    """The options of `Look-alike domain verdict`."""

    NONE = "None"
    SUSPICIOUS = "Suspicious"
    MALICIOUS = "Malicious"

    @classmethod
    def from_setting(cls, value: Any) -> "LookalikeVerdict":
        return Vocabulary.option(cls, value, "`Look-alike domain verdict`", cls.NONE)

    @property
    def reputation(self) -> str:
        """The reputation `createNewIndicator` takes for the verdict; empty for none."""
        return {LookalikeVerdict.SUSPICIOUS: "Suspicious", LookalikeVerdict.MALICIOUS: "Bad"}.get(self, "")


@dataclass(frozen=True)
class IndicatorSpec:
    """One indicator GIBASMCreateIndicators creates from an incident, with the arguments `createNewIndicator` takes.

    ASM has no vulnerability text, so a CVE's `cvedescription`, CVSS fields and published date are left to CVE enrichment.
    """

    SOURCE: ClassVar[str] = "Group-IB Attack Surface Management"
    TAG: ClassVar[str] = "Group-IB ASM"
    LOOKALIKE_TAG: ClassVar[str] = "Group-IB ASM look-alike domain"
    # The company's tag; `{}` takes its name.
    COMPANY_TAG: ClassVar[str] = "Group-IB ASM: {}"
    # A CVE is related to the host it was found on; a look-alike domain impersonates the company domain it resembles.
    CVE_RELATIONSHIP: ClassVar[str] = EntityRelationship.Relationships.RELATED_TO
    LOOKALIKE_RELATIONSHIP: ClassVar[str] = EntityRelationship.Relationships.IMPERSONATES
    MONITORING: ClassVar[str] = (
        "A look-alike domain is a domain that resembles the company's own and that someone other than the company "
        "registered. It has no verdict: monitor it and correlate on it, and block it only once someone has confirmed "
        "it is malicious."
    )
    # Under `Suspicious` or `Malicious` the verdict is the instance's setting, not a finding about the domain.
    SET_VERDICT: ClassVar[str] = (
        "A look-alike domain is a domain that resembles the company's own and that someone other than the company "
        "registered. "
        "Its verdict comes from the Look-alike domain verdict setting, which the integration instance applies to every "
        "look-alike domain it fetches; ASM reports the registration, not a confirmed threat."
    )
    # The indicator field and the parsed key that fills it. The registrar and the dates are keys of `domain` records;
    # `typosq` records may lack them.
    LOOKALIKE_FIELDS: ClassVar[tuple[tuple[str, str], ...]] = (
        ("domainname", "lookalike_domain"),
        ("registrarname", "registrar"),
        ("creationdate", "registration_date"),
        ("expirationdate", "expiration_date"),
    )

    value: str
    type: str
    description: str
    first_seen: str | None
    last_seen: str | None
    tags: tuple[str, ...] = (TAG,)
    reputation: str = ""
    fields: Mapping[str, str] = field(default_factory=dict)
    relationships: tuple[Mapping[str, str], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "type": self.type,
            "source": self.SOURCE,
            "reputation": self.reputation,
            "tags": list(self.tags),
            "description": self.description,
            "fields": dict(self.fields),
            "firstseenbysource": self.first_seen,
            "lastseenbysource": self.last_seen,
            "relationships": [dict(relationship) for relationship in self.relationships],
        }

    @classmethod
    def cves(cls, record: Mapping[str, Any], relate: bool) -> list["IndicatorSpec"]:
        """One spec per CVE ID of a vulnerability issue or a software asset, in record order.

        One CVE indicator serves every host of every company, so it carries no company, host, port, version or score:
        whichever incident wrote last would win. The linked incidents carry them.
        """
        is_asset = record.get("gibType") == Collection.ASSETS
        addition_info = record.get("addition_info")
        details: Mapping[str, Any] = addition_info if isinstance(addition_info, dict) else {}
        host = clean_text(record.get("asset"))
        software = clean_text(details.get("Software")) or clean_text(record.get("software_name"))
        company = clean_text(record.get("company_name"))
        exploits = clean_text(details.get("Exploits Count"))
        first_seen = record.get("detection_date") if is_asset else record.get("first_seen") or record.get("detected")
        last_seen = cls._latest(record.get("last_seen"), record.get("last_scan"))
        relationships = cls._related(host, relate, cls.CVE_RELATIONSHIP)
        in_software = f" in {software}" if software else ""
        found = " Each linked incident names the company, host, port and software version where it was found."
        related = " The hosts are its related indicators as well." if relationships else ""
        specs = []
        for cve in record.get("cves") or []:
            description = f"Group-IB ASM found {cve}{in_software}.{found}{related}"
            if exploits:
                description += f" Known exploits: {exploits}."
            specs.append(
                cls(
                    value=cve,
                    type="CVE",
                    description=description,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    tags=cls._tags(company),
                    relationships=relationships,
                )
            )
        return specs

    @classmethod
    def lookalike_domain(cls, record: Mapping[str, Any], verdict: LookalikeVerdict, relate: bool) -> "IndicatorSpec":
        root = clean_text(record.get("typosquat_root_domain"))
        http_status = AssetParser.http_status(record.get("typosquat_http_status"))
        observed = [f"Look-alike of {root} detected by Group-IB ASM." if root else "Look-alike domain detected by Group-IB ASM."]
        if http_status:
            observed.append("It did not answer over HTTP." if http_status == "no answer" else f"It answered HTTP {http_status}.")
        for template, key in (
            ("It redirects to {}.", "typosquat_redirect"),
            ("Its mail exchanger is {}.", "typosquat_mx"),
            ("ASM flags it as {}.", "typosquat_threats"),
        ):
            if text := clean_text(record.get(key)):
                observed.append(template.format(text))
        fields = {name: text for name, key in cls.LOOKALIKE_FIELDS if (text := clean_text(record.get(key)))}
        registrant = clean_text(record.get("typosquat_owner"))
        if registrant and registrant != RegistrantMask.MASK:
            fields["registrantname"] = registrant
        return cls(
            value=clean_text(record.get("lookalike_domain")),
            type=HostName.DOMAIN,
            description=" ".join([*observed, cls.MONITORING if verdict is LookalikeVerdict.NONE else cls.SET_VERDICT]),
            first_seen=record.get("detection_date"),
            # A look-alike's `lastSeen` is the daily scan's re-stamp of the whole corpus, not a sighting of the domain.
            last_seen=cls._latest(record.get("last_scan")),
            tags=cls._tags(clean_text(record.get("company_name")), cls.LOOKALIKE_TAG),
            reputation=verdict.reputation,
            fields=fields,
            relationships=cls._related(root, relate, cls.LOOKALIKE_RELATIONSHIP, only=HostName.DOMAIN),
        )

    @classmethod
    def _tags(cls, company: str, *kind_tags: str) -> tuple[str, ...]:
        """The pack's tag, the kind's tags and the company's tag.

        `createNewIndicator` splits the tags on commas, so a comma in the company name becomes a space.
        """
        name = " ".join(company.replace(",", " ").split())
        return (cls.TAG, *kind_tags, *([cls.COMPANY_TAG.format(name)] if name else []))

    @classmethod
    def _related(cls, host: str, relate: bool, name: str, only: str | None = None) -> tuple[Mapping[str, str], ...]:
        kind = HostName.indicator_type(host)
        if not relate or kind is None or (only is not None and kind != only):
            return ()
        return ({"name": name, "entity_b": host, "entity_b_type": kind},)

    @staticmethod
    def _latest(*values: Any) -> str | None:
        """The latest date given, spelled as the record has it; None when none parses."""
        dated = [(moment, value) for value in values if (moment := FeedDate.parse(value)) is not None]
        return max(dated, key=lambda pair: pair[0])[1] if dated else None


@dataclass(frozen=True)
class IndicatorSelection:
    """The indicator types the instance creates, their verdict and relationships, and the stamps that carry them to the incident.

    The incident types extract indicators from the two stamped fields only. `DATA_KEY` holds the specs as JSON for
    GIBASMCreateIndicators; it is not hashed, since the script runs on new incidents only.
    """

    # The parsed key each type reads, and the key the fetch stamps for the mapper.
    STAMPS: ClassVar[Mapping[IndicatorType, tuple[str, str]]] = MappingProxyType(
        {
            IndicatorType.CVE: ("cves", "indicator_cves"),
            IndicatorType.LOOKALIKE_DOMAIN: ("lookalike_domain", "indicator_lookalike_domain"),
        }
    )
    DATA_KEY: ClassVar[str] = "indicator_data"

    types: frozenset[IndicatorType] = frozenset()
    lookalike_verdict: LookalikeVerdict = LookalikeVerdict.NONE
    relate_to_assets: bool = False

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "IndicatorSelection":
        chosen = Vocabulary.options(IndicatorType, params.get("create_indicators"), "`Create indicators`", none_option=True)
        return cls(
            frozenset(chosen),
            lookalike_verdict=LookalikeVerdict.from_setting(params.get("lookalike_verdict")),
            relate_to_assets=flag_setting(params.get("relate_indicators"), "`Relate indicators to affected assets`"),
        )

    def stamp(self, record: Mapping[str, Any]) -> dict[str, Any]:
        """The record with a stamp per indicator source it carries, empty for an unselected type, and the specs under `DATA_KEY`.

        CVE IDs are sorted, so an API reordering is not a change.
        """
        stamped = dict(record)
        for kind, (source, target) in self.STAMPS.items():
            if source in record:
                stamped[target] = self._field_value(record[source]) if kind in self.types else ""
        specs = [spec.as_dict() for spec in self.specs(record)]
        stamped[self.DATA_KEY] = json_dumps(specs, ensure_ascii=False) if specs else ""
        return stamped

    def specs(self, record: Mapping[str, Any]) -> list[IndicatorSpec]:
        specs = IndicatorSpec.cves(record, self.relate_to_assets) if IndicatorType.CVE in self.types else []
        if IndicatorType.LOOKALIKE_DOMAIN in self.types and clean_text(record.get("lookalike_domain")):
            specs.append(IndicatorSpec.lookalike_domain(record, self.lookalike_verdict, self.relate_to_assets))
        return specs

    @staticmethod
    def _field_value(source: Any) -> str:
        return ", ".join(sorted(source)) if isinstance(source, list) else str(source)


@dataclass(frozen=True)
class FetchFilters:
    """The server-side filters an instance applies to the feeds it fetches."""

    DOUBLE_COUNT_MESSAGE: ClassVar[str] = (
        "`leaks/updated` returns the same records `issues/updated` returns for the Leaked Credentials "
        "category, so fetching both creates two incidents per credential leak. Fetch `issues/updated` "
        "alone, or restrict `Filter by Issue Category` to categories other than Leaked Credentials."
    )

    # Issue keys the API does not return: true on every record of a request that filters on them, unknown otherwise.
    ISSUE_FLAGS: ClassVar[Mapping[str, str]] = MappingProxyType(
        {
            "manual_review": "only_manual_review",
            "active_scan": "only_active_scan",
            "manual_severity": "only_manual_severity",
            "cloud_issue": "only_cloud_issue",
        }
    )

    issue_statuses: list[str] = field(default_factory=list)
    issue_severities: list[str] = field(default_factory=list)
    issue_categories: list[str] = field(default_factory=list)
    test_names: list[str] = field(default_factory=list)
    filter_string: str | None = None
    asset_discovered: list[str] = field(default_factory=list)
    issue_asset_status: list[str] = field(default_factory=list)
    asset_status: list[str] = field(default_factory=list)
    asset_types: list[str] = field(default_factory=list)
    asset_discover: list[str] = field(default_factory=list)
    asset_has_issues: list[str] = field(default_factory=list)
    leak_statuses: list[str] = field(default_factory=list)
    only_manual_review: bool | None = None
    only_active_scan: bool | None = None
    only_manual_severity: bool | None = None
    only_cloud_issue: bool | None = None
    only_exceeded_asset: bool | None = None

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "FetchFilters":
        return cls(
            issue_statuses=ApiVocabulary.ISSUE_STATUSES.select(params.get("issue_statuses"), "`Filter by Issue Status`"),
            issue_severities=ApiVocabulary.ISSUE_SEVERITIES.select(params.get("issue_severities"), "`Filter by Issue Severity`"),
            issue_categories=IssueCategory.select(params.get("issue_categories"), "`Filter by Issue Category`"),
            test_names=text_list(params.get("issue_test_names")),
            filter_string=(params.get("issue_filter_string") or "").strip() or None,
            asset_discovered=ApiVocabulary.ASSET_DISCOVERY.select(
                params.get("asset_discovered"), "`Filter by Asset Discovery Source (issues)`"
            ),
            issue_asset_status=ApiVocabulary.ASSET_STATUSES.select(
                params.get("issue_asset_status"), "`Filter by Asset Status (issues)`"
            ),
            asset_status=ApiVocabulary.ASSET_STATUSES.select(params.get("asset_status"), "`Filter by Asset Status (assets)`"),
            asset_types=ApiVocabulary.asset_types(params.get("asset_types"), "`Filter by Asset Type`"),
            asset_discover=ApiVocabulary.ASSET_DISCOVER.select(
                params.get("asset_discover"), "`Filter by Asset Discovery Source (assets)`"
            ),
            asset_has_issues=ApiVocabulary.ASSET_HAS_ISSUES.select(params.get("asset_has_issues"), "`Filter by Asset Health`"),
            leak_statuses=ApiVocabulary.ISSUE_STATUSES.select(params.get("leak_statuses"), "`Filter by Leak Status`"),
            only_manual_review=bool_or_none(params.get("only_manual_review"), "`Only manual-review issues`"),
            only_active_scan=bool_or_none(params.get("only_active_scan"), "`Only active-scan issues`"),
            only_manual_severity=bool_or_none(params.get("only_manual_severity"), "`Only manual-severity issues`"),
            only_cloud_issue=bool_or_none(params.get("only_cloud_issue"), "`Only cloud issues`"),
            only_exceeded_asset=bool_or_none(params.get("only_exceeded_asset"), "`Only exceeded-asset issues`"),
        )

    def issue_flags(self) -> frozenset[str]:
        """The issue keys every record of an issue fetch is known to have true."""
        return frozenset(key for key, setting in self.ISSUE_FLAGS.items() if getattr(self, setting))

    def refuse_double_count(self, collections: list[str]) -> None:
        """Refuse `leaks/updated` beside the Leaked Credentials issues: both feeds serve the same records under the same IDs."""
        if Collection.ISSUES not in collections or Collection.LEAKS not in collections:
            return
        if not self.issue_categories or IssueCategory.LEAKED_CREDENTIALS in self.issue_categories:
            raise ConfigurationError(self.DOUBLE_COUNT_MESSAGE)


@dataclass(frozen=True)
class VolatileFilters:
    """The instance's filters on values ASM changes on a record, which a full re-walk leaves off its request and applies itself.

    A record whose value leaves such a filter is not served again, so its incident would never be updated or closed. On the
    widened re-walk a record the filters leave out goes on only when the cache holds it. `selected` is keyed by `FeedQuery` field.
    """

    # The severity the record names `critical` is `crit` in the filters.
    FILTER_LEVELS: ClassVar[Mapping[str, str]] = MappingProxyType({"critical": "crit"})

    selected: Mapping[str, frozenset[str]] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.selected)

    @classmethod
    def of(cls, filters: FetchFilters) -> "VolatileFilters":
        """The volatile filters `filters` sets for the collection; none in the base class."""
        return cls()

    @classmethod
    def values(cls, parsed: Mapping[str, Any]) -> Mapping[str, str | None]:
        """The parsed record's value for each filter, in the filter's form; None where it carries none."""
        return {}

    @classmethod
    def _set(cls, fields: Mapping[str, Iterable[str]]) -> Mapping[str, frozenset[str]]:
        return {name: frozenset(values) for name, values in fields.items() if values}

    @classmethod
    def _member(cls, vocabulary: Vocabulary, value: Any) -> str | None:
        """The value lowercased; None when it is absent or not in `vocabulary`."""
        token = clean_text(value).lower()
        return token if token in vocabulary.members else None

    @classmethod
    def _level(cls, vocabulary: Vocabulary, value: Any) -> str | None:
        """A severity label, `Critical severity` or `critical`, or an asset's `clean`, in the filter's form."""
        label = SeverityMap.label(value)
        return cls._member(vocabulary, cls.FILTER_LEVELS.get(label, label))

    def widened(self, query: FeedQuery) -> FeedQuery:
        unset: dict[str, Any] = dict.fromkeys(self.selected)
        return replace(query, **unset)

    def selects(self, parsed: Mapping[str, Any]) -> bool:
        """Whether every filter selects the record's value; a record without a value is outside the filter."""
        values = self.values(parsed)
        return all(values.get(name) in chosen for name, chosen in self.selected.items())


class IssueVolatileFilters(VolatileFilters):
    """The volatile issue filters: the severity, and the status and discovery source of the asset.

    ASM lowers a CVE issue's severity days after finding it; a company list that adds an asset relabels it `manual`.
    The issue switches stay on every request: the record carries none of their flags.
    """

    @classmethod
    def of(cls, filters: FetchFilters) -> "IssueVolatileFilters":
        return cls(
            cls._set(
                {
                    "severity": filters.issue_severities,
                    "asset_status": filters.issue_asset_status,
                    "asset_discovered": filters.asset_discovered,
                }
            )
        )

    @classmethod
    def values(cls, parsed: Mapping[str, Any]) -> Mapping[str, str | None]:
        return {
            "severity": cls._level(ApiVocabulary.ISSUE_SEVERITIES, parsed.get("severity_label")),
            "asset_status": cls._member(ApiVocabulary.ASSET_STATUSES, parsed.get("asset_status")),
            "asset_discovered": cls._member(ApiVocabulary.ASSET_DISCOVERY, parsed.get("asset_discovered")),
        }


class AssetVolatileFilters(VolatileFilters):
    """The volatile asset filters: the health of the asset's findings and the source that discovered it.

    The record carries its health as `clean` or as the label of its worst finding.
    """

    @classmethod
    def of(cls, filters: FetchFilters) -> "AssetVolatileFilters":
        return cls(cls._set({"has_issues": filters.asset_has_issues, "discover": filters.asset_discover}))

    @classmethod
    def values(cls, parsed: Mapping[str, Any]) -> Mapping[str, str | None]:
        return {
            "has_issues": cls._level(ApiVocabulary.ASSET_HAS_ISSUES, parsed.get("has_issues_label")),
            "discover": cls._member(ApiVocabulary.ASSET_DISCOVER, parsed.get("discover_by")),
        }


class DeliveryChoice(StrEnum):
    """The options of `Incident delivery`."""

    AUTOMATIC = "Automatic"
    UPDATE_INCIDENTS = "Update incidents"
    ONE_ALERT_PER_RECORD = "One alert per record"

    @classmethod
    def from_setting(cls, value: Any) -> "DeliveryChoice":
        return Vocabulary.option(cls, value, "`Incident delivery`", cls.AUTOMATIC)


class IncidentDelivery(Enum):
    """How a record the fetch reads again reaches the tenant.

    `UPDATES` emits a changed record again, for the pre-processing rule to merge, close or drop. `ONCE`, for platforms
    without the rule, emits a record only when the cache takes its entry; a record read in a closing status is not
    emitted and leaves the cache, so it raises a new alert once it is active again.
    """

    UPDATES = auto()
    ONCE = auto()

    @classmethod
    def chosen(cls, choice: DeliveryChoice) -> "IncidentDelivery":
        if choice is DeliveryChoice.UPDATE_INCIDENTS:
            return cls.UPDATES
        if choice is DeliveryChoice.ONE_ALERT_PER_RECORD:
            return cls.ONCE
        return cls.of_platform()

    @staticmethod
    def platform() -> str:
        """The `platform` of `demisto.demistoVersion()`; empty when it names none.

        Not `is_platform`: only a recent CommonServerPython has it.
        """
        return str((demisto.demistoVersion() or {}).get("platform") or "")

    @classmethod
    def has_preprocessing_rule(cls) -> bool:
        """Whether the pre-processing rule installs here: not on Cortex XSIAM (`x2`) or the platform (`unified_platform`)."""
        return cls.platform() not in ("x2", "unified_platform")

    @classmethod
    def of_platform(cls) -> "IncidentDelivery":
        return cls.UPDATES if cls.has_preprocessing_rule() else cls.ONCE

    def caches(self, close_reason: str) -> bool:
        """Whether a record read with `close_reason` keeps its cache entry."""
        return self is IncidentDelivery.UPDATES or not close_reason

    def emits(self, previous: str | None, entry: str) -> bool:
        """Whether a record cached as `previous` (None when not cached) and read as `entry` is emitted."""
        if previous is None:
            return True
        return self is IncidentDelivery.UPDATES and SeenCache.hash_of(previous) != SeenCache.hash_of(entry)


@dataclass(frozen=True)
class FetchSettings:
    """The instance's fetch settings, read once per fetch."""

    DEFAULT_FIRST_FETCH: ClassVar[str] = "3 days"
    DEFAULT_MAX_INCIDENTS_PER_FETCH: ClassVar[int] = 200
    # Each read refreshes an entry, so the lookback only has to outlast the longest gap between two reads of a record.
    DEFAULT_DEDUP_LOOKBACK_DAYS: ClassVar[int] = 90
    DEFAULT_FULL_REWALK_HOURS: ClassVar[int] = 24
    # Lookback past the re-walk interval, for the re-walk's own run and the wait for its first fetch.
    REWALK_HEADROOM_HOURS: ClassVar[int] = 48
    DEFAULT_WINDOW_OVERLAP_MINUTES: ClassVar[int] = 0
    MAX_WINDOW_OVERLAP_MINUTES: ClassVar[int] = 1440
    # The largest value `Number of API requests per fetch` offers.
    MAX_REQUESTS_PER_FETCH: ClassVar[int] = 6

    first_fetch_time: str = DEFAULT_FIRST_FETCH
    max_requests: int = 1
    api_page_size: int = RequestLimits.DEFAULT_PAGE_SIZE
    max_incidents_per_fetch: int = DEFAULT_MAX_INCIDENTS_PER_FETCH
    skip_updated_incidents: bool = True
    dedup_lookback_days: int = DEFAULT_DEDUP_LOOKBACK_DAYS
    full_rewalk_hours: int = DEFAULT_FULL_REWALK_HOURS
    window_overlap_minutes: int = DEFAULT_WINDOW_OVERLAP_MINUTES
    read_feed_head: bool = True
    limits: RequestLimits = field(default_factory=RequestLimits)
    filters: FetchFilters = field(default_factory=FetchFilters)
    policy: IncidentPolicy = field(default_factory=IncidentPolicy)
    extraction: IndicatorSelection = field(default_factory=IndicatorSelection)
    delivery: IncidentDelivery = IncidentDelivery.UPDATES
    delivery_choice: DeliveryChoice = DeliveryChoice.AUTOMATIC

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "FetchSettings":
        delivery_choice = DeliveryChoice.from_setting(params.get("incident_delivery"))
        settings = cls(
            first_fetch_time=(params.get("first_fetch") or cls.DEFAULT_FIRST_FETCH).strip(),
            max_requests=cls._number(params, "max_fetch", "`Number of API requests per fetch`", 1),
            api_page_size=cls._number(params, "api_page_size", "`API page size (count)`", RequestLimits.DEFAULT_PAGE_SIZE),
            max_incidents_per_fetch=cls._number(
                params, "max_incidents_per_fetch", "`Maximum incidents per fetch`", cls.DEFAULT_MAX_INCIDENTS_PER_FETCH
            ),
            skip_updated_incidents=flag_setting(
                params.get("skip_updated_incidents"), "`Skip updated incidents (prevent duplicates)`", default=True
            ),
            dedup_lookback_days=cls._number(
                params, "dedup_lookback_days", "`Deduplication lookback (days)`", cls.DEFAULT_DEDUP_LOOKBACK_DAYS
            ),
            full_rewalk_hours=cls._number(
                params, "full_rewalk_hours", "`Full re-walk interval (hours)`", cls.DEFAULT_FULL_REWALK_HOURS
            ),
            window_overlap_minutes=cls._number(
                params, "window_overlap_minutes", "`Window overlap (minutes)`", cls.DEFAULT_WINDOW_OVERLAP_MINUTES
            ),
            read_feed_head=flag_setting(params.get("read_feed_head"), "`Read the head of the feed`", default=True),
            limits=RequestLimits.from_params(params),
            filters=FetchFilters.from_params(params),
            policy=IncidentPolicy.from_params(params),
            extraction=IndicatorSelection.from_params(params),
            delivery=IncidentDelivery.chosen(delivery_choice),
            delivery_choice=delivery_choice,
        )
        settings.validate()
        return settings

    @staticmethod
    def _number(params: Mapping[str, Any], name: str, display_name: str, default: int) -> int:
        value = whole_number(params.get(name), display_name)
        return default if value is None else value

    @property
    def dedup_enabled(self) -> bool:
        if self.delivery is IncidentDelivery.ONCE:
            return True
        return self.skip_updated_incidents and self.dedup_lookback_days > 0

    @property
    def reads_head(self) -> bool:
        """Whether a fetch that continues a pending walk first reads the head of the feed.

        Only with deduplication: without it every fetch would emit the head page again.
        """
        return self.read_feed_head and self.dedup_enabled

    @property
    def _one_alert_per_record(self) -> str:
        """Where each record raises one alert, worded by what decided it, for an error message."""
        if self.delivery_choice is DeliveryChoice.AUTOMATIC:
            return "on Cortex XSIAM and Cortex Platform"
        return f"with `Incident delivery` set to `{DeliveryChoice.ONE_ALERT_PER_RECORD}`"

    def validate(self) -> None:
        ceiling = self.limits.page_size_limit
        if not 1 <= self.api_page_size <= ceiling:
            raise ConfigurationError(f"`API page size (count)` must be 1..{ceiling}; got {self.api_page_size}.")
        if not 1 <= self.max_requests <= self.MAX_REQUESTS_PER_FETCH:
            raise ConfigurationError(
                f"`Number of API requests per fetch` must be 1..{self.MAX_REQUESTS_PER_FETCH}; got {self.max_requests}."
            )
        for value, name in (
            (self.max_incidents_per_fetch, "`Maximum incidents per fetch`"),
            (self.dedup_lookback_days, "`Deduplication lookback (days)`"),
            (self.full_rewalk_hours, "`Full re-walk interval (hours)`"),
        ):
            if value < 0:
                raise ConfigurationError(f"{name} must be 0 or greater; got {value}.")
        if not 0 <= self.window_overlap_minutes <= self.MAX_WINDOW_OVERLAP_MINUTES:
            raise ConfigurationError(
                f"`Window overlap (minutes)` must be 0..{self.MAX_WINDOW_OVERLAP_MINUTES}; got {self.window_overlap_minutes}."
            )
        if self.delivery is IncidentDelivery.ONCE and self.dedup_lookback_days < 1:
            raise ConfigurationError(
                f"`Deduplication lookback (days)` must be 1 or greater {self._one_alert_per_record}, "
                f"where the deduplication cache keeps each record to one alert; got {self.dedup_lookback_days}."
            )
        if self.dedup_enabled and self.full_rewalk_hours > 0:
            needed = math.ceil((self.full_rewalk_hours + self.REWALK_HEADROOM_HOURS) * SECONDS_IN_HOUR / SECONDS_IN_DAY)
            if self.dedup_lookback_days < needed:
                raise ConfigurationError(
                    f"`Deduplication lookback (days)` must be at least {needed} with a `Full re-walk interval (hours)` "
                    f"of {self.full_rewalk_hours}: a record that is not seen again is read only by the full re-walk, "
                    f"and the cache must still hold it then; got {self.dedup_lookback_days}."
                )
        self.first_fetch_start(time.time())

    def first_fetch_start(self, now: float) -> datetime:
        """Where a first walk starts: `Incidents first fetch` counted back from `now`.

        The value is parsed and checked against the same instant, so `now` itself passes.
        """
        base = datetime.fromtimestamp(now, tz=UTC)
        try:
            start = arg_to_datetime(
                self.first_fetch_time, settings={"TIMEZONE": "UTC", "RELATIVE_BASE": base.replace(tzinfo=None)}
            )
        except ValueError:
            start = None
        if not start:
            raise ConfigurationError(
                f"Invalid `Incidents first fetch` value: {self.first_fetch_time!r}. "
                "Use formats like `3 days`, `2024-01-01`, or `30 minutes ago`."
            )
        start = start if start.tzinfo is not None else start.replace(tzinfo=UTC)
        if start > base:
            # A window that opens after now holds no record yet, and the walk keeps its start until it reads one.
            raise ConfigurationError(
                f"`Incidents first fetch` must be in the past; got {self.first_fetch_time!r} ({FeedDate.format(start)})."
            )
        return start

    def window_start(self, newest: datetime) -> datetime:
        """The start of the window after `newest`, the newest record instant read.

        Without an overlap it is the next second: a scan stamps every record with the second it ran, so the records of
        that second were read with `newest`. An overlap starts `window_overlap_minutes` earlier, to catch records ASM adds late.
        """
        if self.window_overlap_minutes:
            return newest - timedelta(minutes=self.window_overlap_minutes)
        return newest + FeedDate.RESOLUTION


@dataclass(frozen=True)
class ParseOptions:
    """How records are parsed, as the instance sets it, and the issue flags the request filtered on.

    `request_flags` names the issue keys true on every record of the request, since it asked for those records only.
    """

    portal: PortalLink = field(default_factory=PortalLink)
    severity_map: SeverityMap = field(default_factory=SeverityMap)
    include_evidence: bool = True
    disclosure: LeakDisclosure = field(default_factory=LeakDisclosure)
    row_limit: CredentialRowLimit = field(default_factory=CredentialRowLimit)
    registrant: RegistrantMask = field(default_factory=RegistrantMask)
    account_contacts: AccountContactMask = field(default_factory=AccountContactMask)
    name_templates: Mapping[str, str] = field(default_factory=dict)
    asset_severity: float | None = None
    lookalike_severity: LookalikeSeverity = field(default_factory=LookalikeSeverity)
    request_flags: frozenset[str] = frozenset()

    @classmethod
    def from_params(cls, params: Mapping[str, Any], base_url: str) -> "ParseOptions":
        return cls(
            portal=PortalLink.from_params(params, base_url),
            severity_map=SeverityMap.parse(params.get("severity_mapping")),
            include_evidence=flag_setting(
                params.get("include_raw_evidence"), "`Include raw evidence in incidents`", default=True
            ),
            disclosure=LeakDisclosure.from_setting(params.get("leak_records_mode")),
            row_limit=CredentialRowLimit.from_setting(params.get("max_credential_rows")),
            registrant=RegistrantMask.from_setting(params.get("mask_registrant")),
            account_contacts=AccountContactMask.from_setting(params.get("mask_account_contacts")),
            name_templates={parser.COLLECTION: (params.get(parser.NAME_PARAM) or "").strip() for parser in PARSERS},
            asset_severity=SeverityMap.asset_pin(params.get("asset_incident_severity")),
            lookalike_severity=LookalikeSeverity.from_setting(params.get("lookalike_severity")),
        )

    @property
    def raw_payloads(self) -> RawPayloadFilter:
        return RawPayloadFilter(self.disclosure, self.registrant, self.row_limit)

    def rows_not_copied(self, rows: Any) -> int:
        """How many credential rows the row limit leaves out; none under `omit`, which copies no row."""
        return 0 if self.disclosure.mode == LeakRecordsMode.OMIT else self.row_limit.left_out(rows)

    def severity(self, label: str) -> float:
        return self.severity_map.severity(label)

    def asset_incident_severity(self, health_label: str, lookalike: Mapping[str, Any] | None = None) -> float:
        """The instance's pinned asset severity, else the one the health label maps to.

        `lookalike` holds a look-alike domain's parsed `typosq*` keys, for `Look-alike domain severity` to apply.
        """
        severity = self.asset_severity if self.asset_severity is not None else self.severity(health_label)
        return severity if lookalike is None else self.lookalike_severity.severity(lookalike, severity)

    def name_template(self, collection: str) -> str:
        return self.name_templates.get(collection) or ""


@dataclass(frozen=True)
class CompanyScope:
    """The companies an instance fetches: the IDs typed on it, or else every company the key can see."""

    NO_COMPANY_SELECTED: ClassVar[str] = (
        "ASM fetch requires at least one company. Set `Company IDs` on the integration "
        "instance, or enable `Fetch every available company`."
    )
    NO_COMPANY_REACHABLE: ClassVar[str] = (
        "`Fetch every available company` is enabled but the API key has access to no active company."
    )

    DISCOVERY_SWITCH: ClassVar[str] = "`Fetch every available company`"

    explicit: tuple[str, ...] = ()
    discover_all: bool = False

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "CompanyScope":
        explicit = tuple(dict.fromkeys(text_list(params.get("companyId"))))
        return cls(
            explicit=explicit,
            discover_all=not explicit and flag_setting(params.get("fetch_all_companies"), cls.DISCOVERY_SWITCH),
        )


@dataclass(frozen=True)
class FetchPlan:
    """What an instance fetches: its settings, collections and companies, checked together.

    The fetch and the connection test both build it, so both refuse a bad setting with the same message.
    """

    settings: FetchSettings
    collections: tuple[str, ...]
    scope: CompanyScope

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "FetchPlan":
        settings = FetchSettings.from_params(params)
        collections = Collection.selected(params)
        settings.filters.refuse_double_count(collections)
        return cls(settings=settings, collections=tuple(collections), scope=CompanyScope.from_params(params))


@dataclass(frozen=True)
class CommandArgs(Mapping[str, Any]):
    """The arguments of one command run: a read-only mapping, with the checks the commands share."""

    raw: Mapping[str, Any]

    def __getitem__(self, name: str) -> Any:
        return self.raw[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self.raw)

    def __len__(self) -> int:
        return len(self.raw)

    def require(self, *names: str) -> None:
        missing = [name for name in names if not self.raw.get(name)]
        if missing:
            raise ConfigurationError(f"Missing required argument(s): {', '.join(missing)}.")

    def company_ids(self) -> list[str]:
        """The companies a command spans, each once.

        The API answers a list of companies with HTTP 400 or 403, so a command sends one request per company.
        """
        self.require("company_id")
        companies = list(dict.fromkeys(text_list(self.raw["company_id"])))
        if not companies:
            raise ConfigurationError("Missing required argument(s): company_id.")
        return companies

    def record_ids(self, name: str) -> list[str]:
        record_ids = list(dict.fromkeys(text_list(self.raw.get(name))))
        if not record_ids:
            raise ConfigurationError(f"Missing required argument(s): {name}.")
        return record_ids

    def company_id(self) -> str:
        """The one company a command acts on; a repeated ID counts once, two IDs are refused."""
        companies = self.company_ids()
        if len(companies) > 1:
            raise ConfigurationError(f"`company_id` takes one company ID; got {len(companies)}: {', '.join(companies)}.")
        return companies[0]

    def page_size(self, limit: int, default: int = RequestLimits.DEFAULT_PAGE_SIZE) -> int:
        return min(self.positive_count("count", default), limit)

    def flag(self, name: str) -> bool:
        """A boolean switch; absent is off."""
        return flag_setting(self.raw.get(name), f"`{name}`")

    def minutes(self, name: str) -> int | None:
        """A number of minutes; None when absent or 0, refused when negative or fractional."""
        value = whole_number(self.raw.get(name), f"`{name}`")
        if value is not None and value < 0:
            raise ConfigurationError(f"`{name}` must be 0 or greater; got {value}.")
        return value or None

    def timeout(self) -> int | None:
        """How long a dashboard or report request of this call waits for ASM; None keeps the instance's wait."""
        return ConnectionSettings.wait_seconds(self.raw.get("timeout"), "`timeout`")

    def boolean(self, name: str) -> bool | None:
        """A boolean filter; None when not given."""
        return bool_or_none(self.raw.get(name), f"`{name}`")

    def positive_count(self, name: str, default: int) -> int:
        """A count of 1 or more; `default` when absent, refused when zero, negative or fractional."""
        count = whole_number(self.raw.get(name), f"`{name}`")
        if count is None:
            return default
        if count < 1:
            raise ConfigurationError(f"`{name}` must be 1 or greater; got {count}.")
        return count

    def json(self, name: str) -> Any:
        """A JSON argument, decoded; a value XSOAR already decoded is passed through."""
        value = self.raw[name]
        if isinstance(value, list | dict):
            return value
        try:
            return json_loads(str(value))
        except ValueError as exc:
            raise ConfigurationError(f"`{name}` must be valid JSON: {exc}") from None


class RecordParser(ABC):
    """Turns an ASM feed record into the flat keys the incoming mapper reads; one subclass per collection."""

    COLLECTION: str = ""
    PORTAL: PortalSection = PortalSection("", "")
    SEEN_CACHE_KEY: str = ""

    NAME_TEMPLATE: str = ""
    NAME_PARAM: str = ""
    NAME_DISPLAY: str = ""
    # Set after the name is rendered, so a name template cannot use them.
    SET_AFTER_NAME: ClassVar[frozenset[str]] = frozenset({"title", "summary"})
    OUTPUTS_PREFIX: str = ""
    TABLE_TITLE: str = ""
    TABLE_HEADERS: tuple[str, ...] = ()

    # The latest of these top-level dates places the record in the feed, for the date window and the page cursor.
    WATERMARK_FIELDS: tuple[str, ...] = ()
    # A darkweb post in the raw evidence can run to hundreds of kilobytes.
    EVIDENCE_TEXT_LIMIT: ClassVar[int] = 65_536
    # The API writes CVE IDs in either case.
    CVE_ID: ClassVar[re.Pattern[str]] = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
    SUMMARY_LIST_LIMIT: ClassVar[int] = 20
    NAME_CVE_LIMIT: ClassVar[int] = 3
    SHORT_ID_LENGTH: ClassVar[int] = 8
    # (label name, parsed key). Labels are written only when the incident is created, so they hold no status or severity.
    LABEL_PREFIX: ClassVar[str] = "Group-IB ASM "
    LABELS: ClassVar[tuple[tuple[str, str], ...]] = ()
    # Left out of `SourceHash`: they belong to the company, so a company rename would touch every one of its records.
    # The content hash keeps them, so an open incident still takes the new value.
    SOURCE_EXCLUDED_FIELDS: ClassVar[frozenset[str]] = frozenset({"company_name", "company_website", "client_id"})

    @classmethod
    @abstractmethod
    def parse(cls, item: dict[str, Any], options: ParseOptions) -> dict[str, Any]:
        """The flat keys the incoming mapper consumes."""

    @staticmethod
    def body(item: Mapping[str, Any]) -> dict[str, Any]:
        body = item.get("body")
        return body if isinstance(body, dict) else {}

    @classmethod
    def sample(cls) -> dict[str, Any]:
        """A minimal record of the collection, parsed with default options, to check a name template against."""
        parsed = cls.parse({"id": "record-id", "companyId": "company-id"}, ParseOptions())
        return {key: value for key, value in parsed.items() if key not in cls.SET_AFTER_NAME}

    @classmethod
    def watermark(cls, item: Mapping[str, Any]) -> datetime | None:
        moments = [FeedDate.parse(item.get(name)) for name in cls.WATERMARK_FIELDS]
        present = [moment for moment in moments if moment is not None]
        return max(present) if present else None

    @staticmethod
    def render_mitre(value: Any) -> list[str]:
        """MITRE techniques as `T1046 - Network Service Scanning` lines.

        Issues send a `{technique_id: name}` mapping; the documented leak alert sends a list of `{mitre_id, name}` objects.
        """
        rendered: list[str] = []
        if isinstance(value, dict):
            for technique_id, name in value.items():
                rendered.append(f"{technique_id} - {name}" if name else str(technique_id))
        elif isinstance(value, list):
            for entry in value:
                if isinstance(entry, dict):
                    technique_id = entry.get("mitre_id") or entry.get("id") or ""
                    name = entry.get("name") or ""
                    rendered.append(f"{technique_id} - {name}".strip(" -"))
                elif entry:
                    rendered.append(str(entry))
        elif isinstance(value, str) and value:
            rendered.append(value)
        return [line for line in rendered if line]

    @staticmethod
    def render_ports(value: Any) -> list[str]:
        """Ports as strings; issues send a list or a bare number, an IP asset a comma-separated string."""
        if isinstance(value, list):
            return [str(port) for port in value if port not in (None, "")]
        text = clean_text(value)
        if not text:
            return []
        return [port.strip() for port in text.split(",") if port.strip()]

    @classmethod
    def render_cves(cls, value: Any) -> list[str]:
        """The CVE IDs in a text or a list of texts, upper-cased, each once; a software asset lists them in free text."""
        found: dict[str, None] = {}
        for text in value if isinstance(value, list) else [value]:
            for cve in cls.CVE_ID.findall(clean_text(text)):
                found[cve.upper()] = None
        return list(found)

    @staticmethod
    def mitre_techniques(value: Any) -> dict[str, list[str]]:
        """The technique IDs and names of either MITRE shape (`render_mitre`), each once, in order."""
        pairs: list[tuple[Any, Any]] = []
        if isinstance(value, dict):
            pairs = list(value.items())
        elif isinstance(value, list):
            pairs = [(entry.get("mitre_id") or entry.get("id"), entry.get("name")) for entry in value if isinstance(entry, dict)]
        ids = [text for text in (clean_text(technique_id) for technique_id, _ in pairs) if text]
        names = [text for text in (clean_text(name) for _, name in pairs) if text]
        return {"mitre_technique_ids": list(dict.fromkeys(ids)), "mitre_technique_names": list(dict.fromkeys(names))}

    @staticmethod
    def joined_cves(cves: list[str]) -> str:
        """Sorted, so that the API reordering the CVEs is not a change."""
        return ", ".join(sorted(cves))

    @classmethod
    def cve_label(cls, cves: list[str]) -> str:
        ordered = sorted(cves)
        rest = len(ordered) - cls.NAME_CVE_LIMIT
        shown = ", ".join(ordered[: cls.NAME_CVE_LIMIT])
        return f"{shown} +{rest}" if rest > 0 else shown

    @classmethod
    def short_id(cls, record_id: str) -> str:
        """The ID prefix every built-in name ends with."""
        return record_id[: cls.SHORT_ID_LENGTH]

    @staticmethod
    def port_text(ports: list[str]) -> str:
        """The ports in numeric order, each once; the API lists them in no stable order."""

        def order(port: str) -> tuple[int, int, str]:
            return (0, int(port), "") if port.isdigit() else (1, 0, port)

        return ", ".join(sorted(dict.fromkeys(ports), key=order))

    @staticmethod
    def leak_types(value: Any) -> str:
        """The leak source types, sorted; ASM joins them with commas in the order it found them."""
        parts = value if isinstance(value, list) else clean_text(value).split(",")
        names = [text for text in (clean_text(part) for part in parts) if text]
        return ", ".join(sorted(dict.fromkeys(names), key=str.casefold))

    @staticmethod
    def product(software: Any, version: Any) -> str:
        name = clean_text(software)
        return " ".join(text for text in (name, clean_text(version)) if text) if name else ""

    @classmethod
    def summary_value(cls, value: Any) -> str:
        if isinstance(value, list):
            values = [text for text in map(clean_text, value) if text]
            rest = len(values) - cls.SUMMARY_LIST_LIMIT
            shown = ", ".join(values[: cls.SUMMARY_LIST_LIMIT])
            return f"{shown} and {rest} more" if rest > 0 else shown
        return clean_text(value)

    @classmethod
    def summary(cls, narrative: Iterable[Any], facts: Iterable[tuple[str, Any]]) -> str:
        """An incident's Details text: the narrative lines, each once, then `label: value` for every fact with a value."""
        lines = list(dict.fromkeys(text for text in map(clean_text, narrative) if text))
        lines += [f"{label}: {text}" for label, value in facts if (text := cls.summary_value(value))]
        return "\n".join(lines)

    @classmethod
    def labels(cls, parsed: Mapping[str, Any]) -> list[dict[str, str]]:
        return [
            {"type": f"{cls.LABEL_PREFIX}{name}", "value": text}
            for name, key in cls.LABELS
            if (text := clean_text(parsed.get(key)))
        ]

    @staticmethod
    def render_tags(value: Any) -> list[str]:
        if not isinstance(value, list):
            return []
        tags: list[str] = []
        for entry in value:
            if isinstance(entry, dict):
                name = clean_text(entry.get("name"))
                if name:
                    tags.append(name)
            elif entry:
                tags.append(str(entry))
        return tags

    @classmethod
    def _credential_rows(cls, body: Mapping[str, Any], options: ParseOptions, count: int | None) -> dict[str, Any]:
        """The leak fields of a record; the accounts and hosts are taken from every row, including those the row limit drops."""
        rows = body.get("leaks")
        return {
            "leak_type": cls.leak_types(body.get("leakType")),
            "leak_name": clean_text(body.get("leakName")),
            "count": count,
            "leaks": options.disclosure.rows(options.row_limit.kept(rows)),
            "leaks_not_copied": options.rows_not_copied(rows),
            **options.disclosure.identifiers(rows),
        }

    @staticmethod
    def not_copied(parsed: Mapping[str, Any]) -> str:
        left_out = parsed.get("leaks_not_copied") or 0
        return f"{left_out} ({CredentialRowLimit.DISPLAY})" if left_out else ""

    @classmethod
    def _finalize(
        cls,
        parsed: dict[str, Any],
        item: dict[str, Any],
        options: ParseOptions,
        *,
        evidence_source: Any,
        iocs: Mapping[str, list[str]],
        occurred: str | None,
        fallback_name: str,
    ) -> dict[str, Any]:
        """Add the fields every collection shares, then render the incident name from the whole record."""
        record_id = parsed.get("id") or ""
        parsed.update(
            {
                "short_id": cls.short_id(record_id),
                "company_id": clean_text(item.get("companyId")),
                "company_name": clean_text(item.get("companyName")),
                "company_website": clean_text(item.get("companyWebsite")),
                "occurred": occurred,
                "ioc_ips": iocs["ips"],
                "ioc_domains": iocs["domains"],
                "ioc_certificates": iocs["certificates"],
                "portal_link": options.portal.link(cls.PORTAL, record_id, clean_text(item.get("companyId"))),
                "evidence": cls._evidence(evidence_source, options),
                "gibType": cls.COLLECTION,
            }
        )
        template = NameTemplate(options.name_template(cls.COLLECTION) or cls.NAME_TEMPLATE)
        parsed["title"] = template.render(parsed, fallback=fallback_name)
        return parsed

    @classmethod
    def _evidence(cls, source: Any, options: ParseOptions) -> str:
        """The record as JSON, masked like the incident fields, with long texts cut; empty when evidence is off."""
        if not options.include_evidence:
            return ""
        raw = options.raw_payloads.apply(source, cls.COLLECTION)
        return json_dumps(cls.bounded(raw), indent=2, ensure_ascii=False, default=str)

    @classmethod
    def bounded(cls, node: Any) -> Any:
        if isinstance(node, str) and len(node) > cls.EVIDENCE_TEXT_LIMIT:
            return f"{node[: cls.EVIDENCE_TEXT_LIMIT]} [cut at {cls.EVIDENCE_TEXT_LIMIT} of {len(node)} characters]"
        if isinstance(node, list):
            return [cls.bounded(element) for element in node]
        if isinstance(node, dict):
            return {key: cls.bounded(value) for key, value in node.items()}
        return node


class IssueParser(RecordParser):
    """Parser of the issue feed."""

    COLLECTION = Collection.ISSUES
    PORTAL = PortalSection("issues", "issueId")
    # The asset's status and discovery source describe the asset; confirming the asset changes them on all its issues.
    SOURCE_EXCLUDED_FIELDS: ClassVar[frozenset[str]] = RecordParser.SOURCE_EXCLUDED_FIELDS | frozenset(
        {"asset_status", "asset_discovered"}
    )
    # `Server uses old protocol: TLS1.1 on port 8443 - 198.51.100.3 [a1b2c3d4]`,
    # `CVE vulnerability - CVE-2099-1101 on port 80 - 203.0.113.20 [b2c3d4e5]`.
    NAME_TEMPLATE = "{headline} - {asset} [{short_id}]"
    NAME_HEADLINE_LIMIT: ClassVar[int] = 90
    # A sentence end needs whitespace after it, which keeps `TLS1.1` and `203.0.113.10` whole.
    SENTENCE_END: ClassVar[re.Pattern[str]] = re.compile(r"(?<=[.!?])\s+")
    NAME_PARAM = "issue_name_template"
    NAME_DISPLAY = "`Issue incident name template`"
    SEEN_CACHE_KEY = "gib_asm_seen_issue_ids"
    OUTPUTS_PREFIX = "GIBASM.Issue"
    TABLE_TITLE = "Group-IB ASM issues"
    TABLE_HEADERS = ("id", "title", "status", "severity_label", "category", "asset", "occurred", "portal_link")
    WATERMARK_FIELDS = ("lastSeen",)
    LABELS = (
        ("Company", "company_name"),
        ("Company ID", "company_id"),
        ("Collection", "gibType"),
        ("Category", "category"),
        ("Type", "type"),
        ("Asset", "asset"),
    )

    @classmethod
    def parse(cls, item: dict[str, Any], options: ParseOptions) -> dict[str, Any]:
        body = cls.body(item)
        issue_id = clean_text(item.get("id"))
        severity_label = SeverityMap.label(body.get("status") or item.get("severity"))
        path = AttributionPath.of(body.get("path"))
        addition_info = item.get("additionInfo")
        asset = clean_text(body.get("asset"))
        mitre = body.get("alertMitreInfo") or item.get("alertMitreInfo")
        cves = cls.render_cves(dict_safe_get(item, ["additionInfo", "Cve"]))
        ports = cls.render_ports(dict_safe_get(item, ["additionInfo", "Port"]))
        credentials = cls._leaked_credentials(body, options)

        parsed = {
            "id": issue_id,
            "description": first_non_empty(body.get("reason"), body.get("descriptions")),
            "status": clean_text(item.get("status")),
            "severity_label": severity_label,
            "severity_xsoar": options.severity(severity_label),
            # A vulnerability issue sends its score in `additionInfo`.
            "score": body["score"] if body.get("score") is not None else dict_safe_get(item, ["additionInfo", "Score"]),
            "category": clean_text(body.get("category")),
            "type": clean_text(body.get("type")),
            "asset": asset,
            "asset_id": clean_text(body.get("assetId")),
            **cls._dates(item, body),
            **cls._finding(body),
            **cls._scan_flags(item, body, options.request_flags),
            "addition_info": addition_info,
            "details": FindingDetails.rows(addition_info),
            "ports": ports,
            "port_text": cls.port_text(ports),
            "cves": cves,
            "cve_id": cls.joined_cves(cves),
            "cve_label": cls.cve_label(cves),
            "vulnerable_product": cls.product(
                dict_safe_get(item, ["additionInfo", "Software"]), dict_safe_get(item, ["additionInfo", "Version"])
            ),
            "mitre": cls.render_mitre(mitre),
            **cls.mitre_techniques(mitre),
            "graph_path": path.graph(),
            "mentions": cls._mentions(body.get("mentions"), asset),
            **credentials,
            **HostName.split([asset]),
        }
        parsed["headline"] = cls.headline(parsed["type"], parsed["cve_label"], parsed["port_text"], parsed["description"])
        finalized = cls._finalize(
            parsed,
            item,
            options,
            evidence_source=item,
            iocs=path.iocs(),
            occurred=FeedDate.first_of(parsed["detected"], parsed["last_seen"]),
            fallback_name=f"ASM issue {issue_id}",
        )
        finalized["summary"] = cls._summary_of(finalized, body)
        return finalized

    @classmethod
    def headline(cls, issue_type: str, cve_label: str, port_text: str, description: str) -> str:
        """The finding in the built-in name: the type with its CVEs and port, else the description's first sentence."""
        if cve_label:
            finding = f"{issue_type} - {cve_label}" if issue_type else cve_label
            if not port_text:
                return finding
            return f"{finding} on {'ports' if ',' in port_text else 'port'} {port_text}"
        sentence = cls.SENTENCE_END.split(" ".join(description.split()), maxsplit=1)[0].rstrip(" .!")
        if not sentence:
            return issue_type
        if len(sentence) > cls.NAME_HEADLINE_LIMIT:
            sentence = sentence[: cls.NAME_HEADLINE_LIMIT - 1].rstrip() + MentionExcerpt.ELLIPSIS
        return sentence

    @classmethod
    def _summary_of(cls, parsed: Mapping[str, Any], body: Mapping[str, Any]) -> str:
        details = "; ".join(f"{row['name']}: {row['value']}" for row in parsed["details"])
        return cls.summary(
            (parsed["reason"], body.get("descriptions"), parsed["context"]),
            (
                ("Asset", parsed["asset"]),
                ("Asset status", parsed["asset_status"]),
                ("Asset discovered", parsed["asset_discovered"]),
                ("Status in ASM", parsed["status"]),
                ("Severity", parsed["severity_label"]),
                ("Category", parsed["category"]),
                ("Type", parsed["type"]),
                ("Finding details", details),
                ("Leak", parsed["leak_name"]),
                ("Leak type", parsed["leak_type"]),
                ("Credential rows", parsed["count"]),
                ("Credential rows not copied", cls.not_copied(parsed)),
                ("Domains", parsed["leak_domains"]),
                ("Accounts", parsed["leak_logins"]),
                ("Darkweb posts", len(parsed["mentions"]) or None),
            ),
        )

    @staticmethod
    def _dates(item: Mapping[str, Any], body: Mapping[str, Any]) -> dict[str, str | None]:
        """The issue's dates, then the scanner's; the body's `firstSeen` can predate a re-detected issue by years."""
        return {
            "detected": FeedDate.first_of(item.get("firstSeen"), item.get("lastSeen")),
            "first_seen": FeedDate.first_of(item.get("firstSeen")),
            "last_seen": FeedDate.first_of(item.get("lastSeen"), body.get("lastSeen")),
            "scanner_first_seen": FeedDate.first_of(body.get("firstSeen")),
            "scanner_last_seen": FeedDate.first_of(body.get("lastSeen")),
        }

    @classmethod
    def _leaked_credentials(cls, body: Mapping[str, Any], options: ParseOptions) -> dict[str, Any]:
        """The credential rows a leaked-credential issue carries in its body; an issue without rows has no count."""
        count = LeakDisclosure.row_count(body) if isinstance(body.get("leaks"), list) else None
        return cls._credential_rows(body, options, count)

    @staticmethod
    def _finding(body: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "reason": clean_text(body.get("reason")),
            "context": first_non_empty(body.get("context"), body.get("gibContext")),
        }

    @staticmethod
    def _scan_flags(item: Mapping[str, Any], body: Mapping[str, Any], request_flags: frozenset[str]) -> dict[str, Any]:
        """The issue flags and the asset's cloud details, discovery source and status.

        Records carry no issue flags: a flag is true when the request filtered on it and unknown otherwise.
        """
        cloud_info = first_present(body, "cloudInfo", "cloud_info")
        flags: dict[str, Any] = {key: True if key in request_flags else None for key in FetchFilters.ISSUE_FLAGS}
        if cloud_info:
            flags["cloud_issue"] = True
        return {
            **flags,
            "cloud_info": cloud_info,
            "asset_discovered": first_non_empty(body.get("assetDiscovered"), item.get("assetDiscovered")),
            "asset_status": first_non_empty(body.get("assetStatus"), item.get("assetStatus")),
        }

    @staticmethod
    def _mentions(value: Any, asset: str) -> list[dict[str, str]]:
        if not isinstance(value, list):
            return []
        return [
            {
                "datetime": FeedDate.utc_or_text(entry.get("datetime")),
                "forum": clean_text(entry.get("forum")),
                "nickname": clean_text(entry.get("nickname")),
                "topic": clean_text(entry.get("topic")),
                "message": MentionExcerpt.of(entry.get("message"), asset).text,
            }
            for entry in value
            if isinstance(entry, dict)
        ]


class AssetParser(RecordParser):
    """Parser of the asset feed."""

    COLLECTION = Collection.ASSETS
    PORTAL = PortalSection("assets", "assetId")
    # `Software asset: 198.51.100.12 - nginx [1a2b3c4d]`, `Look-alike domain: examp1e.example - example.com [5e6f7a8b]`,
    # `SSL certificate asset: www.example.com - <certificate hash> [9c0d1e2f]`.
    NAME_TEMPLATE = "{asset_category}: {asset_label} - {vulnerable_product} - {typosquat_root_domain} [{short_id}]"
    NAME_PARAM = "asset_name_template"
    NAME_DISPLAY = "`Asset incident name template`"
    SEEN_CACHE_KEY = "gib_asm_seen_asset_ids"
    OUTPUTS_PREFIX = "GIBASM.Asset"
    TABLE_TITLE = "Group-IB ASM assets"
    # No `last_seen`: the daily scan of a look-alike domain re-stamps it, so it is not a last sighting.
    TABLE_HEADERS = ("id", "asset", "type", "status", "has_issues", "score", "detection_date", "last_scan", "portal_link")
    # `lastSeen` is a placeholder on IP, range, software and certificate assets; look-alike domains have no `lastScan`.
    WATERMARK_FIELDS = ("lastSeen", "lastScan")
    CLEAN_MARKERS: frozenset[str] = frozenset({"clean", "false", "no", "none", "0"})
    # ASM recomputes `score`, its attribution confidence, over time. `hasIssues` and the severity derived from it
    # roll up findings that arrive as issue incidents of their own.
    SOURCE_EXCLUDED_FIELDS: ClassVar[frozenset[str]] = RecordParser.SOURCE_EXCLUDED_FIELDS | frozenset(
        {"score", "has_issues", "has_issues_label", "severity_label", "severity_xsoar"}
    )
    SOFTWARE_TYPE: ClassVar[str] = "software"
    # An unknown type becomes `<type> asset`. A look-alike domain is a third party's registration, not an asset.
    CATEGORIES: ClassVar[Mapping[str, str]] = MappingProxyType(
        {
            "domain": "Domain asset",
            "ip": "IP address asset",
            "ip_range": "IP range asset",
            "ssl": "SSL certificate asset",
            "software": "Software asset",
            "login_form": "Login form asset",
            ApiVocabulary.ASSET_TYPE_TYPOSQUAT: "Look-alike domain",
        }
    )
    LABELS = (
        ("Company", "company_name"),
        ("Company ID", "company_id"),
        ("Collection", "gibType"),
        ("Category", "asset_category"),
        ("Asset", "asset"),
        ("Asset Type", "type"),
    )

    @classmethod
    def has_issues(cls, value: Any) -> bool:
        """ASM sends asset health as a label; an empty label or a no-value mark is clean, not a finding."""
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            text = clean_text(value).lower()
            return bool(text) and text not in cls.CLEAN_MARKERS
        return bool(value)

    @classmethod
    def health_label(cls, value: Any) -> str:
        """`clean`, the level of the worst open finding, or `has issues` when the label names no level.

        ASM labels the worst finding as `Critical severity`, `High severity` or `Medium severity`.
        """
        if not cls.has_issues(value):
            return AssetHealth.CLEAN.value
        label = SeverityMap.label(value)
        return label if label in SeverityMap.LEVELS else AssetHealth.HAS_ISSUES.value

    @classmethod
    def parse(cls, item: dict[str, Any], options: ParseOptions) -> dict[str, Any]:
        asset_id = clean_text(item.get("id"))
        has_issues = cls.has_issues(item.get("hasIssues"))
        severity_label = cls.health_label(item.get("hasIssues"))
        path = AttributionPath.of(item.get("path"))
        asset = clean_text(item.get("asset"))
        asset_type = clean_text(item.get("type"))
        tags = cls.render_tags(item.get("tags"))
        typosquat = cls._typosquat(item, options.registrant)
        lookalike = typosquat if asset_type.lower() == ApiVocabulary.ASSET_TYPE_TYPOSQUAT else None

        parsed: dict[str, Any] = {
            "id": asset_id,
            "asset": asset,
            "type": asset_type,
            "asset_category": cls.CATEGORIES.get(asset_type.lower(), f"{asset_type} asset") if asset_type else "",
            "status": clean_text(item.get("status")),
            "has_issues": has_issues,
            "has_issues_label": clean_text(item.get("hasIssues")),
            "severity_label": severity_label,
            "severity_xsoar": options.asset_incident_severity(severity_label, lookalike),
            "score": item.get("score"),
            "client_id": clean_text(item.get("clientId")),
            **cls._dates(item),
            "discover_by": clean_text(item.get("discoverBy")),
            **cls._registration(item, options.registrant),
            **cls._cloud(item),
            "tags": tags,
            # Alert tags is a short-text field, where an empty list shows as `[]`.
            "alert_tags": ", ".join(tags) or None,
            "graph_path": path.graph(),
            **cls._certificate(item),
            **cls._software(item),
            **cls._network(item),
            **typosquat,
        }
        parsed.update(HostName.split([asset, parsed["login_form_domain"]]))
        parsed["asset_label"] = cls.asset_label(asset, parsed["certificate_common_name"])
        finalized = cls._finalize(
            parsed,
            item,
            options,
            evidence_source=item,
            iocs=path.iocs(),
            occurred=FeedDate.first_of(parsed["detection_date"], parsed["last_seen"], parsed["last_scan"]),
            fallback_name=f"ASM asset {asset_id}",
        )
        finalized["summary"] = cls._summary_of(finalized)
        return finalized

    @classmethod
    def _summary_of(cls, parsed: Mapping[str, Any]) -> str:
        shown = {key: "" if parsed[key] == RegistrantMask.MASK else parsed[key] for key in ("owner", "email", "typosquat_owner")}
        return cls.summary(
            (f"{parsed['asset_category']} {parsed['asset']}",),
            (
                ("Status in ASM", parsed["status"]),
                ("Health", parsed["has_issues_label"]),
                ("Discovered", parsed["discover_by"]),
                ("Detected", parsed["detection_date"]),
                ("Tags", parsed["tags"]),
                ("Registrar", parsed["registrar"]),
                ("Registered", parsed["registration_date"]),
                ("Expires", parsed["expiration_date"]),
                ("Registrant", shown["owner"]),
                ("Registrant email", shown["email"]),
                ("Redirects to", parsed["redirecting"]),
                ("ASN", parsed["asn"]),
                ("Network name", parsed["netname"]),
                ("Location", parsed["location"]),
                ("Open ports", parsed["ports"]),
                ("Shared hosting", "yes" if parsed["shared_hosting"] else None),
                ("Common name", parsed["certificate_common_name"]),
                ("Issuer", parsed["certificate_issuer"]),
                ("Valid from", parsed["certificate_valid_from"]),
                ("Valid until", parsed["certificate_valid_till"]),
                ("Software", parsed["vulnerable_product"]),
                ("Software type", parsed["software_type"]),
                ("Software port", parsed["software_port"]),
                ("Software location", parsed["software_location"]),
                ("CVEs", parsed["cve_id"]),
                ("Login form domain", parsed["login_form_domain"]),
                ("Login form software", parsed["login_form_software"]),
                ("Look-alike of", parsed["typosquat_root_domain"]),
                ("HTTP status", cls.http_status(parsed["typosquat_http_status"])),
                ("Redirects to", parsed["typosquat_redirect"]),
                ("Mail exchanger", parsed["typosquat_mx"]),
                ("Threats", parsed["typosquat_threats"]),
                ("Registrant", shown["typosquat_owner"]),
            ),
        )

    @staticmethod
    def asset_label(asset: str, common_name: str) -> str:
        """The common name before the asset when they differ: ASM names a certificate asset by its hash."""
        return f"{common_name} - {asset}" if common_name and common_name != asset else asset

    @staticmethod
    def http_status(value: Any) -> str:
        if value in (None, ""):
            return ""
        return "no answer" if str(value).strip() == "0" else clean_text(value)

    @staticmethod
    def _dates(item: Mapping[str, Any]) -> dict[str, str | None]:
        return {
            "detection_date": FeedDate.first_of(item.get("detectionDate")),
            "last_seen": FeedDate.first_of(item.get("lastSeen")),
            "last_scan": FeedDate.first_of(item.get("lastScan")),
        }

    @staticmethod
    def _registration(item: Mapping[str, Any], registrant: RegistrantMask) -> dict[str, Any]:
        return {
            "registrar": clean_text(item.get("registrar")),
            "registration_date": FeedDate.first_of(item.get("regDate")),
            "expiration_date": FeedDate.first_of(item.get("expDate")),
            "owner": registrant.field(RegistrantKind.OWN_DOMAINS, item.get("owner")),
            "email": registrant.field(RegistrantKind.OWN_DOMAINS, item.get("email")),
            "redirecting": clean_text(item.get("redirecting")),
        }

    @staticmethod
    def _cloud(item: Mapping[str, Any]) -> dict[str, Any]:
        cloud_info = first_present(item, "cloudInfo", "cloud_info")
        return {"cloud_info": cloud_info, "is_cloud": bool(cloud_info)}

    @staticmethod
    def _certificate(item: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "certificate_common_name": clean_text(item.get("common")),
            "certificate_issuer": clean_text(item.get("issuer")),
            "certificate_valid_from": FeedDate.first_of(item.get("validFrom")),
            "certificate_valid_till": FeedDate.first_of(item.get("validTill")),
        }

    @classmethod
    def _software(cls, item: Mapping[str, Any]) -> dict[str, Any]:
        """Software and login form fields; on a `software` asset `location` is where it was found, not a geography."""
        cves = cls.render_cves(item.get("softwareVulnerabilities"))
        return {
            "software_name": clean_text(item.get("software")),
            "software_version": clean_text(item.get("version")),
            "software_type": clean_text(item.get("softwareType")),
            "software_port": clean_text(item.get("softwarePort")),
            "software_vulnerabilities": clean_text(item.get("softwareVulnerabilities")),
            "cves": cves,
            "cve_id": cls.joined_cves(cves),
            "vulnerable_product": cls.product(item.get("software"), item.get("version")),
            "software_location": clean_text(item.get("location")) if cls._is_software(item) else "",
            "login_form_domain": clean_text(item.get("loginFormDomain")),
            "login_form_software": clean_text(item.get("loginFormSoftware")),
        }

    @classmethod
    def _network(cls, item: Mapping[str, Any]) -> dict[str, Any]:
        """Network fields of an IP or an IP range asset, which send the same facts under different keys."""
        geography = None if cls._is_software(item) else item.get("location")
        return {
            "asn": first_non_empty(item.get("asn"), item.get("rangeAsn")),
            "netname": first_non_empty(item.get("netname"), item.get("ipRangeNetname")),
            "location": first_non_empty(item.get("ipRangeLocation"), geography),
            "ports": cls.render_ports(item.get("ports")) or cls.render_ports(item.get("rangePorts")),
            "shared_hosting": bool(item.get("sharedHosting")),
        }

    @classmethod
    def _is_software(cls, item: Mapping[str, Any]) -> bool:
        return clean_text(item.get("type")).lower() == cls.SOFTWARE_TYPE

    @staticmethod
    def _typosquat(item: Mapping[str, Any], registrant: RegistrantMask) -> dict[str, Any]:
        is_typosquat = clean_text(item.get("type")).lower() == ApiVocabulary.ASSET_TYPE_TYPOSQUAT
        return {
            "lookalike_domain": clean_text(item.get("asset")) if is_typosquat else "",
            "typosquat_root_domain": clean_text(item.get("typosqRootDomain")),
            # 0 when the domain did not answer.
            "typosquat_http_status": item.get("typosqDomainStatus"),
            "typosquat_redirect": clean_text(item.get("typosqRedirect")),
            "typosquat_mx": clean_text(item.get("typosqMX")),
            "typosquat_threats": clean_text(item.get("typosqThreats")),
            "typosquat_owner": registrant.field(RegistrantKind.LOOKALIKE_DOMAINS, item.get("typosqOwner")),
        }


class LeakParser(RecordParser):
    """Parser of the leak feed.

    The feed serves leaked-credential issue records; the alert shape the API documentation describes
    (`alertBody`, `alertStatus`, `alertHash`) is read too.
    """

    COLLECTION = Collection.LEAKS
    # A leak is an issue record with the same ID, and the portal opens it as an issue.
    PORTAL = IssueParser.PORTAL
    SOURCE_EXCLUDED_FIELDS = IssueParser.SOURCE_EXCLUDED_FIELDS
    # `Leaked credentials: Combolist - example.net - 12 accounts - 2026-07-17 [7b8c9d0e]`; the count and the day
    # tell apart the leaks of one type on one domain.
    NAME_TEMPLATE = "Leaked credentials: {leak_type} - {asset} - {count_text} - {leak_date} [{short_id}]"
    NAME_PARAM = "leak_name_template"
    NAME_DISPLAY = "`Leak incident name template`"
    SEEN_CACHE_KEY = "gib_asm_seen_leak_ids"
    OUTPUTS_PREFIX = "GIBASM.Leak"
    TABLE_TITLE = "Group-IB ASM leaks"
    TABLE_HEADERS = ("id", "asset", "leak_type", "count", "status", "severity_label", "first_seen")
    WATERMARK_FIELDS = ("lastSeen", "alertLastSeen")
    LABELS = (
        ("Company", "company_name"),
        ("Company ID", "company_id"),
        ("Collection", "gibType"),
        ("Category", "category"),
        ("Type", "type"),
        ("Asset", "asset"),
        ("Leak Type", "leak_type"),
    )

    @staticmethod
    def body(item: Mapping[str, Any]) -> dict[str, Any]:
        body = item.get("body") if isinstance(item.get("body"), dict) else item.get("alertBody")
        return body if isinstance(body, dict) else {}

    @classmethod
    def parse(cls, item: dict[str, Any], options: ParseOptions) -> dict[str, Any]:
        body = cls.body(item)
        # An alert record has no `id`; its hash is the stable identity instead.
        leak_id = first_non_empty(item.get("id"), item.get("alertHash"), body.get("hash"))
        severity_label = SeverityMap.label(body.get("status"))
        path = AttributionPath.of(body.get("path"))
        asset = clean_text(body.get("asset"))
        mitre = body.get("alertMitreInfo") or item.get("alertMitreInfo")
        # Under `omit` the rows, accounts and hosts stay empty; the count still shows the scale.
        credentials = cls._credential_rows(body, options, LeakDisclosure.row_count(body))

        parsed = {
            "id": leak_id,
            "status": first_non_empty(item.get("status"), item.get("alertStatus")),
            "severity_label": severity_label,
            "severity_xsoar": options.severity(severity_label),
            "asset": asset,
            "asset_id": clean_text(body.get("assetId")),
            "asset_discovered": clean_text(body.get("assetDiscovered")),
            "asset_status": clean_text(body.get("assetStatus")),
            **credentials,
            **cls._finding(body),
            **cls._dates(item, body),
            "addition_info": item.get("additionInfo"),
            "mitre": cls.render_mitre(mitre),
            **cls.mitre_techniques(mitre),
            "graph_path": path.graph(),
            **HostName.split([asset]),
        }
        # The scanner's first observation dates the leak itself; the record's own date is the fallback.
        parsed["count_text"] = cls.count_text(credentials["count"])
        parsed["leak_date"] = FeedDate.calendar_day(parsed["scanner_first_seen"] or parsed["first_seen"])
        finalized = cls._finalize(
            parsed,
            item,
            options,
            evidence_source=item,
            iocs=path.iocs(),
            occurred=FeedDate.first_of(parsed["first_seen"], parsed["last_seen"]),
            fallback_name=f"ASM leak {leak_id}",
        )
        finalized["summary"] = cls._summary_of(finalized)
        return finalized

    @classmethod
    def _summary_of(cls, parsed: Mapping[str, Any]) -> str:
        return cls.summary(
            (parsed["reason"], parsed["description"], parsed["context"]),
            (
                ("Asset", parsed["asset"]),
                ("Status in ASM", parsed["status"]),
                ("Severity", parsed["severity_label"]),
                ("Leak", parsed["leak_name"]),
                ("Leak type", parsed["leak_type"]),
                ("Credential rows", parsed["count"]),
                ("Credential rows not copied", cls.not_copied(parsed)),
                ("Domains", parsed["leak_domains"]),
                ("Accounts", parsed["leak_logins"]),
            ),
        )

    @staticmethod
    def count_text(count: int | None) -> str:
        if count is None:
            return ""
        return f"{count} account" if count == 1 else f"{count} accounts"

    @staticmethod
    def _finding(body: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "category": clean_text(body.get("category")),
            "type": clean_text(body.get("type")),
            "reason": clean_text(body.get("reason")),
            "description": first_non_empty(body.get("description"), body.get("descriptions")),
            "context": clean_text(body.get("context")),
        }

    @staticmethod
    def _dates(item: Mapping[str, Any], body: Mapping[str, Any]) -> dict[str, str | None]:
        """The record's dates, from the issue or the alert shape, then the scanner's."""
        return {
            "first_seen": FeedDate.first_of(item.get("firstSeen"), item.get("alertFirstSeen")),
            "last_seen": FeedDate.first_of(item.get("lastSeen"), item.get("alertLastSeen"), body.get("lastSeen")),
            "scanner_first_seen": FeedDate.first_of(body.get("firstSeen")),
            "scanner_last_seen": FeedDate.first_of(body.get("lastSeen")),
        }


PARSERS: tuple[type[RecordParser], ...] = (IssueParser, AssetParser, LeakParser)


class SdkLogForwarder(logging.Handler):
    """Forwards the SDK's warnings to the integration log; XSOAR does not collect the `ciaops` logger.

    The preview of an answer the SDK could not decode is cut off: it can hold credential rows and registrant data the
    instance withholds.
    """

    # Where the SDK's log line starts quoting the answer body.
    BODY_PREVIEW: ClassVar[str] = " | body_preview="

    @classmethod
    def install(cls) -> None:
        sdk_logger = logging.getLogger("ciaops")
        if not any(isinstance(handler, cls) for handler in sdk_logger.handlers):
            sdk_logger.addHandler(cls(level=logging.WARNING))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = f"[GIBASM][sdk] {record.getMessage().split(self.BODY_PREVIEW, 1)[0]}"
            if record.levelno >= logging.ERROR:
                demisto.error(message)
            else:
                demisto.info(message)
        except Exception:  # noqa: BLE001 - a log line must never fail a command
            pass


class RetryPolicy:
    """Retry rules per route, by what a second request could do.

    The SDK's own retries repeat any POST after a 429, a 5xx, a timeout or a lost connection.
    """

    # The HTTP status, in either of the SDK's two wordings.
    STATUS: ClassVar[re.Pattern[str]] = re.compile(r"^(?:HTTP |Unexpected HTTP status code: )(\d{3})\b")
    # urllib3's message once 5xx answers used up the SDK adapter's retries.
    EXHAUSTED_5XX: ClassVar[re.Pattern[str]] = re.compile(r"too many 5\d\d error responses")
    # Low, since a caller such as the dashboard widget has a bounded time.
    COMPUTED_READ_RETRIES: ClassVar[int] = 2
    UNKNOWN_OUTCOME: ClassVar[str] = (
        "The outcome is unknown: ASM may have applied the request before it failed. Check the ASM portal before "
        "running the command again, which could create the same client, company, user or comment a second time."
    )

    @staticmethod
    def without_read_retries() -> Retry:
        """The SDK's retries without read retries, so a hanging request costs one timeout, not one per retry."""
        return Retry(
            total=RequestConsts.RETRIES,
            connect=RequestConsts.RETRIES,
            read=False,
            backoff_factor=RequestConsts.BACKOFF_FACTOR,
            status_forcelist=RequestConsts.STATUS_CODE_FORCELIST,
            respect_retry_after_header=True,
            allowed_methods=["GET", "POST"],
        )

    @staticmethod
    def for_single_shot_writes() -> Retry:
        """Only a 429, which comes before the API processes the request, and a connection that never opened.

        After any other failure the write may have been applied, and a repeat could create a second client, company or
        user against the license, or a second comment. `Retry-After` is ignored: urllib3 would also repeat a 413 or a
        503 that carries it.
        """
        return Retry(
            total=RequestConsts.RETRIES,
            connect=RequestConsts.RETRIES,
            read=False,
            other=0,
            status=RequestConsts.RETRIES,
            status_forcelist=(429,),
            backoff_factor=RequestConsts.BACKOFF_FACTOR,
            respect_retry_after_header=False,
            allowed_methods=frozenset({"POST"}),
        )

    @staticmethod
    def for_computed_reads() -> Retry:
        """Only a 429 and a connection that never opened, at most `COMPUTED_READ_RETRIES` times.

        ASM computes these answers on request, which can take minutes. Any other failure comes after ASM has started,
        so a repeat would wait as long again. `Retry-After` is ignored, as in `for_single_shot_writes`.
        """
        return Retry(
            total=RetryPolicy.COMPUTED_READ_RETRIES,
            connect=RetryPolicy.COMPUTED_READ_RETRIES,
            read=False,
            other=0,
            status=RetryPolicy.COMPUTED_READ_RETRIES,
            status_forcelist=(429,),
            backoff_factor=RequestConsts.BACKOFF_FACTOR,
            respect_retry_after_header=False,
            allowed_methods=frozenset({"GET", "POST"}),
        )

    @staticmethod
    def timed_out(failure: BaseException) -> bool:
        """Whether the request timed out waiting for its answer or its body; a connect timeout does not count."""
        cause = failure.__cause__
        if isinstance(cause, requests.exceptions.Timeout):
            return not isinstance(cause, requests.exceptions.ConnectTimeout)
        return isinstance(cause, requests.exceptions.ConnectionError) and any(
            isinstance(arg, ReadTimeoutError) for arg in cause.args
        )

    @classmethod
    def outcome_unknown(cls, failure: BaseException) -> bool:
        """Whether a failed write may have been applied: it reached the API and no usable answer came back.

        A 4xx and a connection that never opened leave the write unapplied. Exhausted 5xx retries arrive as a `RetryError`;
        a lost connection as a `ConnectionError` around the urllib3 error, or around its `MaxRetryError`.
        """
        status = cls.STATUS.match(str(failure))
        if status:
            return status.group(1).startswith("5")
        cause = failure.__cause__
        if isinstance(cause, requests.exceptions.Timeout):
            return not isinstance(cause, requests.exceptions.ConnectTimeout)
        if isinstance(
            cause,
            requests.exceptions.ContentDecodingError
            | requests.exceptions.JSONDecodeError
            | requests.exceptions.ChunkedEncodingError,
        ):
            return True
        if isinstance(cause, requests.exceptions.RetryError):
            return bool(cls.EXHAUSTED_5XX.search(str(cause)))
        # A lost connection or a stalled body: a `ConnectionError` around the urllib3 error, or around its `MaxRetryError`.
        return isinstance(cause, requests.exceptions.ConnectionError) and any(
            isinstance(getattr(arg, "reason", arg), ProtocolError | ReadTimeoutError) for arg in cause.args
        )


class ComputedReadAdapter(HTTPAdapter):
    """Adapter of the dashboard and report routes: waits `read_timeout` for an answer ASM computes on request.

    It replaces the SDK's fixed timeout and caps the connect timeout at `CONNECT_TIMEOUT`, so a dead host fails fast.
    """

    CONNECT_TIMEOUT: ClassVar[float] = 10.0

    def __init__(self, read_timeout: float, max_retries: Retry) -> None:
        super().__init__(max_retries=max_retries)
        self.read_timeout = read_timeout

    def send(
        self,
        request: Any,
        stream: bool = False,
        timeout: Any = None,
        verify: Any = True,
        cert: Any = None,
        proxies: Any = None,
    ) -> Any:
        connect = timeout[0] if isinstance(timeout, tuple) else timeout
        connect = self.CONNECT_TIMEOUT if connect is None else min(connect, self.CONNECT_TIMEOUT)
        return super().send(
            request, stream=stream, timeout=(connect, self.read_timeout), verify=verify, cert=cert, proxies=proxies
        )


class Client(BaseClient):
    """Transport for the ASM API over the `ASMPoller` session.

    The administration writes, the full company records, a report's bytes and a one-page feed read go through
    `send_request`; the rest uses the SDK's named methods. `BaseClient.__init__` runs for its effect on the proxy
    and CA bundle environment variables, which the poller's session reads.
    """

    # The SDK's User-Agent fields.
    PRODUCT_TYPE = "SOAR"
    PRODUCT_NAME = "CortexSOAR"
    INTEGRATION_NAME = "GroupIBAttackSurfaceManagement"
    INTEGRATION_VERSION = PACK_VERSION

    # `send_request` endpoints; the SDK joins them to the instance URL, so they have no leading slash.
    PATH_COMPANIES = "api/v1/companies"
    PATH_COMPANY_CREATE = "api/v1/companies/create"
    PATH_COMPANY_CREATE_BULK = "api/v1/companies/create/bulk"
    PATH_COMPANY_UPDATE = "api/v1/companies/update"
    PATH_CLIENT_CREATE = "api/v1/clients/create"
    PATH_USER_CREATE = "api/v1/users/create"
    PATH_REPORT_BY_ID = "api/v1/reports/{report_id}/report"
    PATH_COLLECTION = "api/v1/{collection}"
    # The routes of the SDK's dashboard and report reads, whose answers ASM computes on request.
    PATH_DASHBOARD_SCORES = "api/v1/dashboard/scores"
    PATH_REPORTS = "api/v1/reports"
    COMPUTED_READ_PATHS: tuple[str, ...] = (PATH_DASHBOARD_SCORES, PATH_REPORTS)
    # The route of the SDK's `add_issue_comment`.
    PATH_ISSUE_COMMENT = "api/v1/issues/comments/add"
    # Writes that create something each time; as a prefix, `companies/create` also covers the bulk route.
    SINGLE_SHOT_PATHS: tuple[str, ...] = (PATH_CLIENT_CREATE, PATH_COMPANY_CREATE, PATH_USER_CREATE, PATH_ISSUE_COMMENT)

    # 400 and 403 are let through so a refusal is reported from the body; the SDK replaces a 403 with fixed text.
    ADMIN_WRITE_STATUS_CODES: tuple[int, ...] = (*AdminWriteResponse.ACCEPTED_STATUSES, 400, 403)
    # Path segments that would move a request onto another endpoint.
    DOT_SEGMENTS: frozenset[str] = frozenset({"", ".", ".."})
    UNKNOWN_ID: ClassVar[str] = "The ASM API answers a 404 when it has no record with the requested ID; check {record_id!r}."
    UNKNOWN_REPORT: ClassVar[str] = "Report {report_id} not found; check the report ID."
    UNKNOWN_ISSUE: ClassVar[str] = (
        "ASM answered HTTP 422, its answer to an issue ID it does not know; check {record_id!r} against `!gibasm-list-issues`."
    )
    # The SDK's wording of a status it has no text for, such as ASM's 422 to an unknown issue ID.
    UNKNOWN_ISSUE_ANSWER: ClassVar[re.Pattern[str]] = re.compile(r"\bstatus code: 422\b")
    UNREACHABLE_COMPANY: ClassVar[str] = (
        "Company {record_id} was not found or is not accessible with this API key; check it against `!gibasm-list-companies`."
    )
    UNREACHABLE_CLIENT: ClassVar[str] = (
        "Client {record_id} was not found or is not accessible with this API key; check it against `!gibasm-list-clients`."
    )
    # The SDK's wording of the answers to a read of a company or client the API key does not reach.
    UNREACHABLE_ANSWERS: ClassVar[tuple[str, ...]] = ("HTTP 400", "HTTP 403", "HTTP 404")
    SLOW_ANSWER: ClassVar[str] = (
        "ASM did not answer the {operation} within {seconds} s. ASM computes dashboard scores and reports when they are "
        "requested, which can take several minutes, and the request is not sent again. Run the command again after a "
        "pause, or with a longer `timeout` and an `execution-timeout` above it."
    )
    # The SDK states its own read timeout for a connection that never opened, not the connect timeout and retries used.
    NO_CONNECTION: ClassVar[str] = (
        "No connection to ASM opened for the {operation}: it was tried {attempts} times, {seconds} s each, so the request "
        "never reached ASM. Check the network path to ASM, then run the command again."
    )

    def __init__(
        self,
        base_url: str,
        auth: tuple[str, str],
        verify: bool = True,
        proxy: bool = False,
        report_timeout: int = ConnectionSettings.DEFAULT_REPORT_TIMEOUT,
    ) -> None:
        super().__init__(base_url=base_url.rstrip("/"), verify=verify, proxy=proxy, auth=auth)
        self._report_timeout = report_timeout
        self._computed_read_adapters: list[ComputedReadAdapter] = []
        SdkLogForwarder.install()
        self.poller = ASMPoller(
            username=auth[0],
            api_key=auth[1],
            api_url=self._base_url,
        )
        self.poller.set_verify(verify)
        self.poller.set_product(
            product_type=self.PRODUCT_TYPE,
            product_name=self.PRODUCT_NAME,
            product_version=(demisto.demistoVersion() or {}).get("version", "unknown"),
            integration_name=self.INTEGRATION_NAME,
            integration_version=self.INTEGRATION_VERSION,
        )
        self._mount_route_adapters()

    def _mount_route_adapters(self) -> None:
        """Mount the `RetryPolicy` adapters on the poller's session under each route's URL.

        requests picks the adapter of the longest matching prefix. Every other route keeps the SDK's adapter class,
        which repeats a request whose answer fails to decompress, without its read retries.
        """
        session = self.poller._session
        # The SDK's `https://` adapter is an `HTTPAdapter` subclass; the session types it as the base class.
        sdk_adapter = cast(type[HTTPAdapter], type(session.adapters["https://"]))
        session.mount(f"{self._base_url}/", sdk_adapter(max_retries=RetryPolicy.without_read_retries()))
        for path in self.SINGLE_SHOT_PATHS:
            session.mount(f"{self._base_url}/{path}", HTTPAdapter(max_retries=RetryPolicy.for_single_shot_writes()))
        for path in self.COMPUTED_READ_PATHS:
            adapter = ComputedReadAdapter(self._report_timeout, max_retries=RetryPolicy.for_computed_reads())
            session.mount(f"{self._base_url}/{path}", adapter)
            self._computed_read_adapters.append(adapter)

    @property
    def report_timeout(self) -> int:
        """The current read timeout of the dashboard and report requests."""
        return self._report_timeout

    @contextmanager
    def waiting(self, seconds: int | None) -> Iterator[None]:
        """Dashboard and report requests in the block wait `seconds` for an answer; None changes nothing."""
        if seconds is None:
            yield
            return
        instance_wait = self._report_timeout
        self._wait_for(seconds)
        try:
            yield
        finally:
            self._wait_for(instance_wait)

    def _wait_for(self, seconds: int) -> None:
        self._report_timeout = seconds
        for adapter in self._computed_read_adapters:
            adapter.read_timeout = seconds

    @classmethod
    def from_settings(cls, settings: ConnectionSettings) -> "Client":
        return cls(
            base_url=settings.base_url,
            auth=(settings.username, settings.api_key),
            verify=settings.verify,
            proxy=settings.proxy,
            report_timeout=settings.report_timeout,
        )

    def request(
        self,
        endpoint: str,
        method: str = "GET",
        params: dict[str, Any] | None = None,
        json_data: dict[str, Any] | None = None,
        decode: bool = True,
        ok_status_codes: tuple[int, ...] | None = None,
        names_a_company: bool = True,
        hooks: Mapping[str, Callable[..., Any]] | None = None,
    ) -> Any:
        """One request through the poller's `send_request`; `names_a_company` adds the company hint to a 403."""
        extra: dict[str, Any] = {}
        if ok_status_codes:
            extra["ok_status_codes"] = ok_status_codes
        if hooks:
            extra["hooks"] = dict(hooks)
        return self._call(
            f"{method} {endpoint}",
            lambda: self.poller.send_request(
                endpoint=endpoint, method=method, params=params, json=json_data, decode=decode, **extra
            ),
            names_a_company=names_a_company,
        )

    def admin_write(self, endpoint: str, payload: dict[str, Any], *, bulk: bool = False) -> Any:
        """POST to an administration endpoint; a refusal is raised in the server's words.

        `send_request` returns only the body, so a response hook records the status; a status outside
        `AdminWriteResponse.ACCEPTED_STATUSES` is a refusal whatever the body says.
        """
        statuses: list[int] = []
        hooks = {"response": lambda answer, **_: statuses.append(answer.status_code)}
        with self._flag_unknown_outcome(endpoint, statuses):
            response = self.request(
                endpoint, method="POST", json_data=payload, ok_status_codes=self.ADMIN_WRITE_STATUS_CODES, hooks=hooks
            )
        refusal = AdminWriteResponse(response).refusal(bulk=bulk, status=statuses[-1] if statuses else None)
        if refusal:
            raise ApiRefusal(f"ASM refused POST {endpoint}: {refusal}")
        return response

    @contextmanager
    def _flag_unknown_outcome(self, path: str, statuses: Sequence[int] = ()) -> Iterator[None]:
        """Add `RetryPolicy.UNKNOWN_OUTCOME` to the failure of a single-shot write the API may have applied.

        `statuses` holds the answer's HTTP status when one came; a 4xx leaves the write unapplied even if its body broke off.
        """
        try:
            yield
        except ApiError as exc:
            cause = exc.__cause__
            answered_4xx = bool(statuses) and 400 <= statuses[-1] < 500
            if (
                path.startswith(self.SINGLE_SHOT_PATHS)
                and cause is not None
                and not answered_4xx
                and RetryPolicy.outcome_unknown(cause)
            ):
                raise ApiError(f"{exc} {RetryPolicy.UNKNOWN_OUTCOME}") from cause
            raise

    @contextmanager
    def _explain_slow_answer(self, operation: str) -> Iterator[None]:
        """Reword a dashboard or report timeout with the wait used; a connection that never opened is reported as one.

        The SDK states its own `RequestConsts.TIMEOUT` for every timeout, whatever the adapter waited.
        """
        try:
            yield
        except ApiError as exc:
            cause = exc.__cause__
            if cause is not None and RetryPolicy.timed_out(cause):
                raise ApiError(self.SLOW_ANSWER.format(operation=operation, seconds=self._report_timeout)) from cause
            if cause is not None and isinstance(cause.__cause__, requests.exceptions.ConnectTimeout):
                attempts = 1 + RetryPolicy.COMPUTED_READ_RETRIES
                seconds = int(ComputedReadAdapter.CONNECT_TIMEOUT)
                raise ApiError(self.NO_CONNECTION.format(operation=operation, attempts=attempts, seconds=seconds)) from cause
            raise

    @contextmanager
    def _explain_unknown_report(self, report_id: Any) -> Iterator[None]:
        """Reword the API's 400 "not found" for a report; the SDK words every 400 as a credentials or request problem."""
        try:
            yield
        except ApiError as exc:
            cause = str(exc.__cause__)
            if cause.startswith("HTTP 400") and "not found" in cause.lower():
                raise ApiError(self.UNKNOWN_REPORT.format(report_id=report_id)) from exc.__cause__
            raise

    @contextmanager
    def _explain_unreachable(self, message: str) -> Iterator[None]:
        """Replace a 400, 403 or 404 on a company or client read with `message`.

        The SDK words a 400 as bad credentials and a 403 as an IP allowlist or key problem.
        """
        try:
            yield
        except ApiError as exc:
            if str(exc.__cause__).startswith(self.UNREACHABLE_ANSWERS):
                raise ApiError(message) from exc.__cause__
            raise

    @contextmanager
    def _explain_unknown_id(self, record_id: Any) -> Iterator[None]:
        try:
            yield
        except ApiError as exc:
            if "HTTP 404" in str(exc.__cause__):
                raise ApiError(f"{exc} {self.UNKNOWN_ID.format(record_id=record_id)}") from exc.__cause__
            raise

    @staticmethod
    def _call(operation: str, request: Callable[[], Any], *, names_a_company: bool = True) -> Any:
        """Run one SDK call; a ciaops failure becomes an `ApiError`. A feed generator fails later, when it is iterated."""
        try:
            return request()
        except (ConnectionException, InputException, ParserException) as exc:
            raise ApiError(f"ASM {operation} failed: {ApiError.describe(exc, names_a_company=names_a_company)}") from exc

    def close(self) -> None:
        try:
            self.poller.close_session()
        except Exception as exc:  # noqa: BLE001 - teardown must not mask the real error
            demisto.debug(f"[GIBASM] closing the poller session failed: {exc}")

    def create_collection_generator(
        self,
        collection_name: str,
        request_params: ASMRequestParams,
        sequpdate: Any,
    ) -> Iterator[Any]:
        """The SDK's lazy page generator over a feed, one `ASMParser` per page."""
        return self._call(
            f"{collection_name} generator",
            lambda: self.poller.create_update_generator(
                collection_name=collection_name, request_params=request_params, sequpdate=sequpdate
            ),
        )

    def list_collection_page(self, collection_name: str, payload: dict[str, Any]) -> Any:
        """One raw feed page, with its `count` and cursor.

        The SDK's generator drops an empty page and pauses before each page with records.
        """
        return self.request(
            self.PATH_COLLECTION.format(collection=collection_name),
            method="POST",
            json_data=payload,
        )

    def list_companies(
        self, status: str | list[str] | None = CompanyStatus.ACTIVE.value, client_id: str | None = None
    ) -> list[dict[str, Any]]:
        """The full company records; `ASMPoller.get_companies` keeps only each company's ID and name.

        A list of statuses goes out as one `status` query parameter per value.
        """
        response = self.request(
            self.PATH_COMPANIES, params=assign_params(status=status, clientId=client_id) or None, names_a_company=False
        )
        return [company for company in ApiPayload.items(response) if isinstance(company, dict)]

    def get_company(self, company_id: str) -> Any:
        with self._explain_unreachable(self.UNREACHABLE_COMPANY.format(record_id=company_id)):
            return self._call("company request", lambda: self.poller.get_company(company_id))

    def get_company_logs(self, company_id: str, date_from: str, date_to: str) -> Any:
        return self._call("company log request", lambda: self.poller.get_company_logs(company_id, date_from, date_to))

    def create_company(self, payload: dict[str, Any]) -> Any:
        return self.admin_write(self.PATH_COMPANY_CREATE, payload)

    def create_companies_bulk(self, payload: dict[str, Any]) -> Any:
        return self.admin_write(self.PATH_COMPANY_CREATE_BULK, payload, bulk=True)

    def update_company(self, payload: dict[str, Any]) -> Any:
        return self.admin_write(self.PATH_COMPANY_UPDATE, payload)

    def list_partners(self) -> Any:
        return self._call("partners request", lambda: self.poller.get_partners(), names_a_company=False)

    def list_clients(self) -> Any:
        return self._call("clients request", lambda: self.poller.get_clients(), names_a_company=False)

    def get_client(self, client_id: str) -> Any:
        with self._explain_unreachable(self.UNREACHABLE_CLIENT.format(record_id=client_id)):
            return self._call("client request", lambda: self.poller.get_client(client_id))

    def create_client(self, payload: dict[str, Any]) -> Any:
        return self.admin_write(self.PATH_CLIENT_CREATE, payload)

    def get_user_logs(self, date_from: str, date_to: str | None = None) -> Any:
        return self._call("user log request", lambda: self.poller.get_user_logs(date_from, date_to), names_a_company=False)

    def create_user(self, payload: dict[str, Any]) -> Any:
        return self.admin_write(self.PATH_USER_CREATE, payload)

    def get_issue_evidence(self, issue_id: str) -> Any:
        with self._explain_unknown_id(issue_id):
            return self._call("issue evidence request", lambda: self.poller.get_issue_evidence(issue_id), names_a_company=False)

    def get_issues_evidence_bulk(self, issue_ids: list[str]) -> Any:
        return self._call(
            "bulk issue evidence request", lambda: self.poller.get_issues_evidence_bulk(issue_ids), names_a_company=False
        )

    def add_issue_comment(self, company_id: str, issue_id: str, body: str) -> Any:
        """Post a comment through the SDK; a session response hook records the answer's status.

        The SDK method takes no hooks. requests runs session hooks before it reads the body, so a 4xx whose body breaks
        off still counts as a refusal.
        """
        statuses: list[int] = []

        def record(answer: Any, **_: Any) -> None:
            statuses.append(answer.status_code)

        response_hooks = self.poller._session.hooks.setdefault("response", [])
        response_hooks.append(record)
        try:
            with self._flag_unknown_outcome(self.PATH_ISSUE_COMMENT, statuses):
                return self._call("issue comment request", lambda: self.poller.add_issue_comment(company_id, issue_id, body))
        finally:
            response_hooks.remove(record)

    def change_issue_status(self, issue_id: str, status: str) -> Any:
        """Write one issue's status, in the title-cased form the SDK validates (`ApiVocabulary.ISSUE_STATUS_WRITE_FORM`).

        ASM answers an unknown issue ID with a 422 whose text asks to try again.
        """
        with self._explain_unknown_issue(issue_id):
            return self._call(
                "issue status change", lambda: self.poller.change_issue_status([issue_id], status), names_a_company=False
            )

    @contextmanager
    def _explain_unknown_issue(self, issue_id: str) -> Iterator[None]:
        try:
            yield
        except ApiError as exc:
            if self.UNKNOWN_ISSUE_ANSWER.search(str(exc.__cause__)):
                raise ApiRefusal(self.UNKNOWN_ISSUE.format(record_id=issue_id)) from exc.__cause__
            raise

    def list_company_assets(self, company_id: str) -> Any:
        return self._call("seed assets request", lambda: self.poller.get_seed_assets(company_id))

    def change_asset_status(self, asset_id: str, status: str) -> Any:
        """Write the status of one asset, in the lowercase form the SDK validates."""
        return self._call(
            "asset status change", lambda: self.poller.change_asset_status([asset_id], status), names_a_company=False
        )

    def add_assets(self, company_id: str, **scope: list[str] | None) -> Any:
        """Add domains and IPs to a company's confirmed or excluded list."""
        return self._call("add-assets request", lambda: self.poller.add_assets(company_id, **scope))

    def remove_assets(self, company_id: str, **scope: list[str] | None) -> Any:
        """Take domains and IPs off a company's confirmed or excluded list."""
        return self._call("remove-assets request", lambda: self.poller.remove_assets(company_id, **scope))

    def get_dashboard_scores(self, company_id: str, date_from: str | None, date_to: str | None) -> Any:
        with self._explain_slow_answer("dashboard scores request"):
            return self._call(
                "dashboard scores request",
                lambda: self.poller.get_dashboard_scores(company_id=company_id, date_from=date_from, date_to=date_to),
            )

    def get_last_report(self, company_id: str) -> Any:
        with self._explain_slow_answer("last report request"):
            return self._call("last report request", lambda: self.poller.get_last_report(company_id))

    def get_short_report(self, company_id: str) -> Any:
        with self._explain_slow_answer("reports request"):
            return self._call("reports request", lambda: self.poller.get_reports(company_id))

    def get_report(self, report_id: str) -> Any:
        with (
            self._explain_slow_answer("report request"),
            self._explain_unknown_id(report_id),
            self._explain_unknown_report(report_id),
        ):
            return self._call("report request", lambda: self.poller.get_report(report_id), names_a_company=False)

    def download_report(self, report_id: str) -> Any:
        """One report's bytes; the SDK's read by ID decodes JSON."""
        if str(report_id).strip() in self.DOT_SEGMENTS:
            raise ConfigurationError(f"Invalid report_id {report_id!r}: a report ID cannot be empty, `.` or `..`.")
        with (
            self._explain_slow_answer("report download"),
            self._explain_unknown_id(report_id),
            self._explain_unknown_report(report_id),
        ):
            return self.request(
                self.PATH_REPORT_BY_ID.format(report_id=quote(str(report_id), safe="")), decode=False, names_a_company=False
            )


class SourceHash:
    """A record's content hash under fixed baseline settings: it moves only when the record changes in ASM or the parser changes.

    `ContentHash` follows the instance's settings, so a changed setting moves it; this hash tells the two causes apart.
    """

    OPTIONS: ClassVar[ParseOptions] = ParseOptions(
        include_evidence=False,
        disclosure=LeakDisclosure(LeakRecordsMode.FULL),
        row_limit=CredentialRowLimit(0),
        registrant=RegistrantMask(kinds=frozenset()),
    )
    POLICY: ClassVar[IncidentPolicy] = IncidentPolicy()
    EXTRACTION: ClassVar[IndicatorSelection] = IndicatorSelection()

    @classmethod
    def of(cls, parser: type[RecordParser], item: dict[str, Any]) -> str:
        stamped = cls.EXTRACTION.stamp(cls.POLICY.stamp(parser.COLLECTION, parser.parse(item, cls.OPTIONS)))
        return ContentHash.of({key: value for key, value in stamped.items() if key not in parser.SOURCE_EXCLUDED_FIELDS})


class IncidentBuilder:
    """Turns one company's records of one collection into the incidents a fetch emits.

    Skips are counted by cause: a record without an ID means the response shape changed. Each incident carries
    `source_unchanged`, for the pre-processing rule to refresh a closed incident instead of opening one, and
    `outside_filters`, for the rule to update or close an incident and open none.
    """

    def __init__(
        self, parser: type[RecordParser], options: ParseOptions, settings: FetchSettings, staged: SeenCacheBatch, day: int
    ) -> None:
        self.parser = parser
        self.options = options
        self.settings = settings
        self.staged = staged
        self.day = day
        self.skipped_dedup = 0
        self.skipped_no_id = 0
        self.skipped_filters = 0

    def incident_for(self, item: dict[str, Any], volatile: VolatileFilters | None = None) -> dict[str, Any] | None:
        """The incident for one API record, or None when it is skipped; `volatile` is given on a widened walk only."""
        parsed = self._stamped(self.parser.parse(item, self.options))
        record_id = parsed.get("id") or ""
        if not record_id:
            self.skipped_no_id += 1
            return None
        outside = volatile is not None and not volatile.selects(parsed)
        if outside and not self._holds(record_id):
            self.skipped_filters += 1
            return None
        source_unchanged = False
        if self.settings.dedup_enabled:
            admitted, source_unchanged = self._admitted(record_id, item, parsed)
            if not admitted:
                self.skipped_dedup += 1
                return None
        stamps = {"source_unchanged": source_unchanged, "outside_filters": outside}
        return self._incident(record_id, {**parsed, **stamps})

    def _holds(self, record_id: str) -> bool:
        """Whether the deduplication cache holds the record, that is, the instance took it in."""
        return self.settings.dedup_enabled and self.staged.lookup(record_id) is not None

    def _stamped(self, parsed: dict[str, Any]) -> dict[str, Any]:
        return self.settings.extraction.stamp(self.settings.policy.stamp(self.parser.COLLECTION, parsed))

    def _admitted(self, record_id: str, item: dict[str, Any], parsed: Mapping[str, Any]) -> tuple[bool, bool]:
        """Whether the cache lets the record through, and whether its ASM data comes again unchanged.

        The entry is staged even when the record is not emitted, so a record that stays in the feed never ages out of
        the cache and is not emitted again after the lookback.
        """
        delivery = self.settings.delivery
        if not delivery.caches(parsed["close_reason"]):
            self.staged.release(record_id)
            return False, False
        entry = SeenCache.entry(ContentHash.of(parsed), SourceHash.of(self.parser, item), self.day)
        previous = self.staged.stage(record_id, entry)
        return delivery.emits(previous, entry), SeenCache.source_unchanged(previous, entry)

    def _incident(self, record_id: str, parsed: Mapping[str, Any]) -> dict[str, Any]:
        incident: dict[str, Any] = {
            "name": parsed["title"],
            "details": parsed["summary"],
            "labels": self.parser.labels(parsed),
            "severity": (parsed["severity_xsoar"] if parsed.get("severity_xsoar") is not None else IncidentSeverity.UNKNOWN),
            "rawJSON": json_dumps(parsed, ensure_ascii=False),
            "dbotMirrorId": record_id,
        }
        if parsed.get("occurred"):
            incident["occurred"] = parsed["occurred"]
        return incident


class CollectionFetcher(ABC):
    """Runs one fetch's share of the walk over one company's feed of one collection.

    The feed's cursor runs backwards from the newest record and a walk can span several fetches, so each target
    keeps a watermark and the walk in progress. A status change in ASM does not move a record in the feed; only
    the periodic full re-walk from the history floor reads such a record again.
    """

    parser: ClassVar[type[RecordParser]]
    # Filters on values ASM changes, which a widened re-walk leaves off its request.
    VOLATILE_FILTERS: ClassVar[type[VolatileFilters]] = VolatileFilters

    def __init__(
        self,
        client: Client,
        last_run: dict[str, Any],
        company_id: str,
        settings: FetchSettings,
        options: ParseOptions,
        budget: FetchBudget,
        seen_cache: SeenCache,
        now: float | None = None,
        deadline: float | None = None,
    ) -> None:
        if not company_id:
            raise ConfigurationError(CompanyScope.NO_COMPANY_SELECTED)

        self.client = client
        self.last_run = last_run or {}
        self.company_id = company_id
        self.settings = settings
        self.options = options
        self.budget = budget
        self.collection = self.parser.COLLECTION
        self.target = FetchTarget(company_id, self.collection)
        self.now = time.time() if now is None else now  # one clock for the whole fetch
        self.deadline = deadline  # the `time.monotonic()` reading after which no page is requested
        self.failure: str | None = None  # a walk request that failed after an earlier one; the walk is kept
        # Shared by every company; this company's entries reach it only when its fetch succeeds.
        self.seen_cache = seen_cache
        self.staged = SeenCacheBatch(seen_cache, company_id)
        self.builder = IncidentBuilder(
            self.parser, self.parse_options(options), settings, self.staged, SeenCache.day_of(self.now)
        )
        self.volatile = self.VOLATILE_FILTERS.of(settings.filters)

    @abstractmethod
    def query(self, date_from: str | None, date_to: str | None) -> FeedQuery:
        """The request for the pages of a window, with every filter the instance sets for the collection."""

    def build_request_params(self, date_from: str | None, date_to: str | None, *, widened: bool = False) -> ASMRequestParams:
        query = self.query(date_from, date_to)
        return (self.volatile.widened(query) if widened else query).to_params()

    def parse_options(self, options: ParseOptions) -> ParseOptions:
        return options

    @property
    def _log_tag(self) -> str:
        return f"[GIBASM][fetch-incidents][{self.target}]"

    def fetch(self) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Run this fetch's share of the walk; return the next `lastRun` and the incidents."""
        feeds, state = self._load_state()
        pending = WalkState.from_dict(state.get(FeedStateKey.WALK))
        progress = WalkProgress.of(pending or self._open_walk(state), self.now)
        if pending is not None:
            self._read_head(state, progress)
        if progress.stop is None:
            walk = progress.walk
            self._walk(self._pages(walk.date_from, walk.cursor, widened=walk.widened), progress)
        self._settle_walk(state, progress)
        self._log_summary(state, progress)
        next_run = self._build_next_run(feeds)
        # Charged only after the walk: a fetcher that raises has its incidents discarded and spends none of the budget.
        self.budget.consume(len(progress.emitted))
        return next_run, progress.emitted

    def _load_state(self) -> tuple[dict[str, Any], dict[str, Any]]:
        """The feeds table of `lastRun` and this target's entry in it, both copied."""
        feeds = self.last_run.get(LastRunKey.FEEDS)
        feeds = dict(feeds) if isinstance(feeds, dict) else {}
        company = feeds.get(self.company_id)
        feeds[self.company_id] = dict(company) if isinstance(company, dict) else {}
        state = feeds[self.company_id].get(self.collection)
        state = dict(state) if isinstance(state, dict) else {}
        feeds[self.company_id][self.collection] = state
        return feeds, state

    def _open_walk(self, state: dict[str, Any]) -> WalkState:
        watermark = FeedDate.parse(state.get(FeedStateKey.WATERMARK))
        if watermark is None:
            start = self._first_window_start(state)
            state[FeedStateKey.FLOOR] = start
            return WalkState(date_from=start, full=True)
        floor = state.get(FeedStateKey.FLOOR)
        if floor and self._full_rewalk_due(state):
            return WalkState(date_from=str(floor), full=True, widened=self._widens_rewalk)
        return WalkState(date_from=FeedDate.format(self.settings.window_start(watermark)), full=False)

    @property
    def _widens_rewalk(self) -> bool:
        """Whether a full re-walk asks without the filters on values that change.

        Only under `IncidentDelivery.UPDATES`, where a record that left the filters still has an incident to update;
        only where the pre-processing rule installs, since elsewhere every emitted record opens an alert; and only
        with the cache, which knows the records the instance took in.
        """
        return (
            bool(self.volatile)
            and self.settings.delivery is IncidentDelivery.UPDATES
            and self.settings.dedup_enabled
            and IncidentDelivery.has_preprocessing_rule()
        )

    def _first_window_start(self, state: Mapping[str, Any]) -> str:
        """Where a target that has read no record starts: the floor its first fetch stored, or an earlier configured start.

        A relative `Incidents first fetch` recounted at each fetch would start every empty walk later and skip the
        records stamped between two fetches; a start earlier than the floor can only come from a changed setting.
        """
        configured = self.settings.first_fetch_start(self.now)
        stored = FeedDate.parse(state.get(FeedStateKey.FLOOR))
        return FeedDate.format(configured if stored is None else min(stored, configured))

    def _full_rewalk_due(self, state: dict[str, Any]) -> bool:
        hours = self.settings.full_rewalk_hours
        if hours <= 0:
            return False
        last_full = state.get(FeedStateKey.LAST_FULL_WALK)
        return not isinstance(last_full, int | float) or self.now - last_full >= hours * SECONDS_IN_HOUR

    def _pages(self, date_from: str, cursor: Any = None, *, widened: bool = False) -> Iterable[Any]:
        """The SDK's page generator over the window from `date_from`: from `cursor` on, or from the newest record."""
        try:
            request_params = self.build_request_params(date_from, None, widened=widened)
        except ValueError as exc:
            raise ConfigurationError(f"ASM fetch ({self.target}) has an invalid setting: {exc}") from exc
        return self.client.create_collection_generator(
            collection_name=self.collection,
            request_params=request_params,
            sequpdate=cursor,
        )

    def _read_head(self, state: Mapping[str, Any], progress: WalkProgress) -> None:
        """Read the first page of the feed before a pending walk goes on.

        The walk reads backwards from its cursor, so records added since it started reach the fetch only here.
        With one request per fetch, fetches alternate between the walk and the head, the walk first.
        """
        walk = progress.walk
        head_from = self._head_from(state, walk)
        if head_from is None or not self.settings.reads_head:
            return
        if self.settings.max_requests == 1 and not walk.head_due:
            walk.head_due = True
            return
        walk.head_due = False
        self._emit_head(head_from, progress)
        progress.stop = self._stop_before_next_page(progress)
        if progress.stop is None:
            self._pause()

    def _head_from(self, state: Mapping[str, Any], walk: WalkState) -> str | None:
        """The head page's window start, from the later of the watermark and the walk's newest instant; None if neither."""
        known = [
            moment
            for moment in (FeedDate.parse(state.get(FeedStateKey.WATERMARK)), FeedDate.parse(walk.high))
            if moment is not None
        ]
        if not known:
            return None
        return FeedDate.format(self.settings.window_start(max(known)))

    def _emit_head(self, head_from: str, progress: WalkProgress) -> None:
        """Emit the first page of the window from `head_from`, newest first; a failed request is logged and the walk goes on."""
        # Counted before it is sent: a failed head request still takes one of the fetch's requests.
        progress.requests += 1
        try:
            page = next(iter(self._pages(head_from)), None)
        except (ConnectionException, InputException, ParserException) as exc:
            demisto.error(
                f"{self._log_tag} the head of the feed could not be read; the pending walk goes on: {ApiError.describe(exc)}"
            )
            return
        records = FeedPage.flatten((getattr(page, "raw_dict", None) or {}).get("items"))
        for item in records:
            incident = self.builder.incident_for(item)
            if incident is not None:
                progress.head_incidents.append(incident)
        demisto.debug(
            f"{self._log_tag} head of the feed from {head_from}: read={len(records)} emitted={len(progress.head_incidents)}"
        )

    def _walk(self, pages: Iterable[Any], progress: WalkProgress) -> None:
        """Read pages until the window runs out or a page stops the walk.

        The SDK sends each request as the generator advances, and ends it alike on the last page and on a page it
        cannot read. The server's count on a page of this fetch tells the two apart. A walk that gets no page in this
        fetch is complete: its remaining records have left the window or moved ahead of the watermark.
        """
        requests_before = progress.requests
        try:
            for portion in pages:
                progress.requests += 1
                progress.stop = self._read_page(portion, progress)
                if progress.stop is not None:
                    return
                self._pause()
        except (ConnectionException, InputException, ParserException) as exc:
            failure = f"ASM fetch ({self.target}) failed: {ApiError.describe(exc)}"
            if not progress.requests:
                raise ApiError(failure) from exc
            # The pages already read are kept: the walk stays on the page that failed.
            self.failure = failure
            progress.stop = WalkStop.REQUEST_FAILED
            return
        if progress.requests == requests_before:
            self._log_stale_count(progress.walk)
            progress.stop = WalkStop.COMPLETED
            return
        progress.stop = WalkStop.TRUNCATED if self._ended_early(progress.walk) else WalkStop.COMPLETED

    def _log_stale_count(self, walk: WalkState) -> None:
        if walk.truncated:
            demisto.info(
                f"{self._log_tag} the walk resumed at cursor {walk.cursor!r} ended before its first page; the count it "
                f"kept, {walk.served} of {walk.total}, is from an earlier fetch, so the walk is closed as complete"
            )

    def _ended_early(self, walk: WalkState) -> bool:
        """Whether the walk ended before the server's count reached its total; it then stays at its cursor."""
        if not walk.truncated:
            return False
        demisto.error(
            f"{self._log_tag} the walk ended after {walk.served} of {walk.total} records; "
            f"it stays at cursor {walk.cursor!r} for the next fetch"
        )
        return True

    def _read_page(self, portion: Any, progress: WalkProgress) -> WalkStop | None:
        """Emit one page's incidents and move the walk past it; why the walk stops at this page, or None."""
        raw = getattr(portion, "raw_dict", None) or {}
        self._note_count(progress.walk, portion)
        self._emit(FeedPage.flatten(raw.get("items")), progress)
        cursor = self._next_cursor(portion, raw)
        if cursor in (None, "") or cursor == progress.walk.cursor:
            # Every page with records carries a new cursor; without one the rest of the window cannot be read.
            return WalkStop.STALLED
        progress.advance(cursor)
        return self._stop_before_next_page(progress)

    def _note_count(self, walk: WalkState, portion: Any) -> None:
        """Record the server's count on the page; a moving total is logged, never fatal."""
        count = getattr(portion, "count", None)
        total = FeedPage.count_total(count)
        if total is None:
            return
        if walk.total is not None and walk.total != total:
            demisto.debug(f"{self._log_tag} the server's total for the window moved from {walk.total} to {total} during the walk")
        walk.total = total
        served = FeedPage.count_progress(count)
        walk.served = served[0] if served else None

    @staticmethod
    def _next_cursor(portion: Any, raw: Mapping[str, Any]) -> Any:
        cursor = getattr(portion, "sequpdate", None)
        return raw.get("seqUpdate") if cursor in (None, "") else cursor

    def _stop_before_next_page(self, progress: WalkProgress) -> WalkStop | None:
        """Why the walk stops before another page: the request limit, the incident budget or the time; None if it goes on."""
        if progress.requests >= self.settings.max_requests:
            return WalkStop.REQUEST_LIMIT
        # Checked between pages only: the cursor moves a whole page at a time, so a stop inside a page would
        # skip records. A fetch can therefore emit up to one page past the budget.
        if self.budget.exhausted_with(len(progress.emitted)):
            return WalkStop.BUDGET
        if self.deadline is not None and time.monotonic() >= self.deadline:
            return WalkStop.TIME
        return None

    def _pause(self) -> None:
        """Space the next page's request by the instance's delay, on top of the SDK's own pacing."""
        if self.settings.limits.request_delay:
            time.sleep(self.settings.limits.request_delay)

    def _emit(self, records: list[dict[str, Any]], progress: WalkProgress) -> None:
        """Turn a page's records into incidents, taking each record's feed instant into the walk."""
        volatile = self.volatile if progress.walk.widened else None
        for item in records:
            progress.observe(self.parser.watermark(item))
            incident = self.builder.incident_for(item, volatile)
            if incident is not None:
                progress.incidents.append(incident)

    def _settle_walk(self, state: dict[str, Any], progress: WalkProgress) -> None:
        if progress.stop is WalkStop.COMPLETED:
            self._close_walk(state, progress)
        elif progress.stop is WalkStop.STALLED:
            self._abandon_walk(state, progress.walk)
        else:
            state[FeedStateKey.WALK] = progress.walk.as_dict()

    def _close_walk(self, state: dict[str, Any], progress: WalkProgress) -> None:
        """Promote the walk's newest instant to the watermark and clear the walk.

        A widened walk leaves the watermark alone: it skipped records by its own reading of the filters, newer ones
        among them, and the next walk from the watermark lets the server apply them.
        """
        walk = progress.walk
        if not walk.widened:
            self._promote(state, progress)
        state[FeedStateKey.WALK] = None
        if walk.full:
            state[FeedStateKey.LAST_FULL_WALK] = self.now

    def _promote(self, state: dict[str, Any], progress: WalkProgress) -> None:
        walk = progress.walk
        previous = FeedDate.parse(state.get(FeedStateKey.WATERMARK))
        high = FeedDate.parse(walk.high)
        if high is None and progress.incidents:
            # Records without a feed instant: the clock keeps the next window near the present, not at the floor.
            high = progress.clock
            demisto.debug(f"{self._log_tag} no record carried a feed instant; watermark set from the clock")
        newest = max((moment for moment in (previous, high) if moment is not None), default=None)
        if newest is not None:
            state[FeedStateKey.WATERMARK] = FeedDate.format(newest)

    def _abandon_walk(self, state: dict[str, Any], walk: WalkState) -> None:
        """Drop a walk that cannot continue and promote nothing; deduplication absorbs the records it already emitted."""
        demisto.error(
            f"{self._log_tag} a page returned records without a new "
            f"cursor (still {walk.cursor!r}); the walk from {walk.date_from} is abandoned and the "
            f"watermark stays at {state.get(FeedStateKey.WATERMARK)}"
        )
        state[FeedStateKey.WALK] = None

    def _log_summary(self, state: Mapping[str, Any], progress: WalkProgress) -> None:
        demisto.debug(
            f"{self._log_tag} emitted={len(progress.emitted)} "
            f"deduplicated={self.builder.skipped_dedup} missing_id={self.builder.skipped_no_id} "
            f"filtered={self.builder.skipped_filters} "
            f"budget_reached={progress.stop is WalkStop.BUDGET} requests={progress.requests} full_walk={progress.walk.full} "
            f"completed={progress.stop is WalkStop.COMPLETED} stalled={progress.stop is WalkStop.STALLED} "
            f"date_from={progress.walk.date_from} watermark={state.get(FeedStateKey.WATERMARK)}"
        )

    def _build_next_run(self, feeds: dict[str, Any]) -> dict[str, Any]:
        """The `lastRun` after this fetch, with this company's cache entries published."""
        next_run: dict[str, Any] = dict(self.last_run)
        next_run[LastRunKey.FEEDS] = feeds
        if self.settings.dedup_enabled:
            self.staged.publish()
            next_run[self.parser.SEEN_CACHE_KEY] = self.seen_cache.entries
        else:
            next_run.pop(self.parser.SEEN_CACHE_KEY, None)
        return next_run


class IssueFetcher(CollectionFetcher):
    """The issues feed, asked with the issue filters and the closing statuses."""

    parser = IssueParser
    VOLATILE_FILTERS = IssueVolatileFilters

    def parse_options(self, options: ParseOptions) -> ParseOptions:
        """Records carry no issue flags; the ones the fetch filters on are true on every record it reads."""
        return replace(options, request_flags=self.settings.filters.issue_flags())

    def query(self, date_from: str | None, date_to: str | None) -> FeedQuery:
        filters = self.settings.filters
        return FeedQuery(
            company_id=self.company_id,
            date_from=date_from,
            date_to=date_to,
            count=self.settings.api_page_size,
            status=self.settings.policy.with_closing_statuses(self.collection, filters.issue_statuses),
            category=filters.issue_categories,
            severity=filters.issue_severities,
            asset_discovered=filters.asset_discovered,
            asset_status=filters.issue_asset_status,
            test_name=filters.test_names,
            filter_string=filters.filter_string,
            manual_review=filters.only_manual_review,
            active_scan=filters.only_active_scan,
            manual_severity=filters.only_manual_severity,
            cloud_issue=filters.only_cloud_issue,
            exceeded_asset=filters.only_exceeded_asset,
        )


class AssetFetcher(CollectionFetcher):
    """The assets feed, asked with the asset filters and the closing statuses."""

    parser = AssetParser
    VOLATILE_FILTERS = AssetVolatileFilters

    def query(self, date_from: str | None, date_to: str | None) -> FeedQuery:
        filters = self.settings.filters
        return FeedQuery(
            company_id=self.company_id,
            date_from=date_from,
            date_to=date_to,
            count=self.settings.api_page_size,
            status=self.settings.policy.with_closing_statuses(self.collection, filters.asset_status),
            asset_type=filters.asset_types,
            discover=filters.asset_discover,
            has_issues=filters.asset_has_issues,
        )


class LeakFetcher(CollectionFetcher):
    """The leaks feed, asked with the leak status filter and the closing statuses."""

    parser = LeakParser

    def query(self, date_from: str | None, date_to: str | None) -> FeedQuery:
        filters = self.settings.filters
        return FeedQuery(
            company_id=self.company_id,
            date_from=date_from,
            date_to=date_to,
            count=self.settings.api_page_size,
            status=self.settings.policy.with_closing_statuses(self.collection, filters.leak_statuses),
        )


@dataclass(frozen=True)
class StatusWrite:
    """A status a command wrote to an ASM record, for which the next fetch can forget the record's cache entries.

    A status write does not move the record in the feed, so a write reverted before the full re-walk would leave its
    incident closed while the finding is active again. `collection` is the one whose closing statuses apply:
    `Collection.ISSUES` for an issue or a leak, `Collection.ASSETS` for an asset.
    """

    record_id: str
    collection: str
    status: str
    written: float

    @property
    def key(self) -> str:
        return f"{self.record_id}@{self.written:.6f}"

    def as_entry(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "id": self.record_id,
            "collection": self.collection,
            "status": self.status,
            "written": self.written,
        }

    @classmethod
    def from_entry(cls, entry: Any) -> "StatusWrite | None":
        """The write an integration-context entry holds; None for an entry of any other shape."""
        if not isinstance(entry, dict) or not entry.get("id") or entry.get("collection") not in set(Collection):
            return None
        written = entry.get("written")
        if not isinstance(written, int | float) or isinstance(written, bool):
            return None
        return cls(str(entry["id"]), str(entry["collection"]), clean_text(entry.get("status")).lower(), float(written))

    def reread_under(self, settings: "FetchSettings") -> bool:
        """Whether the next fetch forgets the record's cache entries for this write.

        Under `IncidentDelivery.ONCE` only a status the instance closes on does, as a read in that status would;
        any other write keeps the record to its one alert.
        """
        if settings.delivery is IncidentDelivery.UPDATES:
            return True
        return bool(settings.policy.close_reason(self.collection, self.status))


class StatusWriteLedger:
    """The commands' status writes, kept in the integration context until a fetch reads them.

    Additions and removals merge by `StatusWrite.key`, so a write made while a fetch runs survives that fetch.
    Writes older than `RETENTION_SECONDS` are dropped when the next one is added.
    """

    CONTEXT_KEY: ClassVar[str] = "gib_asm_status_writes"
    MERGE_KEY: ClassVar[Mapping[str, str]] = MappingProxyType({CONTEXT_KEY: "key"})
    RETENTION_SECONDS: ClassVar[int] = 30 * SECONDS_IN_DAY

    @classmethod
    def load(cls) -> list[StatusWrite]:
        """Every write the integration context holds, oldest first."""
        raw = get_integration_context().get(cls.CONTEXT_KEY)
        try:
            entries = json_loads(raw) if isinstance(raw, str) else []
        except ValueError:
            entries = []
        writes = [StatusWrite.from_entry(entry) for entry in entries] if isinstance(entries, list) else []
        return sorted((write for write in writes if write is not None), key=lambda write: write.written)

    @classmethod
    def record(cls, record_ids: Sequence[str], collection: str, status: str, command: str) -> None:
        """Keep a write of `status` to each record and drop the expired writes.

        A failure is logged, not raised: ASM has applied the write, and the next full re-walk reads the record again.
        """
        now = time.time()
        try:
            expired = [write for write in cls.load() if now - write.written > cls.RETENTION_SECONDS]
            written = [StatusWrite(str(record_id), collection, status.lower(), now).as_entry() for record_id in record_ids]
            cls._update([*written, *cls._removals(expired)])
        except Exception as exc:  # noqa: BLE001 - the write in ASM succeeded and is reported
            demisto.error(
                f"[GIBASM][{command}] the status written to {', '.join(record_ids)} could not be kept for the next fetch: {exc}"
            )

    @classmethod
    def forget(cls, writes: Sequence[StatusWrite]) -> None:
        """Remove the writes a fetch read; a failure is logged, and the next fetch reads them again."""
        if not writes:
            return
        try:
            cls._update(cls._removals(writes))
        except Exception as exc:  # noqa: BLE001 - the fetch has delivered; the next fetch reads the writes again
            demisto.error(
                f"{FetchCycle.LOG_TAG} the status writes it read could not be cleared; the next fetch reads them again: {exc}"
            )

    @staticmethod
    def _removals(writes: Iterable[StatusWrite]) -> list[dict[str, Any]]:
        return [{"key": write.key, "remove": True} for write in writes]

    @classmethod
    def _update(cls, entries: list[dict[str, Any]]) -> None:
        set_to_integration_context_with_retries({cls.CONTEXT_KEY: entries}, object_keys=dict(cls.MERGE_KEY))


@dataclass(frozen=True)
class TargetReading:
    """What one fetch did for one target: when it read it, the incidents it gave, and why it failed, if it did."""

    read: float
    incidents: int = 0
    failure: str = ""


class FetchState:
    """The fetch state as `gibasm-get-fetch-state` shows it: one row per target of the last fetch.

    A row holds what `lastRun` keeps for the target and what the last fetch that read it did. A target the last
    fetch did not reach keeps the reading of the fetch before.
    """

    WALK_NOT_STARTED: ClassVar[str] = "not started"
    WALK_IN_PROGRESS: ClassVar[str] = "in progress"
    WALK_COMPLETE: ClassVar[str] = "complete"
    READING_KEYS: ClassVar[tuple[str, ...]] = ("last_read", "last_incidents", "last_failure")
    # Up to `FetchStateStore.MAX_TARGETS` rows go into the integration context, which every fetch rewrites.
    FAILURE_LIMIT: ClassVar[int] = 300

    @classmethod
    def after(
        cls,
        last_run: Mapping[str, Any],
        rotation: TargetRotation,
        next_offset: int,
        readings: Mapping[FetchTarget, TargetReading],
        earlier: Mapping[str, Any],
        now: float,
    ) -> dict[str, Any]:
        """The state a fetch leaves, with at most `FetchStateStore.MAX_TARGETS` rows."""
        feeds = last_run.get(LastRunKey.FEEDS)
        feeds = feeds if isinstance(feeds, dict) else {}
        kept = {
            (row.get("company_id"), row.get("collection")): row for row in earlier.get("targets") or [] if isinstance(row, dict)
        }
        targets = rotation.targets[: FetchStateStore.MAX_TARGETS]
        rows = [
            cls._row(target, feeds, readings.get(target), kept.get((target.company_id, target.collection))) for target in targets
        ]
        discovery = last_run.get(LastRunKey.COMPANIES)
        discovered = discovery.get("ts") if isinstance(discovery, dict) else None
        rule_checked = last_run.get(LastRunKey.RULE_CHECKED)
        return {
            "fetched": now,
            "rule_state": last_run.get(LastRunKey.RULE_STATE) or None,
            "rule_checked": rule_checked if cls._seconds(rule_checked) else None,
            "discovered": discovered if cls._seconds(discovered) else None,
            "next_target": str(rotation.targets[next_offset % len(rotation.targets)]),
            "next_offset": next_offset,
            "omitted": len(rotation.targets) - len(targets),
            "targets": rows,
        }

    @classmethod
    def _row(
        cls, target: FetchTarget, feeds: Mapping[str, Any], reading: TargetReading | None, earlier: Mapping[str, Any] | None
    ) -> dict[str, Any]:
        company = feeds.get(target.company_id)
        state = company.get(target.collection) if isinstance(company, dict) else None
        state = state if isinstance(state, dict) else {}
        walk = WalkState.from_dict(state.get(FeedStateKey.WALK))
        watermark = state.get(FeedStateKey.WATERMARK) or None
        last_full = state.get(FeedStateKey.LAST_FULL_WALK)
        row: dict[str, Any] = {
            "company_id": target.company_id,
            "collection": target.collection,
            "watermark": watermark,
            "walk": cls._walk_label(walk, bool(watermark or state.get(FeedStateKey.FLOOR))),
            "walk_from": walk.date_from if walk else None,
            "walk_records_read": walk.served if walk else None,
            "walk_records_total": walk.total if walk else None,
            "walk_requests": walk.pages if walk else None,
            "last_full_walk": FeedDate.of_epoch(last_full) if cls._seconds(last_full) else None,
        }
        if reading is not None:
            row.update(
                last_read=FeedDate.of_epoch(reading.read),
                last_incidents=reading.incidents,
                last_failure=reading.failure[: cls.FAILURE_LIMIT],
            )
        else:
            row.update({key: (earlier or {}).get(key) for key in cls.READING_KEYS})
        return row

    @classmethod
    def _walk_label(cls, walk: WalkState | None, read_before: bool) -> str:
        if walk is not None:
            return cls.WALK_IN_PROGRESS
        return cls.WALK_COMPLETE if read_before else cls.WALK_NOT_STARTED

    @staticmethod
    def _seconds(value: Any) -> TypeGuard[int | float]:
        return isinstance(value, int | float) and not isinstance(value, bool)


class FetchStateStore:
    """The fetch state, kept in the integration context for `gibasm-get-fetch-state`.

    `lastRun` is the fetch's own, so each fetch leaves this copy after it stores `lastRun`. The whole integration
    context is rewritten on every change, so the copy holds at most `MAX_TARGETS` rows. XSOAR keeps no `lastRun` of a
    fetch that fails, so after one the copy also tells the next fetch where the rotation goes on.
    """

    CONTEXT_KEY: ClassVar[str] = "gib_asm_fetch_state"
    MAX_TARGETS: ClassVar[int] = 1500
    FAILURE_LIMIT: ClassVar[int] = 2000

    @classmethod
    def load(cls) -> dict[str, Any]:
        """The state the last fetch left; empty before the first fetch, or for a value of another shape."""
        raw = get_integration_context().get(cls.CONTEXT_KEY)
        try:
            state = json_loads(raw) if isinstance(raw, str) else {}
        except ValueError:
            state = {}
        return state if isinstance(state, dict) else {}

    @classmethod
    def keep(cls, state: Callable[[], Mapping[str, Any]]) -> None:
        """Replace the copy with what `state` builds; a failure is logged, and the next fetch writes it again."""
        try:
            set_to_integration_context_with_retries({cls.CONTEXT_KEY: dict(state())})
        except Exception as exc:  # noqa: BLE001 - the fetch has delivered
            demisto.error(f"{FetchCycle.LOG_TAG} the fetch state could not be kept for `gibasm-get-fetch-state`: {exc}")

    @classmethod
    def note_failure(cls, reason: str, now: float) -> None:
        """Add to the copy that the fetch ending at `now` failed, and why; the next fetch that delivers drops the note."""
        try:
            kept = cls.load()
        except Exception as exc:  # noqa: BLE001 - the fetch's own failure is the one to report
            demisto.error(f"{FetchCycle.LOG_TAG} the fetch state could not be read to note the failed fetch: {exc}")
            return
        cls.keep(lambda: {**kept, "failed": now, "failure": reason[: cls.FAILURE_LIMIT]})


class FetchCycle:
    """One `fetch-incidents` run over every (company, collection) target of the instance, in turn.

    A failed target is logged and the others go on. The run fails only when every target it started failed and
    none delivered an incident.
    """

    # XSOAR drops a fetch that runs past its command timeout with everything it read. After this,
    # no target starts and no page is requested; the targets left go first next time.
    TIME_ALLOWANCE_SECONDS: ClassVar[int] = 180
    # A company provisioned after the last discovery is fetched within the hour.
    DISCOVERY_TTL_SECONDS: ClassVar[int] = 3600
    FETCHERS: ClassVar[Mapping[str, type[CollectionFetcher]]] = MappingProxyType(
        {fetcher.parser.COLLECTION: fetcher for fetcher in (IssueFetcher, AssetFetcher, LeakFetcher)}
    )
    LOG_TAG: ClassVar[str] = "[GIBASM][fetch-incidents]"

    def __init__(
        self,
        client: Client,
        plan: FetchPlan,
        options: ParseOptions,
        last_run: dict[str, Any],
        now: float | None = None,
        rule: "PreProcessRuleCheck | None" = None,
    ) -> None:
        self.client = client
        self.plan = plan
        self.options = options
        self.last_run = last_run
        self.rule = rule
        self.readings: dict[FetchTarget, TargetReading] = {}
        # The schema the caches in `lastRun` were written under.
        self.seen_schema = last_run.get(LastRunKey.SEEN_SCHEMA)
        self.now = time.time() if now is None else now
        self.budget = FetchBudget(plan.settings.max_incidents_per_fetch)
        self.pacer = plan.settings.limits.pacer()
        self.incidents: list[dict[str, Any]] = []
        self.failures: list[str] = []
        self.attempted = 0

    def run(self) -> None:
        started = time.monotonic()
        demisto.debug(
            f"{self.LOG_TAG} platform={IncidentDelivery.platform() or '-'} delivery={self.plan.settings.delivery.name.lower()}"
        )
        if self.rule is not None:
            self.rule.at_fetch(self.last_run, self.now, updates=self.plan.settings.delivery is IncidentDelivery.UPDATES)
        companies = self.companies()
        writes = StatusWriteLedger.load()
        self._forget_written_records(writes)
        seen_caches = self._load_seen_caches()
        rotation = TargetRotation.of(companies, self.plan.collections, self._stored_offset())
        next_offset = self._fetch_in_turn(rotation, seen_caches, started)
        self._log_cache_sizes(seen_caches)
        self._store_seen_caches(seen_caches)
        self._deliver(next_offset, writes, rotation)

    def companies(self) -> list[str]:
        """The typed company IDs, or every active company the key can see, cached in `lastRun` for `DISCOVERY_TTL_SECONDS`."""
        scope = self.plan.scope
        if scope.explicit:
            return list(scope.explicit)
        if not scope.discover_all:
            raise ConfigurationError(CompanyScope.NO_COMPANY_SELECTED)
        cached = self._cached_discovery()
        if cached:
            return cached
        self.pacer.before_request()
        discovered = self._discover()
        self.last_run[LastRunKey.COMPANIES] = {"ids": discovered, "ts": self.now}
        demisto.debug(f"{self.LOG_TAG} discovered companies: {discovered}")
        return discovered

    def _discover(self) -> list[str]:
        discovered = [
            str(company.get("id"))
            for company in self.client.list_companies(status=CompanyStatus.ACTIVE.value)
            if isinstance(company, dict) and company.get("id")
        ]
        if not discovered:
            raise ConfigurationError(CompanyScope.NO_COMPANY_REACHABLE)
        return discovered

    def _cached_discovery(self) -> list[str]:
        cached = self.last_run.get(LastRunKey.COMPANIES)
        if not isinstance(cached, dict):
            return []
        resolved_at = cached.get("ts")
        companies = cached.get("ids")
        if (
            isinstance(resolved_at, int | float)
            and isinstance(companies, list)
            and companies
            and self.now - resolved_at < self.DISCOVERY_TTL_SECONDS
        ):
            return [str(company) for company in companies]
        return []

    def _forget_written_records(self, writes: Sequence[StatusWrite]) -> None:
        """Forget the cache entries of every record a command wrote a status to, so that its next read is a first sighting.

        Under `IncidentDelivery.UPDATES` the entry stays without its hashes, so a widened re-walk still knows the
        instance took the record in; under `IncidentDelivery.ONCE` it is dropped.
        """
        record_ids = frozenset(write.record_id for write in writes if write.reread_under(self.plan.settings))
        if not record_ids:
            return
        updates = self.plan.settings.delivery is IncidentDelivery.UPDATES
        for fetcher in self.FETCHERS.values():
            key = fetcher.parser.SEEN_CACHE_KEY
            if key in self.last_run:
                raw = self.last_run[key]
                self.last_run[key] = SeenCache.forgetting(raw, record_ids) if updates else SeenCache.without(raw, record_ids)
        demisto.debug(f"{self.LOG_TAG} {len(record_ids)} record(s) with a status written since the last fetch are read again")

    def _load_seen_caches(self) -> dict[str, SeenCache]:
        """One deduplication cache per collection, read once and shared by every company."""
        retention_seconds = SeenCache.retention_seconds(self.plan.settings.dedup_lookback_days)
        return {
            collection: SeenCache.load(
                self.last_run.get(self.FETCHERS[collection].parser.SEEN_CACHE_KEY),
                retention_seconds,
                now=self.now,
                schema=self.seen_schema,
            )
            for collection in self.plan.collections
        }

    def _stored_offset(self) -> Any:
        """Where the rotation starts: the position in `lastRun`, or after a failed fetch the one the fetch state holds.

        XSOAR keeps no `lastRun` of a fetch that fails, and targets that fail slowly would starve the ones after them.
        """
        try:
            state = FetchStateStore.load()
        except Exception as exc:  # noqa: BLE001 - the position in `lastRun` still applies
            demisto.error(f"{self.LOG_TAG} the fetch state could not be read for the next target: {exc}")
            state = {}
        if state.get("failed") and "next_offset" in state:
            return state["next_offset"]
        return self.last_run.get(LastRunKey.TARGET_OFFSET)

    def _fetch_in_turn(self, rotation: TargetRotation, seen_caches: Mapping[str, SeenCache], started: float) -> int:
        """Fetch the targets in rotation order until time or budget runs out; return where the next fetch starts."""
        deadline = started + self.TIME_ALLOWANCE_SECONDS
        for position, target in enumerate(rotation.in_order()):
            cut = self._cut(deadline)
            if cut is not None:
                demisto.debug(f"{self.LOG_TAG} {cut} reached before {target}; it goes first next time")
                return rotation.offset_of(position)
            self.pacer.before_request()
            self._fetch_target(target, seen_caches[target.collection], deadline)
        return 0

    def _cut(self, deadline: float) -> str | None:
        if time.monotonic() >= deadline:
            return "time allowance"
        if self.budget.exhausted:
            return "incident budget"
        return None

    def _fetch_target(self, target: FetchTarget, seen_cache: SeenCache, deadline: float) -> None:
        self.attempted += 1
        try:
            fetcher = self.FETCHERS[target.collection](
                client=self.client,
                last_run=self.last_run,
                company_id=target.company_id,
                settings=self.plan.settings,
                options=self.options,
                budget=self.budget,
                seen_cache=seen_cache,
                now=self.now,
                deadline=deadline,
            )
            self.last_run, collected = fetcher.fetch()
        except DemistoException as exc:
            self._record_failure(target, str(exc))
        except Exception as exc:  # noqa: BLE001 - one target's defect must not cost the others their incidents and state
            self._record_failure(target, f"{type(exc).__name__}: {exc}")
            demisto.error(f"{self.LOG_TAG} {target}: {format_exc()}")
        else:
            self.incidents.extend(collected)
            self.readings[target] = TargetReading(self.now, len(collected))
            if fetcher.failure:
                self._record_failure(target, fetcher.failure, len(collected))

    def _record_failure(self, target: FetchTarget, reason: str, incidents: int = 0) -> None:
        self.failures.append(f"{target}: {reason}")
        self.readings[target] = TargetReading(self.now, incidents, reason)
        demisto.error(f"{self.LOG_TAG} {target} failed, continuing: {reason}")

    def _log_cache_sizes(self, seen_caches: Mapping[str, SeenCache]) -> None:
        """Log each cache's size, in debug mode only: measuring a cache serializes all of it."""
        if self.plan.settings.dedup_enabled and is_debug_mode():
            for collection, cache in seen_caches.items():
                demisto.debug(f"{self.LOG_TAG} deduplication cache for {collection}: {cache.describe()}")

    def _store_seen_caches(self, seen_caches: Mapping[str, SeenCache]) -> None:
        """Write every deduplication cache back to `lastRun` in the form `SeenCache.SCHEMA` describes.

        A selected cache is written as loaded even when none of its targets succeeded, since loading dropped the
        source head of every entry from another schema. Without deduplication the selected caches stay as the targets
        left them.
        """
        self._age_unselected_caches()
        if not self.plan.settings.dedup_enabled:
            return
        for collection, cache in seen_caches.items():
            key = self.FETCHERS[collection].parser.SEEN_CACHE_KEY
            if key in self.last_run:
                self.last_run[key] = cache.entries
        if any(fetcher.parser.SEEN_CACHE_KEY in self.last_run for fetcher in self.FETCHERS.values()):
            self.last_run[LastRunKey.SEEN_SCHEMA] = SeenCache.SCHEMA

    def _age_unselected_caches(self) -> None:
        """Age the caches of the collections the instance does not fetch, and drop the ones left empty.

        A collection selected again within the lookback finds its records cached, so they raise no second alert.
        """
        retention_seconds = SeenCache.retention_seconds(self.plan.settings.dedup_lookback_days)
        for collection, fetcher in self.FETCHERS.items():
            key = fetcher.parser.SEEN_CACHE_KEY
            if collection in self.plan.collections or key not in self.last_run:
                continue
            entries = SeenCache.load(self.last_run[key], retention_seconds, now=self.now, schema=self.seen_schema).entries
            if entries:
                self.last_run[key] = entries
            else:
                del self.last_run[key]

    def _deliver(self, next_offset: int, writes: Sequence[StatusWrite], rotation: TargetRotation) -> None:
        """Hand XSOAR the next `lastRun` and the incidents, clear the status writes read, leave the fetch state for
        `gibasm-get-fetch-state`, and fail if every target failed.

        A run that delivered incidents does not fail: an error could cost the incidents just handed over, which the
        caches already hold. A run that fails keeps the status writes for the next fetch, since XSOAR keeps no `lastRun` of it.
        """
        self.last_run[LastRunKey.TARGET_OFFSET] = next_offset
        demisto.setLastRun(self.last_run)
        demisto.incidents(self.incidents)
        every_target_failed = bool(self.attempted) and len(self.failures) >= self.attempted
        fails = every_target_failed and not self.incidents
        if not fails:
            StatusWriteLedger.forget(writes)
        FetchStateStore.keep(
            lambda: FetchState.after(self.last_run, rotation, next_offset, self.readings, FetchStateStore.load(), self.now)
        )
        if not every_target_failed:
            return
        failed = "Every ASM fetch target failed in this iteration: " + "; ".join(self.failures)
        if fails:
            raise AsmError(failed)
        demisto.error(f"{self.LOG_TAG} {failed}; the {len(self.incidents)} incident(s) read before are delivered")


class RuleScriptChoice(StrEnum):
    """What the connection test does when the pack's pre-processing rule has no script (`Pre-processing rule script`)."""

    REPORT = "Report"
    FILL_IN = "Fill in"
    OFF = "Off"

    @classmethod
    def from_setting(cls, value: Any) -> "RuleScriptChoice":
        return Vocabulary.option(cls, value, "`Pre-processing rule script`", cls.REPORT)


class RuleState(StrEnum):
    """What a fetch found when it last looked at the pack's pre-processing rule."""

    CHECKED = "checked"
    COMMAND_CHECKED = "checked by gibasm-check-preprocessing-rule"


class PreProcessRuleCheck:
    """The check that the pack's pre-processing rule has its script, run by the connection test, the fetch and
    `gibasm-check-preprocessing-rule`.

    The rule file names the script by `scriptName` only, since demisto/content refuses a `scriptID` there, and an
    installation can leave the ID empty; such a rule drops no duplicate. The server calls of the connection test and of
    the command run with the permissions of the user who ran them. A rule an administrator changed is left alone.
    """

    RULE_NAME: ClassVar[str] = "GIB ASM Rule All Types"
    SCRIPT_NAME: ClassVar[str] = "GIBASMIncidentUpdate"
    NO_SCRIPT: ClassVar[str] = f"The pre-processing rule `{RULE_NAME}` has no script, so it drops no duplicate"
    SELECT_BY_HAND: ClassVar[str] = "Open the rule in the Pre-Process Rules settings and select"
    REPORT: ClassVar[str] = f"{NO_SCRIPT}. {SELECT_BY_HAND} `{SCRIPT_NAME}`, or set `Pre-processing rule script` to `Fill in`."
    NOT_FILLED: ClassVar[str] = (
        f"{NO_SCRIPT}, and the connection test could not select `{SCRIPT_NAME}` in it. {SELECT_BY_HAND} the script."
    )
    NOT_READ: ClassVar[str] = (
        "The pre-processing rules could not be read (GET /preprocess/rules{status}); press Test as a user who may read "
        f"the Pre-Process Rules settings, check the rule `{RULE_NAME}` by hand, or set `Pre-processing rule script` to `Off`."
    )
    NOT_FETCHED: ClassVar[str] = "No incident is fetched until the rule has its script."
    # The role a script runs as when Run as is left at Limited User.
    LIMITED_USER_ROLE: ClassVar[str] = "DBotWeakRole"
    LIMITED_USER: ClassVar[str] = (
        f"The script `{SCRIPT_NAME}` of the pre-processing rule `{RULE_NAME}` runs as Limited User, which does not read "
        "incidents that carry roles, so the records of such incidents open duplicates. Set the script's Run as to "
        "DBotRole, or to a role that can read every Group-IB ASM incident, and save it; Cortex XSOAR 8 has you detach the "
        "script first. Then check that the rule still names the script. Or set `Pre-processing rule script` to `Off` to "
        "leave the rule unchecked."
    )
    REPORT_AT_FETCH: ClassVar[str] = f"{REPORT} {NOT_FETCHED}"
    NOT_FILLED_AT_FETCH: ClassVar[str] = (
        f"{NO_SCRIPT}, and the fetch could not select `{SCRIPT_NAME}` in it. Press Test on the instance, or open the rule "
        f"in the Pre-Process Rules settings and select the script. {NOT_FETCHED}"
    )
    NOT_CONFIRMED_AT_FETCH: ClassVar[str] = (
        "The fetch could not read the pre-processing rules (GET /preprocess/rules{status}), and "
        f"`gibasm-check-preprocessing-rule` has not checked the rule `{RULE_NAME}` under this version of the pack; "
        "without its script the rule drops no duplicate. Run `!gibasm-check-preprocessing-rule` on this instance in the "
        "War Room, as a user who may read the Pre-Process Rules settings: it checks the rule as the connection test does "
        "and lets the fetch go on. If it cannot read the rules either, check under Pre-Process Rules that the rule has its "
        f"script, then set `Pre-processing rule script` to `Off`. {NOT_FETCHED}"
    )
    NOT_APPLIED: ClassVar[str] = (
        f"The pre-processing rule `{RULE_NAME}` is not checked on this instance: `Pre-processing rule script` is `Off`, "
        "`Incident delivery` gives each record one alert, or the platform does not install the rule."
    )
    CONFIRMED: ClassVar[str] = (
        f"The pre-processing rule `{RULE_NAME}` has its script or was set up by an administrator. A fetch of this "
        "instance that cannot read the rules goes on under this check while the pack stays at version {version}."
    )
    # Where `gibasm-check-preprocessing-rule` keeps that it checked the rule, with the pack version it ran under. A
    # connection test does not keep it: the server does not store the integration context a test writes.
    CONFIRMED_KEY: ClassVar[str] = "gib_asm_rule_confirmed"
    LOG_TAG: ClassVar[str] = "[GIBASM][test-module]"

    def __init__(self, choice: RuleScriptChoice, request: Callable[..., Any] | None = None, log_tag: str = LOG_TAG) -> None:
        self.choice = choice
        self.log_tag = log_tag
        self._request = request or demisto.internalHttpRequest
        self._found: dict[str, Any] | None = None

    @classmethod
    def from_params(cls, params: Mapping[str, Any], log_tag: str = LOG_TAG) -> "PreProcessRuleCheck":
        return cls(RuleScriptChoice.from_setting(params.get("preprocess_rule_script")), log_tag=log_tag)

    @property
    def _applies(self) -> bool:
        return self.choice is not RuleScriptChoice.OFF and IncidentDelivery.has_preprocessing_rule()

    def run(self) -> None:
        """The connection test's check for an instance that fetches: a rule left without its script fails the test.

        Rules that cannot be read refuse the instance rather than pass a rule that may lack its script.
        """
        if not self._applies:
            return
        self._found = None
        status, rules = self._call("GET", "/preprocess/rules")
        if not isinstance(rules, list):
            raise ConfigurationError(self.NOT_READ.format(status=f", HTTP {status}" if status is not None else ""))
        rule = self._scriptless_rule(rules)
        if rule is not None and self.choice is RuleScriptChoice.REPORT:
            raise ConfigurationError(self.REPORT)
        if rule is not None and not self._fill_in(rule):
            raise ConfigurationError(self.NOT_FILLED)
        if self._runs_the_script(rules) and self._script().get("runAs") == self.LIMITED_USER_ROLE:
            raise ConfigurationError(self.LIMITED_USER)

    def check_now(self, *, updates: bool) -> CommandResults:
        """`gibasm-check-preprocessing-rule`: the connection test's check, run as the user, kept for the fetch."""
        if not (updates and self._applies):
            return CommandResults(readable_output=self.NOT_APPLIED, ignore_auto_extract=True)
        self.run()
        set_to_integration_context_with_retries({self.CONFIRMED_KEY: {"version": PACK_VERSION, "at": time.time()}})
        return CommandResults(readable_output=self.CONFIRMED.format(version=PACK_VERSION), ignore_auto_extract=True)

    @classmethod
    def confirmed_at(cls) -> float | None:
        """When `gibasm-check-preprocessing-rule` last checked the rule under this version of the pack; None otherwise."""
        raw = get_integration_context().get(cls.CONFIRMED_KEY)
        try:
            kept = json_loads(raw) if isinstance(raw, str) else None
        except ValueError:
            return None
        if not isinstance(kept, dict) or kept.get("version") != PACK_VERSION:
            return None
        at = kept.get("at")
        return float(at) if isinstance(at, int | float) and not isinstance(at, bool) else None

    def run_quietly(self) -> None:
        """The connection test's check for an instance that does not fetch: under `Fill in` it selects the script where it can.

        Nothing fails the test: an instance that fetches later is checked again by its fetch.
        """
        try:
            self.run()
        except ConfigurationError as exc:
            demisto.debug(f"{self.log_tag} the instance does not fetch, so the test goes on: {exc}")

    def at_fetch(self, last_run: dict[str, Any], now: float, *, updates: bool = True) -> None:
        """The fetch's check, on every run: a rule without its script stops the fetch unless it is filled in.

        An installation of the pack, of the same version too, can empty the rule's script, so no run trusts an earlier
        look. A fetch runs without a user and the server may not let it read the rules. It then goes on only when
        `gibasm-check-preprocessing-rule` checked the rule under this version of the pack (`confirmed_at`), and stops
        otherwise, so an instance never fetches with a rule nobody could check. Where the check does not apply,
        `updates` being whether the instance updates incidents, `lastRun` keeps nothing of it.
        """
        if not (updates and self._applies):
            last_run.pop(LastRunKey.RULE_CHECKED, None)
            last_run.pop(LastRunKey.RULE_STATE, None)
            return
        self._found = None
        status, rules = self._call("GET", "/preprocess/rules")
        if isinstance(rules, list):
            rule = self._scriptless_rule(rules)
            if rule is not None and self.choice is RuleScriptChoice.REPORT:
                raise ConfigurationError(self.REPORT_AT_FETCH)
            if rule is not None and not self._fill_in(rule):
                raise ConfigurationError(self.NOT_FILLED_AT_FETCH)
            state = RuleState.CHECKED
        else:
            answered = f", HTTP {status}" if status is not None else ""
            if self.confirmed_at() is None:
                raise ConfigurationError(self.NOT_CONFIRMED_AT_FETCH.format(status=answered))
            demisto.debug(
                f"{self.log_tag} the pre-processing rules could not be read (GET /preprocess/rules{answered}); "
                "gibasm-check-preprocessing-rule checked the rule under this version"
            )
            state = RuleState.COMMAND_CHECKED
        last_run[LastRunKey.RULE_CHECKED] = now
        last_run[LastRunKey.RULE_STATE] = state.value

    def _fill_in(self, rule: Mapping[str, Any]) -> bool:
        """Select the script in the rule; whether the server saved it."""
        script_id = self._script_id()
        if not script_id:
            return False
        _, saved = self._call("POST", "/preprocess/rule", {**rule, "scriptID": script_id, "version": -1})
        if saved is None:
            return False
        demisto.debug(f"{self.log_tag} selected {self.SCRIPT_NAME} as the script of the pre-processing rule `{self.RULE_NAME}`")
        return True

    def _scriptless_rule(self, rules: list[Any]) -> dict[str, Any] | None:
        """The pack's rule among `rules` when it is enabled and names the script without its ID; None otherwise."""
        rule = next((rule for rule in rules if isinstance(rule, dict) and rule.get("name") == self.RULE_NAME), None)
        if (
            rule is None
            or rule.get("enabled") is not True
            or rule.get("action") != "script"
            or rule.get("scriptName") != self.SCRIPT_NAME
            or rule.get("scriptID")
        ):
            return None
        return rule

    def _runs_the_script(self, rules: list[Any]) -> bool:
        """Whether the pack's rule is enabled and runs the pack's script."""
        rule = next((rule for rule in rules if isinstance(rule, dict) and rule.get("name") == self.RULE_NAME), None)
        return (
            rule is not None
            and rule.get("enabled") is True
            and rule.get("action") == "script"
            and rule.get("scriptName") == self.SCRIPT_NAME
        )

    def _script_id(self) -> str:
        """The script's ID from the server's automation search; empty when it finds none."""
        script_id = self._script().get("id")
        return str(script_id) if script_id else ""

    def _script(self) -> dict[str, Any]:
        """The script as the server's automation search returns it, asked once per check; empty when it finds none."""
        if self._found is None:
            _, found = self._call("POST", "/automation/search", {"page": 0, "size": 1, "query": f'id:"{self.SCRIPT_NAME}"'})
            scripts = found.get("scripts") if isinstance(found, dict) else None
            found_script: dict[str, Any] = next(
                (script for script in scripts or [] if isinstance(script, dict) and script.get("id")), {}
            )
            self._found = found_script
            return found_script
        return self._found

    def _call(self, method: str, uri: str, body: dict[str, Any] | None = None) -> tuple[int | None, Any]:
        """The HTTP status, None when absent, and the parsed body of a 2xx answer, `{}` when not JSON; None otherwise."""
        try:
            response = self._request(method, uri, json_dumps(body) if body is not None else None) or {}
        except Exception as exc:  # noqa: BLE001 - an unreachable server API is reported, not raised
            demisto.debug(f"{self.log_tag} {method} {uri} failed: {exc}")
            return None, None
        status = response.get("statusCode")
        if not isinstance(status, int):
            demisto.debug(f"{self.log_tag} {method} {uri} answered {status}")
            return None, None
        if not 200 <= status < 300:
            demisto.debug(f"{self.log_tag} {method} {uri} answered {status}")
            return status, None
        try:
            return status, json_loads(response.get("body") or "{}")
        except ValueError:
            return status, {}


class ConnectionTest:
    """`test-module`: every setting holds, the key reaches the API, and a fetching instance can read its first feed.

    A fetch falls back from a template it cannot render, so the templates are rendered here on a sample record.
    """

    FETCH_WITHOUT_COMPANY: ClassVar[str] = (
        "Fetch is enabled but no company is selected. Set `Company IDs`, or enable `Fetch every available company`."
    )
    LOG_TAG: ClassVar[str] = PreProcessRuleCheck.LOG_TAG

    def __init__(self, client: Client, params: Mapping[str, Any]) -> None:
        self.client = client
        self.params = params

    def run(self) -> str:
        fetches = flag_setting(self.params.get("isFetch"), "`Fetch incidents`")
        plan, rule = self._checked_settings()
        pacer = plan.settings.limits.pacer()
        pacer.before_request()
        companies = self.client.list_companies(status=CompanyStatus.ACTIVE.value)
        if not fetches:
            if plan.settings.delivery is IncidentDelivery.UPDATES:
                rule.run_quietly()
            return "ok"
        self._check_scope(plan.scope, companies)
        pacer.before_request()
        self._probe_feed(plan, companies)
        if plan.settings.delivery is IncidentDelivery.UPDATES:
            rule.run()
        else:
            demisto.debug(f"{self.LOG_TAG} the pre-processing rule is not checked: each record raises one alert")
        return "ok"

    def _probe_feed(self, plan: FetchPlan, companies: list[dict[str, Any]]) -> None:
        company_id = plan.scope.explicit[0] if plan.scope.explicit else str(companies[0].get("id"))
        collection = plan.collections[0]
        try:
            self.client.list_collection_page(collection, FeedQuery(company_id=company_id, count=1).to_body())
        except ApiError as exc:
            raise ApiError(
                f"The API key lists the companies but cannot read `{collection}` for company {company_id}, "
                f"the first target of the fetch: {exc}"
            ) from exc

    def _checked_settings(self) -> tuple[FetchPlan, PreProcessRuleCheck]:
        """Read every setting, so that an invalid one is refused before the first request."""
        connection = ConnectionSettings.from_params(self.params)
        options = ParseOptions.from_params(self.params, connection.base_url)
        for parser in PARSERS:
            NameTemplate(options.name_template(parser.COLLECTION)).check(parser.NAME_DISPLAY, parser.sample())
        options.portal.check()
        plan = FetchPlan.from_params(self.params)
        # The plan reads this switch only without typed company IDs; an invalid value is refused either way.
        flag_setting(self.params.get("fetch_all_companies"), CompanyScope.DISCOVERY_SWITCH)
        return plan, PreProcessRuleCheck.from_params(self.params)

    @classmethod
    def _check_scope(cls, scope: CompanyScope, companies: list[dict[str, Any]]) -> None:
        if scope.explicit:
            reachable = {str(company.get("id")) for company in companies if isinstance(company, dict)}
            unreachable = [company for company in scope.explicit if company not in reachable]
            if unreachable:
                raise ConfigurationError("These company IDs are not active for this API key: " + ", ".join(unreachable))
        elif not scope.discover_all:
            raise ConfigurationError(cls.FETCH_WITHOUT_COMPANY)
        elif not companies:
            raise ConfigurationError(CompanyScope.NO_COMPANY_REACHABLE)


class CommandGroup(ABC):
    """The commands of one domain, sharing the client, the parse options and the request limits."""

    def __init__(self, client: Client, options: ParseOptions, limits: RequestLimits) -> None:
        self.client = client
        self.options = options
        self.limits = limits

    @abstractmethod
    def routes(self) -> dict[str, Callable[[CommandArgs], Any]]:
        """The command names the group answers, each bound to its method."""

    @staticmethod
    def _list_result(prefix: str, title: str, data: Any, key_field: str | list[str] = "id") -> CommandResults:
        items = ApiPayload.items(data)
        return CommandResults(
            outputs_prefix=prefix,
            outputs_key_field=key_field,
            outputs=items,
            readable_output=tableToMarkdown(title, items, removeNull=True),
            raw_response=data,
            ignore_auto_extract=True,
        )

    @staticmethod
    def _object_result(prefix: str, title: str, data: Any, key_field: str = "id") -> CommandResults:
        record = data if isinstance(data, dict) else {}
        return CommandResults(
            outputs_prefix=prefix,
            outputs_key_field=key_field,
            outputs=record,
            readable_output=tableToMarkdown(title, record, removeNull=True),
            raw_response=data,
            ignore_auto_extract=True,
        )


class TenancyCommands(CommandGroup):
    """Commands over what the account can see: its companies, partners and clients, and the company and user logs."""

    def routes(self) -> dict[str, Callable[[CommandArgs], Any]]:
        return {
            "gibasm-list-companies": self.list_companies,
            "gibasm-get-company": self.get_company,
            "gibasm-get-company-logs": self.get_company_logs,
            "gibasm-list-partners": self.list_partners,
            "gibasm-list-clients": self.list_clients,
            "gibasm-get-client": self.get_client,
            "gibasm-get-user-logs": self.get_user_logs,
        }

    def list_companies(self, args: CommandArgs) -> CommandResults:
        statuses = Vocabulary.of(CompanyStatus).select(args.get("status") or CompanyStatus.ACTIVE.value, "company status")
        items = self.client.list_companies(status=statuses, client_id=args.get("client_id") or None)
        return CommandResults(
            outputs_prefix="GIBASM.Company",
            outputs_key_field="id",
            outputs=items,
            readable_output=tableToMarkdown(
                "Group-IB ASM companies",
                items,
                headers=["id", "name", "status", "website", "clientId"],
                removeNull=True,
            ),
            raw_response=items,
            ignore_auto_extract=True,
        )

    def get_company(self, args: CommandArgs) -> CommandResults:
        company_id = args.company_id()
        data = self.client.get_company(company_id)
        record = dict(data) if isinstance(data, dict) else {}
        # The single-company answer has no `id`, the key every other command joins on.
        record.setdefault("id", company_id)
        return self._object_result("GIBASM.Company", f"Group-IB ASM company {company_id}", record)

    def get_company_logs(self, args: CommandArgs) -> CommandResults:
        company_id = args.company_id()
        args.require("date_from", "date_to")
        data = self.client.get_company_logs(company_id, self._day(args, "date_from"), self._day(args, "date_to"))
        rows = ApiPayload.company_log_rows(data)
        return CommandResults(
            outputs_prefix="GIBASM.CompanyLog",
            outputs_key_field=["companyId", "timestamp", "action"],
            outputs=rows,
            readable_output=tableToMarkdown(f"Group-IB ASM company log: {company_id}", rows, removeNull=True)
            if rows
            else f"No log entries for company {company_id} in the window.",
            raw_response=data,
            ignore_auto_extract=True,
        )

    def list_partners(self, _args: CommandArgs) -> CommandResults:
        contacts = self.options.account_contacts
        return self._list_result("GIBASM.Partner", "Group-IB ASM partners", contacts.managers(self.client.list_partners()))

    def list_clients(self, _args: CommandArgs) -> CommandResults:
        contacts = self.options.account_contacts
        return self._list_result("GIBASM.Client", "Group-IB ASM clients", contacts.managers(self.client.list_clients()))

    def get_client(self, args: CommandArgs) -> CommandResults:
        args.require("client_id")
        client_id = args["client_id"]
        data = self.options.account_contacts.managers(self.client.get_client(client_id))
        record = dict(data) if isinstance(data, dict) else {}
        # The answer carries `id`; the requested ID fills it only when it is missing.
        record.setdefault("id", client_id)
        return self._object_result("GIBASM.Client", f"Group-IB ASM client {client_id}", record)

    def get_user_logs(self, args: CommandArgs) -> CommandResults:
        args.require("date_from")
        answer = self.client.get_user_logs(self._day(args, "date_from"), FeedDate.day(args.get("date_to"), "date_to"))
        data = self.options.account_contacts.user_log(answer)
        return self._list_result("GIBASM.UserLog", "Group-IB ASM user log", data, key_field=["timestamp", "action"])

    @staticmethod
    def _day(args: CommandArgs, name: str) -> str:
        day = FeedDate.day(args[name], name)
        if day is None:
            raise ConfigurationError(f"Invalid {name} {args[name]!r}: use YYYY-MM-DD.")
        return day


class ProvisioningCommands(CommandGroup):
    """Administration writes that count against the license; each needs `acknowledge_license_impact=true`."""

    LICENSE_IMPACT_NOT_ACKNOWLEDGED: ClassVar[str] = (
        "This command changes what counts against the Group-IB ASM license. "
        "Re-run with `acknowledge_license_impact=true` to confirm."
    )
    NOTHING_TO_UPDATE: ClassVar[str] = (
        "Nothing to update: give at least one of name, branches, website, root_indicator, "
        "use_only_confirmed_assets, use_auto_resolving_cloud_assets."
    )

    def routes(self) -> dict[str, Callable[[CommandArgs], Any]]:
        return {
            "gibasm-create-client": self.create_client,
            "gibasm-create-user": self.create_user,
            "gibasm-create-company": self.create_company,
            "gibasm-create-companies-bulk": self.create_companies_bulk,
            "gibasm-update-company": self.update_company,
        }

    def create_client(self, args: CommandArgs) -> CommandResults:
        # The API refuses a client without `partnerId`.
        args.require("name", "country", "partner_id")
        self._require_license_ack(args)
        payload = assign_params(
            name=args.get("name"),
            country=args.get("country"),
            partnerId=args.get("partner_id"),
            industry=args.get("industry"),
            managerId=args.get("manager_id"),
        )
        data = self.client.create_client(payload)
        return self._created_result("GIBASM.Client", f"Client `{args['name']}` create request submitted.", data, "clientId")

    def create_user(self, args: CommandArgs) -> CommandResults:
        args.require("name", "email", "role", "access_type")
        role = str(args["role"]).strip().lower()
        access_type = str(args["access_type"]).strip().lower()
        Vocabulary.of(UserRole).choose(role, "user role")
        Vocabulary.of(AccessType).choose(access_type, "access type")
        # A client user needs `client_id`, a partner user `partner_id`.
        owner_argument = f"{access_type}_id"
        if not args.get(owner_argument):
            raise ConfigurationError(f"A user with access type `{access_type}` needs `{owner_argument}`.")
        self._require_license_ack(args)
        payload = assign_params(
            name=args["name"],
            email=args["email"],
            role=role,
            accessType=access_type,
            clientId=args.get("client_id"),
            partnerId=args.get("partner_id"),
        )
        data = self.client.create_user(payload)
        return self._created_result("GIBASM.User", f"User `{args['email']}` create request submitted.", data, "userId")

    def create_company(self, args: CommandArgs) -> CommandResults:
        body = self._company_create_body(args)
        self._require_license_ack(args)
        data = self.client.create_company(body)
        return self._created_result("GIBASM.Company", f"Company `{args['name']}` create request submitted.", data, "companyId")

    def create_companies_bulk(self, args: CommandArgs) -> CommandResults:
        args.require("companies")
        self._require_license_ack(args)
        specs = self._company_specs(args)
        data = self.client.create_companies_bulk({"companies": [self._company_create_body(spec) for spec in specs]})
        answer = AdminWriteResponse(data)
        status = answer.envelope.get("status")
        created = answer.created()
        errors = answer.entry_errors()
        return CommandResults(
            outputs_prefix="GIBASM.CompanyBulkCreate",
            outputs={"status": status, "count": answer.envelope.get("count"), "created": created, "errors": errors},
            readable_output=self._bulk_summary(len(specs), status, created, errors),
            raw_response=data,
            ignore_auto_extract=True,
        )

    def update_company(self, args: CommandArgs) -> CommandResults:
        company_id = args.company_id()
        self._require_license_ack(args)
        data = self.client.update_company(self._company_update_body(company_id, args))
        record = AdminWriteResponse(data).record()
        record["id"] = company_id
        return CommandResults(
            outputs_prefix="GIBASM.Company",
            outputs_key_field="id",
            outputs=record,
            readable_output=f"Company {company_id} update request submitted.",
            raw_response=data,
            ignore_auto_extract=True,
        )

    @classmethod
    def _require_license_ack(cls, args: CommandArgs) -> None:
        if not args.flag("acknowledge_license_impact"):
            raise ConfigurationError(cls.LICENSE_IMPACT_NOT_ACKNOWLEDGED)

    @staticmethod
    def _company_specs(args: CommandArgs) -> list[dict[str, Any]]:
        specs = args.json("companies")
        if not isinstance(specs, list) or not specs or not all(isinstance(spec, dict) for spec in specs):
            raise ConfigurationError("`companies` must be a JSON array of objects with client_id, root and name.")
        return specs

    @staticmethod
    def _company_create_body(spec: Mapping[str, Any]) -> dict[str, Any]:
        """One `companies/create` body from command arguments or a bulk entry."""
        missing = [name for name in ("client_id", "root", "name") if not spec.get(name)]
        if missing:
            raise ConfigurationError(f"A company needs {', '.join(missing)}.")
        return {
            "clientId": spec["client_id"],
            "root": spec["root"],
            "name": spec["name"],
            "licenseType": spec.get("license_type") or "asm",
            "activeScan": flag_setting(spec.get("active_scan"), "`active_scan`"),
            "subAsRoot": flag_setting(spec.get("sub_as_root"), "`sub_as_root`"),
            # Always sent: the API refuses a body without `branch` and accepts an empty list.
            "branch": argToList(spec.get("branch")),
        }

    @classmethod
    def _company_update_body(cls, company_id: str, args: CommandArgs) -> dict[str, Any]:
        payload = assign_params(
            companyId=company_id,
            # A list on the wire: the API answers a string with a bare HTTP 400.
            branches=argToList(args.get("branches")) or None,
            name=args.get("name"),
            website=args.get("website"),
            rootIndicator=args.get("root_indicator"),
            useOnlyConfirmedAssets=args.boolean("use_only_confirmed_assets"),
            useAutoResolvingCloudAssets=args.boolean("use_auto_resolving_cloud_assets"),
        )
        if len(payload) == 1:
            raise ConfigurationError(cls.NOTHING_TO_UPDATE)
        return payload

    @staticmethod
    def _bulk_summary(requested: int, status: Any, created: list[dict[str, Any]], errors: list[dict[str, Any]]) -> str:
        readable = f"Bulk create request submitted for {requested} company(ies): {len(created)} created, {len(errors)} refused."
        if not created and not errors:
            readable += f" The API answered with status `{status}` and listed no company."
        if created:
            readable += "\n" + tableToMarkdown("Created", created, removeNull=True)
        if errors:
            readable += "\n" + tableToMarkdown("Refused", errors, removeNull=True)
        return readable

    @staticmethod
    def _created_result(prefix: str, message: str, data: Any, *id_keys: str) -> CommandResults:
        """Result of a create: the acknowledged record with its ID under `id`."""
        record = AdminWriteResponse(data).record(*id_keys)
        if record.get("id"):
            message += f" ID: {record['id']}."
        return CommandResults(
            outputs_prefix=prefix,
            outputs_key_field="id",
            outputs=record,
            readable_output=message,
            raw_response=data,
            ignore_auto_extract=True,
        )


class FeedCommands(CommandGroup):
    """Commands that read a feed for each company, in the window and with the filters the call sends.

    The body is built by `FeedQuery`, as the fetch's is, and keeps the date window beside the cursor.
    """

    CURSOR_OF_SEVERAL_COMPANIES: ClassVar[str] = (
        "`seq_update` is a position in one company's feed; pass a single `company_id` with it."
    )

    def _feed_page(
        self,
        collection: str,
        company_id: str,
        args: CommandArgs,
        cursor: Any = None,
        *,
        default_count: int = RequestLimits.DEFAULT_PAGE_SIZE,
        **filters: Any,
    ) -> tuple[list[dict[str, Any]], Any]:
        """One page of a collection for one company: its records and the API's answer."""
        payload = FeedQuery(
            company_id=company_id,
            date_from=FeedDate.normalize(args.get("date_from"), "date_from"),
            date_to=FeedDate.normalize(args.get("date_to"), "date_to"),
            count=args.page_size(self.limits.page_size_limit, default_count),
            **filters,
        ).to_body()
        cursor = FeedPage.normalize_cursor(cursor)
        if cursor is not None:
            payload["seqUpdate"] = cursor

        response = self.client.list_collection_page(collection, payload)
        return FeedPage.flatten(response.get("items") if isinstance(response, dict) else response), response

    def _feed_listing(
        self,
        parser: type[RecordParser],
        args: CommandArgs,
        options: ParseOptions,
        **filters: Any,
    ) -> list[CommandResults]:
        """One listing result over a page per company, then a paging result per company."""
        companies = self._feed_companies(args)
        pacer = self.limits.pacer()
        parsed_items: list[dict[str, Any]] = []
        responses: list[Any] = []
        paging: list[CommandResults] = []
        for company_id in companies:
            pacer.before_request()
            records, response = self._feed_page(parser.COLLECTION, company_id, args, args.get("seq_update"), **filters)
            parsed_items.extend(parser.parse(record, options) for record in records)
            responses.append(options.raw_payloads.apply(response, parser.COLLECTION))
            paging.append(self._paging_result(parser.COLLECTION, company_id, response, records))
        return [self._listing_result(parser, parsed_items, responses, options.row_limit), *paging]

    @classmethod
    def _feed_companies(cls, args: CommandArgs) -> list[str]:
        companies = args.company_ids()
        if len(companies) > 1 and args.get("seq_update"):
            raise ConfigurationError(cls.CURSOR_OF_SEVERAL_COMPANIES)
        return companies

    @classmethod
    def _listing_result(
        cls,
        parser: type[RecordParser],
        parsed_items: list[dict[str, Any]],
        responses: list[Any],
        row_limit: CredentialRowLimit,
    ) -> CommandResults:
        left_out = [(record.get("id"), record.get("leaks_not_copied") or 0) for record in parsed_items]
        return CommandResults(
            outputs_prefix=parser.OUTPUTS_PREFIX,
            outputs_key_field="id",
            outputs=parsed_items,
            readable_output=tableToMarkdown(parser.TABLE_TITLE, parsed_items, headers=list(parser.TABLE_HEADERS), removeNull=True)
            + cls._rows_not_copied(left_out, row_limit),
            raw_response=responses[0] if len(responses) == 1 else responses,
            ignore_auto_extract=True,
        )

    @classmethod
    def _rows_not_copied(cls, left_out: Sequence[tuple[Any, int]], row_limit: CredentialRowLimit) -> str:
        """The War Room line naming the credential rows the row limit left out of each record; empty when none.

        The row count shown is ASM's, so without the line a shorter list would look like rows ASM did not serve.
        """
        cut = [(record_id, number) for record_id, number in left_out if number > 0]
        if not cut:
            return ""
        listed = cls._enumerated([f"{number} of record {record_id}" for record_id, number in cut])
        return (
            f"\n{sum(number for _, number in cut)} credential row(s) not copied, {listed}: "
            f"`{CredentialRowLimit.DISPLAY}` is set to `{row_limit.maximum}`."
        )

    @staticmethod
    def _enumerated(parts: Sequence[str]) -> str:
        """The parts as a sentence lists them: `a`, `a and b`, `a, b and c`."""
        return parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])} and {parts[-1]}"

    @staticmethod
    def _paging_result(collection: str, company_id: str, response: Any, records: list[dict[str, Any]]) -> CommandResults:
        """The cursor for a playbook to page on; the next call must repeat the same `date_from` and `date_to` with it."""
        raw = response if isinstance(response, dict) else {}
        total = FeedPage.count_total(raw.get("count"))
        of_total = f" of {total}" if total is not None else ""
        return CommandResults(
            outputs_prefix="GIBASM.Paging",
            outputs_key_field=["collection", "company_id"],
            outputs={
                "collection": collection,
                "company_id": company_id,
                "seqUpdate": raw.get("seqUpdate"),
                "returned": len(records),
                "total": total,
            },
            readable_output=f"{collection} for company {company_id}: {len(records)}{of_total} record(s) on this page.",
            ignore_auto_extract=True,
        )


class StatusWriteOutcome(StrEnum):
    """The outcome of a status write to one record.

    `refused` means ASM refused the write (`is_refusal`); `failed` is any other failure: a 5xx, a timeout, a lost connection.
    """

    WRITTEN = "written"
    REFUSED = "refused"
    FAILED = "failed"


class StatusWriteNote(str):
    """What a write answers when ASM took the status another way than the status change; it becomes the row's reason."""


@dataclass(frozen=True)
class StatusWriteRow:
    """One record's row in a status-write result."""

    record_id: str
    status: str
    outcome: StatusWriteOutcome
    reason: str = ""

    def output(self) -> dict[str, str]:
        return {"id": self.record_id, "status": self.status, "outcome": self.outcome.value, "reason": self.reason}


@dataclass(frozen=True)
class StatusWriteRun:
    """Writes one status to several records, one request per record, spaced by the instance's delay.

    How ASM handles several IDs in one request is unverified. Each written record goes to `StatusWriteLedger` at once,
    so the next fetch reads it even when Cortex stops the run midway. The result always holds one row per record, in the
    War Room and the context; a run that wrote no record returns it as a warning entry, which the War Room marks and
    which does not fail the task that reads the rows.
    """

    OUTCOME_UNKNOWN: ClassVar[str] = (
        "ASM may have applied the status before the request failed; run the command again for this ID to be sure."
    )

    command: str
    collection: str
    noun: str
    outputs_prefix: str
    # The status as sent, and the filter form the ledger keeps.
    status: str
    ledger_status: str

    def run(self, record_ids: Sequence[str], write: Callable[[str, str], Any], pacer: RequestPacer) -> CommandResults:
        rows: list[StatusWriteRow] = []
        failures: list[ApiError] = []
        for record_id in record_ids:
            pacer.before_request()
            try:
                answer = write(record_id, self.status)
            except ApiError as exc:
                failure = self._annotated(exc)
                failures.append(failure)
                outcome = StatusWriteOutcome.REFUSED if is_refusal(failure) else StatusWriteOutcome.FAILED
                rows.append(StatusWriteRow(record_id, self.status, outcome, str(failure)))
            else:
                note = str(answer) if isinstance(answer, StatusWriteNote) else ""
                rows.append(StatusWriteRow(record_id, self.status, StatusWriteOutcome.WRITTEN, note))
                StatusWriteLedger.record([record_id], self.collection, self.ledger_status, self.command)
        written = [row.record_id for row in rows if row.outcome is StatusWriteOutcome.WRITTEN]
        outputs = [row.output() for row in rows]
        if not written:
            self._log_none_written(rows, failures)
        return CommandResults(
            outputs_prefix=self.outputs_prefix,
            outputs_key_field="id",
            outputs=outputs,
            readable_output=tableToMarkdown(
                f"Status `{self.status}` written to {len(written)} of {len(rows)} {self.noun}(s)",
                outputs,
                headers=["id", "outcome", "reason"],
                removeNull=True,
            ),
            raw_response=outputs,
            entry_type=None if written else EntryType.WARNING,
            ignore_auto_extract=True,
        )

    def _annotated(self, failure: ApiError) -> ApiError:
        """The failure, with `OUTCOME_UNKNOWN` added when ASM may have applied the write.

        The integration sends a status write once, behind the SDK's retries, and writing a status twice is harmless,
        so the text asks for a rerun.
        """
        cause = failure.__cause__
        if is_refusal(failure) or cause is None or not RetryPolicy.outcome_unknown(cause):
            return failure
        annotated = ApiError(f"{failure} {self.OUTCOME_UNKNOWN}")
        annotated.__cause__ = cause
        return annotated.with_traceback(failure.__traceback__)

    def _log_none_written(self, rows: Sequence[StatusWriteRow], failures: Sequence[ApiError]) -> None:
        """Log a run that wrote no record, with every record's reason.

        A refusal is logged without a traceback; any other failure with the traceback of the first.
        """
        unknown = any(self.OUTCOME_UNKNOWN in row.reason for row in rows)
        took = f"is known to have taken the status `{self.status}`" if unknown else f"took the status `{self.status}`"
        text = f"No {self.noun} {took}: " + "; ".join(f"{row.record_id}: {row.reason}" for row in rows)
        failed = [failure for failure, row in zip(failures, rows, strict=True) if row.outcome is StatusWriteOutcome.FAILED]
        if failed:
            demisto.error(f"[GIBASM][{self.command}] {text}\n{''.join(format_exception(failed[0]))}")
        else:
            demisto.debug(f"[GIBASM][{self.command}] refused: {text}")


class IssueCommands(FeedCommands):
    """The issue commands: listing, lookup, evidence, identifiers, status and comments.

    The API has no by-ID endpoint for an issue, so a lookup pages backwards through the window.
    """

    DEFAULT_EVIDENCE_ROW_LIMIT: ClassVar[int] = 100
    DEFAULT_ISSUE_SEARCH_PAGES: ClassVar[int] = 5
    DEFAULT_ISSUE_SEARCH_PAGE_SIZE: ClassVar[int] = 500
    WIDEN_THE_SEARCH: ClassVar[str] = "Widen `date_from`/`date_to`, or raise `count` or `max_pages`."
    DEFAULT_WINDOW: ClassVar[str] = "Without `date_from` the API searches the last 30 days."
    # Characters that open Markdown emphasis, links, images or HTML; `tableToMarkdown` escapes `|` and the backtick.
    MARKDOWN_SPECIALS: ClassVar[re.Pattern[str]] = re.compile(r"[\\*_~\[\]<>]")
    # A bare link the War Room recognizes, and the characters escaped inside one.
    BARE_LINK: ClassVar[re.Pattern[str]] = re.compile(r"((?:https?://|www\.)[^\s<>]+)", re.IGNORECASE)
    LINK_SPECIALS: ClassVar[re.Pattern[str]] = re.compile(r"[\\\[\]<>]")

    def routes(self) -> dict[str, Callable[[CommandArgs], Any]]:
        return {
            "gibasm-list-issues": self.list_issues,
            "gibasm-get-issue": self.get_issue,
            "gibasm-get-issue-evidence": self.get_issue_evidence,
            "gibasm-get-issue-evidence-bulk": self.get_issue_evidence_bulk,
            "gibasm-change-issue-status": self.change_issue_status,
            "gibasm-add-issue-comment": self.add_issue_comment,
            "gibasm-extract-issue-iocs": self.extract_issue_iocs,
        }

    def list_issues(self, args: CommandArgs) -> list[CommandResults]:
        filters = self._filters(args)
        flags = frozenset(key for key in FetchFilters.ISSUE_FLAGS if filters[key])
        return self._feed_listing(IssueParser, args, replace(self.options, request_flags=flags), **filters)

    @staticmethod
    def _filters(args: CommandArgs) -> dict[str, Any]:
        return {
            "status": ApiVocabulary.ISSUE_STATUSES.select(args.get("status"), "status"),
            "severity": ApiVocabulary.ISSUE_SEVERITIES.select(args.get("severity"), "severity"),
            "asset_discovered": ApiVocabulary.ASSET_DISCOVERY.select(args.get("asset_discovered"), "asset_discovered"),
            "asset_status": ApiVocabulary.ASSET_STATUSES.select(args.get("asset_status"), "asset_status"),
            "category": IssueCategory.select(args.get("category"), "category"),
            "test_name": text_list(args.get("test_name")),
            "filter_string": str(args.get("filter_string") or "").strip() or None,
            "manual_review": args.boolean("manual_review"),
            "active_scan": args.boolean("active_scan"),
            "manual_severity": args.boolean("manual_severity"),
            "cloud_issue": args.boolean("cloud_issue"),
            "exceeded_asset": args.boolean("exceeded_asset"),
        }

    def get_issue(self, args: CommandArgs) -> list[CommandResults]:
        match, response = self._find_issue(args)
        issue_id = args["issue_id"]
        if match is None:
            return [
                CommandResults(
                    readable_output=f"Issue {issue_id} was not found in the requested window. {self._search_advice(args)}",
                    raw_response=self._search_stop(response),
                    ignore_auto_extract=True,
                )
            ]
        parsed = IssueParser.parse(match, self.options)
        main = CommandResults(
            outputs_prefix=IssueParser.OUTPUTS_PREFIX,
            outputs_key_field="id",
            outputs=parsed,
            readable_output=tableToMarkdown(
                f"Group-IB ASM issue {issue_id}", parsed, headers=list(IssueParser.TABLE_HEADERS), removeNull=True
            )
            + self._rows_not_copied([(parsed["id"], parsed["leaks_not_copied"])], self.options.row_limit),
            raw_response=self.options.raw_payloads.apply(match, Collection.ISSUES),
            ignore_auto_extract=True,
        )
        return [main]

    def _search_advice(self, args: CommandArgs) -> str:
        return self.WIDEN_THE_SEARCH if args.get("date_from") else f"{self.DEFAULT_WINDOW} {self.WIDEN_THE_SEARCH}"

    @staticmethod
    def _search_stop(response: Any) -> dict[str, Any]:
        """A missed search's raw response: the last page's cursor and total, without its unrelated issues."""
        raw = response if isinstance(response, dict) else {}
        return {"seqUpdate": raw.get("seqUpdate"), "total": FeedPage.count_total(raw.get("count"))}

    def get_issue_evidence(self, args: CommandArgs) -> CommandResults:
        args.require("issue_id")
        issue_id = args["issue_id"]
        limit = args.positive_count("limit", self.DEFAULT_EVIDENCE_ROW_LIMIT)
        data = self.client.get_issue_evidence(issue_id)
        payloads = self.options.raw_payloads
        evidence = IssueEvidence.of_issue(issue_id, data, payloads)
        return CommandResults(
            outputs_prefix="GIBASM.IssueEvidence",
            outputs_key_field="issue_id",
            outputs=evidence.output(limit),
            readable_output=self._evidence_table(evidence, limit, payloads.disclosure),
            raw_response=payloads.evidence_answer(data),
            ignore_auto_extract=True,
        )

    @staticmethod
    def _evidence_table(evidence: IssueEvidence, limit: int, disclosure: LeakDisclosure) -> str:
        rows = [IssueCommands._markdown_safe(row) for row in evidence.shown(limit)]
        readable = tableToMarkdown(f"Group-IB ASM evidence for issue {evidence.issue_id}", rows, removeNull=True)
        if len(evidence.rows) > limit:
            readable += f"\n{len(evidence.rows) - limit} more row(s) not shown; raise `limit` to include them."
        if evidence.withheld > 0:
            readable += (
                f"\n{evidence.withheld} credential row(s) withheld: `Leaked credential rows` is set to `{disclosure.mode}`."
            )
        return readable

    @staticmethod
    def _markdown_safe(row: Any) -> Any:
        """The row with its text escaped, so that it shows as written.

        Evidence holds text Markdown would render: `<pwd:len=8,stars=6>` as a link, a masked `1******8` as emphasis,
        and the markup a darkweb post or a service banner quotes.
        """
        if not isinstance(row, dict):
            return row
        return {key: IssueCommands._markdown_text(value) for key, value in row.items()}

    @staticmethod
    def _markdown_text(value: Any) -> Any:
        """A cell's text escaped; a nested list or object is first rendered as `tableToMarkdown` renders it.

        A bare link keeps its `_`, `*` and `~`: the War Room ends a link at the first backslash.
        """
        if isinstance(value, list | dict):
            value = formatCell(value, False)
        if not isinstance(value, str):
            return value
        return "".join(
            (IssueCommands.LINK_SPECIALS if index % 2 else IssueCommands.MARKDOWN_SPECIALS).sub(r"\\\g<0>", piece)
            for index, piece in enumerate(IssueCommands.BARE_LINK.split(value))
        )

    def get_issue_evidence_bulk(self, args: CommandArgs) -> CommandResults:
        args.require("issue_ids")
        issue_ids = text_list(args["issue_ids"])
        limit = args.positive_count("limit", self.DEFAULT_EVIDENCE_ROW_LIMIT)
        data = self.client.get_issues_evidence_bulk(issue_ids)
        payloads = self.options.raw_payloads
        evidence = IssueEvidence.of_bulk(data, payloads)
        entries = [issue.output(limit) for issue in evidence]
        return CommandResults(
            outputs_prefix="GIBASM.IssueEvidence",
            outputs_key_field="issue_id",
            outputs=entries,
            readable_output=self._bulk_evidence_table(entries) + self._withheld_in_bulk(evidence, payloads.disclosure),
            raw_response=payloads.evidence_answer(data),
            ignore_auto_extract=True,
        )

    @staticmethod
    def _bulk_evidence_table(entries: list[dict[str, Any]]) -> str:
        readable = tableToMarkdown(
            "Group-IB ASM evidence for issues",
            entries,
            headers=["issue_id", "category", "test_name", "supported", "count", "reason"],
            removeNull=True,
        )
        unsupported = [entry["issue_id"] for entry in entries if not entry["supported"]]
        if unsupported:
            readable += "\nNot served by the bulk endpoint, fetch with `gibasm-get-issue-evidence`: " + ", ".join(unsupported)
        return readable

    @staticmethod
    def _withheld_in_bulk(evidence: list[IssueEvidence], disclosure: LeakDisclosure) -> str:
        """The line naming the credential rows the disclosure mode withheld, per issue; empty when none were.

        The table's `count` includes them; without this line they would look like rows ASM did not send.
        """
        withheld = [(issue.withheld, issue.issue_id) for issue in evidence if issue.withheld > 0]
        if not withheld:
            return ""
        listed = IssueCommands._enumerated([f"{count} of issue {issue_id}" for count, issue_id in withheld])
        return (
            f"\n{sum(count for count, _ in withheld)} credential row(s) withheld, {listed}: "
            f"`Leaked credential rows` is set to `{disclosure.mode}`."
        )

    def change_issue_status(self, args: CommandArgs) -> CommandResults:
        args.require("issue_ids", "status")
        token = ApiVocabulary.ISSUE_STATUSES.choose(args["status"], "issue status")
        run = StatusWriteRun(
            command="gibasm-change-issue-status",
            collection=Collection.ISSUES,
            noun="issue",
            outputs_prefix="GIBASM.IssueStatusChange",
            status=ApiVocabulary.ISSUE_STATUS_WRITE_FORM[token],
            ledger_status=token,
        )
        return run.run(args.record_ids("issue_ids"), self.client.change_issue_status, self.limits.pacer())

    def add_issue_comment(self, args: CommandArgs) -> CommandResults:
        company_id = args.company_id()
        args.require("issue_id", "body")
        data = self.client.add_issue_comment(
            company_id=company_id,
            issue_id=args["issue_id"],
            body=args["body"],
        )
        return CommandResults(
            outputs_prefix="GIBASM.IssueComment",
            outputs_key_field="issue_id",
            outputs={"issue_id": args["issue_id"], "company_id": company_id, "response": data},
            readable_output=f"Comment posted to issue {args['issue_id']}.",
            raw_response=data,
            ignore_auto_extract=True,
        )

    def extract_issue_iocs(self, args: CommandArgs) -> CommandResults:
        """The identifiers on one issue's attribution path, with no reputation: they are the organization's own assets."""
        match, response = self._find_issue(args)
        issue_id = args["issue_id"]
        if match is None:
            return self._no_iocs(issue_id, response, args)
        iocs = AttributionPath.of(dict_safe_get(match, ["body", "path"])).iocs()
        rows = [{"type": name, "values": ", ".join(values)} for name, values in iocs.items() if values]
        # `tableToMarkdown` renders no rows as a title and "No entries".
        readable = (
            tableToMarkdown(f"Group-IB ASM identifiers on issue {issue_id}", rows, headers=["type", "values"], removeNull=True)
            if rows
            else f"Issue {issue_id} names no identifiers on its attribution path."
        )
        # The raw response carries only the credential rows the row limit copies.
        left_out = self.options.rows_not_copied(IssueParser.body(match).get("leaks"))
        readable += self._rows_not_copied([(issue_id, left_out)], self.options.row_limit)
        return CommandResults(
            outputs_prefix="GIBASM.IssueIOC",
            outputs_key_field="issue_id",
            outputs={"issue_id": issue_id, "found": True, **iocs},
            readable_output=readable,
            raw_response=self.options.raw_payloads.apply(match, Collection.ISSUES),
            ignore_auto_extract=True,
        )

    def _no_iocs(self, issue_id: Any, response: Any, args: CommandArgs) -> CommandResults:
        """The result when the search did not find the issue."""
        return CommandResults(
            outputs_prefix="GIBASM.IssueIOC",
            outputs_key_field="issue_id",
            outputs={"issue_id": issue_id, "found": False, **{name: [] for name in AttributionPath.IOC_BUCKETS}},
            readable_output=(
                f"Issue {issue_id} was not found in the requested window, so no identifiers were extracted. "
                f"{self._search_advice(args)}"
            ),
            raw_response=self._search_stop(response),
            ignore_auto_extract=True,
        )

    def _find_issue(self, args: CommandArgs) -> tuple[dict[str, Any] | None, Any]:
        """The issue `issue_id` names, or None, with the last page the search read."""
        args.require("issue_id")
        issue_id = str(args["issue_id"])
        max_pages = args.positive_count("max_pages", self.DEFAULT_ISSUE_SEARCH_PAGES)
        pacer = self.limits.pacer()
        response: Any = None
        for company_id in self._feed_companies(args):
            match, response = self._search_company(company_id, issue_id, args, max_pages, pacer)
            if match is not None:
                return match, response
        return None, response

    def _search_company(
        self,
        company_id: str,
        issue_id: str,
        args: CommandArgs,
        max_pages: int,
        pacer: RequestPacer,
    ) -> tuple[dict[str, Any] | None, Any]:
        """Page backwards through one company's window: the issue, or None, with the last page read.

        The typed cursor is normalized to the API's type (an integer when all digits), so a first page
        that returns the same cursor ends the search as a stall.
        """
        cursor = FeedPage.normalize_cursor(args.get("seq_update"))
        response: Any = None
        for _ in range(max_pages):
            pacer.before_request()
            records, response = self._feed_page(
                Collection.ISSUES, company_id, args, cursor, default_count=self.DEFAULT_ISSUE_SEARCH_PAGE_SIZE
            )
            match = next((record for record in records if str(record.get("id")) == issue_id), None)
            if match is not None:
                return match, response
            next_cursor = (response if isinstance(response, dict) else {}).get("seqUpdate")
            if not records or next_cursor in (None, "") or next_cursor == cursor:
                break
            cursor = next_cursor
        return None, response


class AssetCommands(FeedCommands):
    """The asset commands: listing, the company's scope, and status and scope writes.

    The license counts domains and IPs in status `new` or `confirmed`, or only confirmed ones when the company sets
    `useOnlyConfirmedAssets`. A status write of `new` or `confirmed`, an entry added to a confirmed list and one taken
    off an excluded list can each add to that count, so each needs `acknowledge_license_impact=true`.
    """

    CONFIRMATION_NOT_ACKNOWLEDGED: ClassVar[str] = (
        "A confirmed domain or IP becomes a permanent Group-IB ASM asset that counts toward the license. "
        "Re-run with `acknowledge_license_impact=true` to confirm."
    )
    UNEXCLUSION_NOT_ACKNOWLEDGED: ClassVar[str] = (
        "A domain or IP taken off the excluded list goes back to status `new`, which can count toward the license. "
        "Re-run with `acknowledge_license_impact=true` to confirm."
    )
    STATUS_NOT_ACKNOWLEDGED: ClassVar[str] = (
        "An asset set to `new` or `confirmed` can start to count toward the license: an excluded one set to `confirmed`, "
        "or to `new` in a company that counts new assets, and a `new` one confirmed in a company that counts only its "
        "confirmed assets. Re-run with `acknowledge_license_impact=true` to confirm."
    )
    LICENSED_STATUSES: ClassVar[frozenset[str]] = frozenset({"new", "confirmed"})
    # The lists that add to the license count: the confirmed ones on add, the excluded ones on remove.
    LICENSED_SCOPE: ClassVar[tuple[str, ...]] = ("confirmed_domain", "confirmed_ip")
    UNEXCLUDED_SCOPE: ClassVar[tuple[str, ...]] = ("excluded_domain", "excluded_ip")

    def routes(self) -> dict[str, Callable[[CommandArgs], Any]]:
        return {
            "gibasm-list-assets": self.list_assets,
            "gibasm-get-company-assets": self.get_company_assets,
            "gibasm-change-asset-status": self.change_asset_status,
            "gibasm-add-assets": self.add_assets,
            "gibasm-remove-assets": self.remove_assets,
        }

    def list_assets(self, args: CommandArgs) -> list[CommandResults]:
        return self._feed_listing(
            AssetParser,
            args,
            self.options,
            asset_type=ApiVocabulary.asset_types(args.get("type"), "type"),
            status=ApiVocabulary.ASSET_STATUSES.select(args.get("status"), "status"),
            discover=ApiVocabulary.ASSET_DISCOVER.select(args.get("discover"), "discover"),
            has_issues=ApiVocabulary.ASSET_HAS_ISSUES.select(args.get("has_issues"), "has_issues"),
        )

    def get_company_assets(self, args: CommandArgs) -> CommandResults:
        company_id = args.company_id()
        data = self.client.list_company_assets(company_id)
        scope = self._scope(company_id, data)
        return CommandResults(
            outputs_prefix="GIBASM.CompanyScope",
            outputs_key_field="company_id",
            outputs=scope,
            readable_output=self._scope_table(scope),
            raw_response=data,
            ignore_auto_extract=True,
        )

    @staticmethod
    def _scope(company_id: Any, data: Any) -> dict[str, Any]:
        scope_payload = data if isinstance(data, dict) else {}
        return {
            "company_id": company_id,
            "name": clean_text(scope_payload.get("name")),
            "confirmed_domain": scope_payload.get("confirmedDomain") or [],
            "excluded_domain": scope_payload.get("excludedDomain") or [],
            "confirmed_ip": scope_payload.get("confirmedIP") or [],
            "excluded_ip": scope_payload.get("excludedIP") or [],
        }

    @staticmethod
    def _scope_table(scope: Mapping[str, Any]) -> str:
        # An entry that is not text is shown as it comes, not refused.
        return tableToMarkdown(
            f"Group-IB ASM scope for company {scope['company_id']}",
            [
                {"scope": "Confirmed domains", "values": ", ".join(map(str, scope["confirmed_domain"]))},
                {"scope": "Excluded domains", "values": ", ".join(map(str, scope["excluded_domain"]))},
                {"scope": "Confirmed IPs", "values": ", ".join(map(str, scope["confirmed_ip"]))},
                {"scope": "Excluded IPs", "values": ", ".join(map(str, scope["excluded_ip"]))},
            ],
            headers=["scope", "values"],
            removeNull=True,
        )

    def change_asset_status(self, args: CommandArgs) -> CommandResults:
        args.require("asset_ids", "status")
        status = ApiVocabulary.ASSET_STATUSES.choose(args["status"], "asset status")
        record_ids = args.record_ids("asset_ids")
        if status in self.LICENSED_STATUSES and not args.flag("acknowledge_license_impact"):
            raise ConfigurationError(self.STATUS_NOT_ACKNOWLEDGED)
        run = StatusWriteRun(
            command="gibasm-change-asset-status",
            collection=Collection.ASSETS,
            noun="asset",
            outputs_prefix="GIBASM.AssetStatusChange",
            status=status,
            ledger_status=status,
        )
        pacer = self.limits.pacer()
        route = CompanyListRoute.of(self.client, pacer, args, record_ids, self.limits.page_size_limit)
        write = CompanyListRoute.hinting(self.client.change_asset_status) if route is None else route.write
        return run.run(record_ids, write, pacer)

    def add_assets(self, args: CommandArgs) -> CommandResults:
        return self._change_scope(args, "add", self.client.add_assets, self.LICENSED_SCOPE, self.CONFIRMATION_NOT_ACKNOWLEDGED)

    def remove_assets(self, args: CommandArgs) -> CommandResults:
        return self._change_scope(
            args, "remove", self.client.remove_assets, self.UNEXCLUDED_SCOPE, self.UNEXCLUSION_NOT_ACKNOWLEDGED
        )

    @staticmethod
    def _change_scope(
        args: CommandArgs, operation: str, write: Callable[..., Any], licensed: tuple[str, ...], refusal: str
    ) -> CommandResults:
        company_id = args.company_id()
        scope = {
            "confirmed_domain": text_list(args.get("confirmed_domain")) or None,
            "excluded_domain": text_list(args.get("excluded_domain")) or None,
            "confirmed_ip": text_list(args.get("confirmed_ip")) or None,
            "excluded_ip": text_list(args.get("excluded_ip")) or None,
        }
        if not any(scope.values()):
            raise ConfigurationError(
                "At least one of `confirmed_domain`, `excluded_domain`, `confirmed_ip`, `excluded_ip` must be provided."
            )
        if any(scope[name] for name in licensed) and not args.flag("acknowledge_license_impact"):
            raise ConfigurationError(refusal)
        data = write(company_id, **scope)
        return CommandResults(
            outputs_prefix="GIBASM.AssetMutation",
            outputs_key_field="company_id",
            outputs={"company_id": company_id, "operation": operation, "response": data},
            readable_output=f"{operation.capitalize()}-assets request submitted for company {company_id}.",
            raw_response=data,
            ignore_auto_extract=True,
        )


@dataclass(frozen=True)
class CompanyListRoute:
    """The company's confirmed and excluded lists as a second way to give one domain or IP address asset its status.

    ASM sets the status of a listed value's own asset: `confirmed` from the confirmed lists, `false` from the excluded
    ones. The route is taken only after ASM answered the status change itself with `NO_ACCESS`, only for a `domain` or
    an `ip` going to one of those statuses, and only when the company's asset feed lists the asset ID with the value,
    since a value without its asset would become a new asset. The value stays on the list.
    """

    NO_ACCESS: ClassVar[re.Pattern[str]] = re.compile(r"access to this asset", re.IGNORECASE)
    LISTS: ClassVar[Mapping[tuple[str, str], tuple[str, str]]] = MappingProxyType(
        {
            ("confirmed", "domain"): ("confirmed_domain", "confirmed domains"),
            ("confirmed", "ip"): ("confirmed_ip", "confirmed IPs"),
            ("false", "domain"): ("excluded_domain", "excluded domains"),
            ("false", "ip"): ("excluded_ip", "excluded IPs"),
        }
    )
    ONE_ASSET: ClassVar[str] = (
        "`use_company_lists` takes one asset: give one ID in `asset_ids`, with its `company_id`, `asset` and `asset_type`."
    )
    HINT: ClassVar[str] = (
        "The company's lists can give a domain or an IP address this status instead: run the command for the one asset "
        "with `use_company_lists=true`, `company_id`, `asset` and `asset_type`, or use `gibasm-add-assets`."
    )
    # ASM reads a feed request without `dateFrom` as the last 30 days.
    LOOKUP_FROM: ClassVar[str] = "2000-01-01"
    LOOKUP_PAGES: ClassVar[int] = 5

    client: Client
    pacer: RequestPacer
    company_id: str
    assets: tuple[str, ...]
    asset_type: str
    page_size: int = RequestLimits.MAX_PAGE_SIZE

    @classmethod
    def of(
        cls,
        client: Client,
        pacer: RequestPacer,
        args: CommandArgs,
        record_ids: Sequence[str],
        page_size: int = RequestLimits.MAX_PAGE_SIZE,
    ) -> "CompanyListRoute | None":
        """The route `use_company_lists` asks for; None when it is off.

        Its other arguments are checked only once ASM has refused the status change, so a status change ASM takes
        needs none of them.
        """
        if not args.flag("use_company_lists"):
            return None
        if len(record_ids) != 1:
            raise ConfigurationError(cls.ONE_ASSET)
        return cls(
            client,
            pacer,
            clean_text(args.get("company_id")),
            tuple(text_list(args.get("asset"))),
            clean_text(args.get("asset_type")).lower(),
            page_size,
        )

    @property
    def asset(self) -> str:
        return self.assets[0] if self.assets else ""

    def write(self, asset_id: str, status: str) -> Any:
        """Write the status; when ASM answers `NO_ACCESS`, add the asset's value to the list that sets the status."""
        try:
            return self.client.change_asset_status(asset_id, status)
        except ApiError as refused:
            if not self.NO_ACCESS.search(str(refused)):
                raise
            scope, label = self._list_for(status, refused)
            self._check_the_asset(asset_id, refused, label)
            self.pacer.before_request()
            try:
                self.client.add_assets(self.company_id, **{scope: [self.asset]})
            except ApiError as exc:
                failure = ApiError(f"ASM refused the status change, and the company's {label} did not take `{self.asset}`: {exc}")
                raise failure from exc.__cause__
            return StatusWriteNote(
                f"ASM refused the status change ({refused}); `{self.asset}` was added to the company's {label}, "
                f"which sets the status `{status}` on its asset."
            )

    def _list_for(self, status: str, refused: ApiError) -> tuple[str, str]:
        """The list argument and its label for `status`; a refusal that says why when the lists cannot be used."""
        missing = [
            name
            for name, given in (("company_id", self.company_id), ("asset", self.assets), ("asset_type", self.asset_type))
            if not given
        ]
        if missing:
            reason = f"the company's lists need {', '.join(f'`{name}`' for name in missing)}, which the command did not get"
        elif len(self.assets) > 1:
            reason = f"the company's lists take one value in `asset`; got {len(self.assets)}"
        elif (listed := self.LISTS.get((status, self.asset_type))) is None:
            reason = (
                f"the company's lists cannot give a `{self.asset_type}` asset the status `{status}`; they take a `domain` "
                "or an `ip` to `confirmed` or `false`"
            )
        else:
            return listed
        raise ApiRefusal(f"ASM refused the status change ({refused}); {reason}.")

    def _check_the_asset(self, asset_id: str, refused: ApiError, label: str) -> None:
        """Raise unless the company's asset feed lists `asset_id` as `asset` of `asset_type`."""
        try:
            listed = self._lists_the_asset(asset_id)
        except ApiError as exc:
            failure = ApiError(f"ASM refused the status change, and the asset `{asset_id}` could not be looked up: {exc}")
            raise failure from exc.__cause__
        if not listed:
            raise ApiRefusal(
                f"ASM refused the status change ({refused}); the company `{self.company_id}` lists no {self.asset_type} "
                f"asset `{self.asset}` with the ID `{asset_id}`, so `{self.asset}` was not added to the company's "
                f"{label}."
            )

    def _lists_the_asset(self, asset_id: str) -> bool:
        """Read the asset feed for the value, every date and up to `LOOKUP_PAGES` pages, and look for the asset ID."""
        query = FeedQuery(
            company_id=self.company_id,
            date_from=self.LOOKUP_FROM,
            date_to=FeedDate.format(datetime.now(UTC)),
            count=self.page_size,
            asset_type=[self.asset_type],
            filter_string=self.asset,
        )
        wanted = self.asset.rstrip(".").lower()
        cursor = None
        for _ in range(self.LOOKUP_PAGES):
            payload = query.to_body()
            if cursor is not None:
                payload["seqUpdate"] = cursor
            self.pacer.before_request()
            response = self.client.list_collection_page(Collection.ASSETS, payload)
            records = FeedPage.flatten(response.get("items") if isinstance(response, dict) else response)
            if any(
                clean_text(record.get("id")) == asset_id and clean_text(record.get("asset")).rstrip(".").lower() == wanted
                for record in records
            ):
                return True
            cursor = FeedPage.normalize_cursor(response.get("seqUpdate")) if isinstance(response, dict) else None
            if not records or cursor is None:
                return False
        return False

    @classmethod
    def hinting(cls, write: Callable[[str, str], Any]) -> Callable[[str, str], Any]:
        """`write`, with `HINT` added to the refusal ASM gives with `NO_ACCESS`."""

        def hinted(asset_id: str, status: str) -> Any:
            try:
                return write(asset_id, status)
            except ApiError as refused:
                if not cls.NO_ACCESS.search(str(refused)):
                    raise
                raise ApiError(f"{refused} {cls.HINT}") from refused.__cause__

        return hinted


class LeakCommands(FeedCommands):
    """The leaked-credential listing; a call may narrow the instance's disclosure mode, never widen it."""

    def routes(self) -> dict[str, Callable[[CommandArgs], Any]]:
        return {"gibasm-list-leaks": self.list_leaks}

    def list_leaks(self, args: CommandArgs) -> list[CommandResults]:
        options = self.options
        notes: list[CommandResults] = []
        if args.get("leak_records"):
            requested = LeakDisclosure.from_setting(args["leak_records"], field_name="leak_records")
            disclosure = options.disclosure.narrowed_by(requested)
            options = replace(options, disclosure=disclosure)
            if disclosure != requested:
                notes.append(self._reduced_disclosure(requested, disclosure))
        listing = self._feed_listing(
            LeakParser,
            args,
            options,
            status=ApiVocabulary.ISSUE_STATUSES.select(args.get("status"), "status"),
        )
        return notes + listing

    @staticmethod
    def _reduced_disclosure(requested: LeakDisclosure, applied: LeakDisclosure) -> CommandResults:
        return CommandResults(
            readable_output=(
                f"`leak_records={requested.mode}` cannot disclose more than the instance's `Leaked credential rows` "
                f"(`{applied.mode}`); the rows follow `{applied.mode}`."
            ),
            ignore_auto_extract=True,
        )


@dataclass(frozen=True)
class KeptDashboardScores:
    """The last scores ASM gave for one company and window, and the state of the last request for them.

    `answer` and `answered` survive later requests. A request with no outcome kept is in flight until `waited`
    and `IN_FLIGHT_MARGIN_SECONDS` have passed, and failed after that.
    """

    # Time beyond the wait before a request counts as failed: three connects of `ComputedReadAdapter.CONNECT_TIMEOUT`,
    # their backoff, the pacer and the store writes. Past that, the run that sent it was stopped and never reports back.
    IN_FLIGHT_MARGIN_SECONDS: ClassVar[int] = 45
    # A retry within `max_age` needs twice the failed wait and at least this much more. The widget's wait drifts by
    # seconds between renders, so a smaller margin would retry a failing company on every render.
    RETRY_EXTRA_WAIT_SECONDS: ClassVar[int] = 60

    key: str
    asked: float
    waited: int = 0
    answer: dict[str, Any] | None = None
    answered: float | None = None
    error: str = ""

    @property
    def unsettled(self) -> bool:
        """The last request has kept neither an answer nor a failure."""
        return not self.error and (self.answered is None or self.answered < self.asked)

    def in_flight(self, now: float) -> bool:
        return self.unsettled and now < self.asked + self.waited + self.IN_FLIGHT_MARGIN_SECONDS

    def failure(self, now: float) -> str:
        """Why the last request failed as of `now`, including by outliving its wait; empty when it did not fail."""
        if self.error or not self.unsettled or self.in_flight(now):
            return self.error
        return (
            f"no outcome came back within {self.waited + self.IN_FLIGHT_MARGIN_SECONDS} s; the run that sent it was "
            "probably stopped, by an execution timeout below its wait or an engine restart."
        )

    @property
    def retry_wait(self) -> int:
        """The shortest wait that retries this failed request within `max_age`."""
        return max(2 * self.waited, self.waited + self.RETRY_EXTRA_WAIT_SECONDS)

    def holds_back(self, now: float, max_age_seconds: int, wait: int) -> bool:
        """Whether a call with `max_age` and `wait` is answered from here rather than by a new request.

        A request younger than `max_age` holds back every call unless it failed and `wait` reaches `retry_wait`.
        """
        if now - self.asked > max_age_seconds:
            return False
        return not self.failure(now) or wait < self.retry_wait

    def as_entry(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_entry(cls, entry: Any) -> "KeptDashboardScores | None":
        """The scores a stored entry holds; None when the entry is malformed."""
        if not isinstance(entry, dict) or not isinstance(entry.get("key"), str) or not cls._seconds(entry.get("asked")):
            return None
        waited = entry.get("waited")
        kept = cls(
            entry["key"], float(entry["asked"]), int(waited) if cls._seconds(waited) else 0, error=str(entry.get("error") or "")
        )
        answer, answered = entry.get("answer"), entry.get("answered")
        if answer is None and answered is None:
            return kept
        if isinstance(answer, dict) and cls._seconds(answered):
            return replace(kept, answer=answer, answered=float(answered))
        return None

    @staticmethod
    def _seconds(value: Any) -> TypeGuard[int | float]:
        return isinstance(value, int | float) and not isinstance(value, bool)


class DashboardScoreStore:
    """The instance's dashboard scores, kept in the integration context per company and window.

    ASM computes scores on request, which can take minutes, so a `max_age` call such as a widget render is answered
    from here while the last request is younger than `max_age`. Writes go at the version read (`update`), so another
    run's change is read again, not overwritten.
    """

    CONTEXT_KEY: ClassVar[str] = "gib_asm_dashboard_scores"
    RETENTION_SECONDS: ClassVar[int] = 7 * SECONDS_IN_DAY
    # The widget's ten companies, and room for other windows.
    MAX_KEPT: ClassVar[int] = 20
    # The whole integration context is rewritten on every change, the fetch's included.
    MAX_BYTES: ClassVar[int] = 1_000_000
    UPDATE_ATTEMPTS: ClassVar[int] = 3

    @staticmethod
    def key(company_id: str, date_from: str | None, date_to: str | None) -> str:
        return f"{company_id}|{date_from or ''}|{date_to or ''}"

    @classmethod
    def load(cls) -> dict[str, KeptDashboardScores]:
        return cls._read(get_integration_context().get(cls.CONTEXT_KEY))

    @classmethod
    def get(cls, key: str) -> KeptDashboardScores | None:
        return cls.load().get(key)

    @classmethod
    def update(
        cls,
        key: str,
        change: Callable[[KeptDashboardScores | None], KeptDashboardScores],
        company_id: str,
        command: str = "gibasm-get-dashboard-scores",
    ) -> KeptDashboardScores | None:
        """Store `change` applied to the current entry of `key` and return the result; None when storing failed.

        A version conflict reads the context again, up to `UPDATE_ATTEMPTS` times. A failure is logged and
        the call goes on without the store.
        """
        try:
            for _ in range(cls.UPDATE_ATTEMPTS):
                context, version = get_integration_context_with_version()
                kept = cls._read(context.get(cls.CONTEXT_KEY))
                updated = change(kept.get(key))
                kept[key] = updated
                try:
                    set_integration_context(
                        {**context, cls.CONTEXT_KEY: json_dumps(cls._bounded(kept, updated))}, version=version
                    )
                except ValueError:
                    continue
                return updated
            raise AsmError(f"another run changed the integration context on each of {cls.UPDATE_ATTEMPTS} attempts")
        except Exception as exc:  # noqa: BLE001 - a store failure never fails the call
            demisto.error(f"[GIBASM][{command}] the dashboard scores of {company_id} could not be kept for later requests: {exc}")
            return None

    @classmethod
    def _bounded(cls, kept: Mapping[str, KeptDashboardScores], updated: KeptDashboardScores) -> list[dict[str, Any]]:
        """`updated` first, then the most recently asked others within the retention, count and size bounds."""
        others = sorted(
            (item for item in kept.values() if item.key != updated.key and updated.asked - item.asked <= cls.RETENTION_SECONDS),
            key=lambda item: item.asked,
            reverse=True,
        )
        entries = [item.as_entry() for item in (updated, *others[: cls.MAX_KEPT - 1])]
        while len(entries) > 1 and len(json_dumps(entries)) > cls.MAX_BYTES:
            entries.pop()
        return entries

    @staticmethod
    def _read(raw: Any) -> dict[str, KeptDashboardScores]:
        """The well-formed entries of a stored value, by key; none from a malformed value."""
        try:
            entries = json_loads(raw) if isinstance(raw, str) else []
        except ValueError:
            entries = []
        kept = (KeptDashboardScores.from_entry(entry) for entry in entries) if isinstance(entries, list) else ()
        return {item.key: item for item in kept if item is not None}


class RefreshOutcome(StrEnum):
    """What a refresh did for one company."""

    REFRESHED = "refreshed"
    FAILED = "failed"
    HELD = "held"
    DEFERRED = "deferred"


@dataclass(frozen=True)
class RefreshRow:
    """One company's row in a refresh result."""

    # A failure can quote a gateway's HTML error page, which the War Room table would render over many lines.
    REASON_LIMIT: ClassVar[int] = 500
    MARKUP: ClassVar[re.Pattern[str]] = re.compile(r"<[^>]*>")

    company_id: str
    company_name: str | None
    outcome: RefreshOutcome
    retrieved_at: str | None = None
    reason: str | None = None

    def as_output(self) -> dict[str, Any]:
        return {
            "company_id": self.company_id,
            "company_name": self.company_name,
            "outcome": self.outcome.value,
            "retrieved_at": self.retrieved_at,
            "reason": self.one_line(self.reason) if self.reason else self.reason,
        }

    @classmethod
    def one_line(cls, text: str) -> str:
        line = " ".join(cls.MARKUP.sub(" ", text).split())
        return line if len(line) <= cls.REASON_LIMIT else line[: cls.REASON_LIMIT - 3] + "..."


class ReportCommands(CommandGroup):
    """The dashboard score and scan report commands."""

    # As many companies as the score widget shows.
    REFRESH_DEFAULT_LIMIT: ClassVar[int] = 10
    # Fits in five minutes, reportedly the default command timeout of Cortex.
    REFRESH_DEFAULT_BUDGET: ClassVar[int] = 240
    REFRESH_BUDGET_RANGE: ClassVar[tuple[int, int]] = (60, 86_400)
    # A request's cost beyond its wait: the pacer, the connection, the store writes.
    REFRESH_MARGIN_SECONDS: ClassVar[int] = 15
    # Less budget than this is not worth a request: a loaded ASM takes longer to compute a score.
    # A smaller `timeout` is the operator's choice and is used as given.
    REFRESH_MIN_WAIT_SECONDS: ClassVar[int] = 30
    REFRESH_COMMAND: ClassVar[str] = "gibasm-refresh-dashboard-scores"
    REFRESH_DEFERRED_REASON: ClassVar[str] = (
        "The run's time budget is spent; the next run asks for this company before the companies this run asked, or, "
        "if its last request failed, before those that failed in this run."
    )

    def routes(self) -> dict[str, Callable[[CommandArgs], Any]]:
        return {
            "gibasm-get-dashboard-scores": self.get_dashboard_scores,
            "gibasm-refresh-dashboard-scores": self.refresh_dashboard_scores,
            "gibasm-get-last-report": self.get_last_report,
            "gibasm-get-short-report": self.get_short_report,
            "gibasm-get-report-by-id": self.get_report_by_id,
        }

    def get_dashboard_scores(self, args: CommandArgs) -> CommandResults:
        """Fresh scores from ASM, or the kept ones as `cache_only` and `max_age` allow.

        With `max_age`, a failed request returns the kept scores beside the failure instead of raising.
        """
        company_id = args.company_id()
        date_from = FeedDate.day(args.get("date_from"), "date_from")
        date_to = FeedDate.day(args.get("date_to"), "date_to")
        max_age = args.minutes("max_age")
        cache_only = args.flag("cache_only")
        wait = args.timeout() or self.client.report_timeout
        key = DashboardScoreStore.key(company_id, date_from, date_to)
        kept = DashboardScoreStore.get(key)
        asked = time.time()
        if cache_only:
            return self._kept_scores(company_id, kept, asked, "`cache_only`")
        if max_age and kept is not None and kept.holds_back(asked, max_age * SECONDS_IN_MINUTE, wait):
            return self._kept_scores(company_id, kept, asked, f"`max_age` {max_age} minutes", max_age)
        try:
            fresh = self._ask_dashboard(key, company_id, date_from, date_to, wait, asked)
        except ApiError as exc:
            stored = DashboardScoreStore.get(key)
            if max_age and stored is not None and stored.answered is not None:
                given_at = FeedDate.of_epoch(stored.answered)
                note = f"ASM did not answer this request: {exc} The answer is the one ASM gave at {given_at}."
                return self._score_result(company_id, replace(stored, error=str(exc)), note)
            raise
        return self._score_result(company_id, fresh, from_cache=False)

    def _ask_dashboard(
        self,
        key: str,
        company_id: str,
        date_from: str | None,
        date_to: str | None,
        wait: int,
        asked: float,
        command: str = "gibasm-get-dashboard-scores",
    ) -> KeptDashboardScores:
        """Ask ASM for the scores with the entry marked in flight, and keep the outcome; a failure is kept and raised."""
        DashboardScoreStore.update(key, lambda current: self._in_flight(current, key, asked, wait), company_id, command)
        try:
            with self.client.waiting(wait):
                scores = self.client.get_dashboard_scores(company_id=company_id, date_from=date_from, date_to=date_to)
        except ApiError as exc:
            error = str(exc)
            DashboardScoreStore.update(key, lambda current: self._failed(current, key, asked, wait, error), company_id, command)
            raise
        answer = scores.raw_response if isinstance(scores.raw_response, dict) else {}
        fresh = KeptDashboardScores(key, asked, wait, answer, time.time())
        DashboardScoreStore.update(key, lambda current: self._answered(current, fresh), company_id, command)
        return fresh

    def refresh_dashboard_scores(self, args: CommandArgs) -> CommandResults:
        """Ask ASM for the scores of several companies within a time budget, for a scheduled job that feeds the widget.

        Each entry is read again just before its turn, so a request the widget started during the run holds the company.
        """
        started = time.monotonic()
        max_age = args.minutes("max_age")
        wait = args.timeout() or self.client.report_timeout
        budget = self._refresh_budget(args)
        limit = args.positive_count("limit", self.REFRESH_DEFAULT_LIMIT)
        if limit > DashboardScoreStore.MAX_KEPT:
            raise ConfigurationError(f"`limit` must be 1..{DashboardScoreStore.MAX_KEPT}; got {limit}.")
        pacer = self.limits.pacer()
        companies = self._refresh_targets(args, limit, pacer)
        if not companies:
            return CommandResults(
                readable_output="No active company to refresh.",
                outputs_prefix="GIBASM.DashboardScoreRefresh",
                outputs=[],
                ignore_auto_extract=True,
            )
        rows = []
        for company_id, name in self._in_refresh_order(companies, DashboardScoreStore.load(), time.time()):
            key = DashboardScoreStore.key(company_id, None, None)
            current = DashboardScoreStore.get(key)
            asked = time.time()
            left = int(budget - (time.monotonic() - started) - self.REFRESH_MARGIN_SECONDS)
            request_wait = min(wait, max(left, 0))
            if max_age and current is not None and current.holds_back(asked, max_age * SECONDS_IN_MINUTE, request_wait):
                rows.append(RefreshRow(company_id, name, RefreshOutcome.HELD, reason=self._held_reason(current, asked)))
                continue
            if left < self.REFRESH_MIN_WAIT_SECONDS:
                rows.append(
                    RefreshRow(
                        company_id,
                        name,
                        RefreshOutcome.DEFERRED,
                        reason=self.REFRESH_DEFERRED_REASON,
                    )
                )
                continue
            pacer.before_request()
            try:
                fresh = self._ask_dashboard(key, company_id, None, None, request_wait, asked, self.REFRESH_COMMAND)
            except ApiError as exc:
                rows.append(RefreshRow(company_id, name, RefreshOutcome.FAILED, reason=str(exc)))
                continue
            rows.append(RefreshRow(company_id, name, RefreshOutcome.REFRESHED, FeedDate.of_epoch(cast(float, fresh.answered))))
        refreshed = sum(row.outcome is RefreshOutcome.REFRESHED for row in rows)
        outputs = [row.as_output() for row in rows]
        readable = tableToMarkdown(
            "Group-IB ASM dashboard score refresh",
            outputs,
            headers=["company_id", "company_name", "outcome", "retrieved_at", "reason"],
        )
        return CommandResults(
            outputs_prefix="GIBASM.DashboardScoreRefresh",
            outputs_key_field="company_id",
            outputs=outputs,
            readable_output=f"{readable}\n{refreshed} of {len(rows)} company(ies) refreshed.",
            ignore_auto_extract=True,
        )

    def _refresh_budget(self, args: CommandArgs) -> int:
        budget = whole_number(args.get("time_budget"), "`time_budget`")
        if budget is None:
            return self.REFRESH_DEFAULT_BUDGET
        low, high = self.REFRESH_BUDGET_RANGE
        if not low <= budget <= high:
            raise ConfigurationError(f"`time_budget` must be {low}..{high}; got {budget}.")
        return budget

    def _refresh_targets(self, args: CommandArgs, limit: int, pacer: RequestPacer) -> list[tuple[str, str | None]]:
        """The companies `company_id` names, or the first `limit` active ones by name then ID, with their names."""
        named = list(dict.fromkeys(text_list(args.get("company_id"))))
        if len(named) > DashboardScoreStore.MAX_KEPT:
            raise ConfigurationError(
                f"`company_id` takes {DashboardScoreStore.MAX_KEPT} companies at most, as many as the instance keeps scores "
                f"for; got {len(named)}."
            )
        if named:
            return [(company_id, None) for company_id in named]
        pacer.before_request()
        companies = [company for company in self.client.list_companies(status=CompanyStatus.ACTIVE.value) if company.get("id")]
        ordered = sorted(companies, key=lambda company: (clean_text(company.get("name")).lower(), str(company["id"])))
        return [(str(company["id"]), clean_text(company.get("name")) or None) for company in ordered[:limit]]

    @staticmethod
    def _in_refresh_order(
        companies: Sequence[tuple[str, str | None]], kept: Mapping[str, KeptDashboardScores], now: float
    ) -> list[tuple[str, str | None]]:
        """Never-asked companies first, then the others by oldest request, with failed ones after the rest.

        A failing company goes last so that it cannot take every run's budget.
        """

        def place(company: tuple[str, str | None]) -> tuple[bool, bool, float]:
            entry = kept.get(DashboardScoreStore.key(company[0], None, None))
            return (False, False, 0.0) if entry is None else (True, bool(entry.failure(now)), entry.asked)

        return sorted(companies, key=place)

    @staticmethod
    def _held_reason(kept: KeptDashboardScores, now: float) -> str:
        if kept.in_flight(now):
            return f"A request has been in flight since {FeedDate.of_epoch(kept.asked)}."
        failure = kept.failure(now)
        if failure:
            return f"The last request, at {FeedDate.of_epoch(kept.asked)}, failed: {failure}"
        return f"ASM answered at {FeedDate.of_epoch(cast(float, kept.answered))}, within `max_age`."

    @staticmethod
    def _in_flight(current: KeptDashboardScores | None, key: str, asked: float, wait: int) -> KeptDashboardScores:
        """The entry marked in flight from `asked`, keeping any earlier answer."""
        if current is None:
            return KeptDashboardScores(key, asked, wait)
        return replace(current, asked=asked, waited=wait, error="")

    @staticmethod
    def _failed(current: KeptDashboardScores | None, key: str, asked: float, wait: int, error: str) -> KeptDashboardScores:
        """The entry after the request sent at `asked` failed; a later request or a later answer is left as it is."""
        if current is None:
            return KeptDashboardScores(key, asked, wait, error=error)
        if current.asked > asked or (current.answered is not None and current.answered >= asked):
            return current
        return replace(current, asked=asked, waited=wait, error=error)

    @staticmethod
    def _answered(current: KeptDashboardScores | None, fresh: KeptDashboardScores) -> KeptDashboardScores:
        """The entry after ASM answered `fresh`: a later answer stands, and a request that went out later stays in flight."""
        if current is None:
            return fresh
        if current.answered is not None and fresh.answered is not None and current.answered > fresh.answered:
            return current
        if current.asked > fresh.asked:
            return replace(current, answer=fresh.answer, answered=fresh.answered)
        return fresh

    def _kept_scores(
        self, company_id: str, kept: KeptDashboardScores | None, now: float, reason: str, max_age: int | None = None
    ) -> CommandResults:
        """The kept scores for a `cache_only` or `max_age` call (`reason`); raises when no answer is kept."""
        if kept is None or kept.answer is None or kept.answered is None:
            if kept is None or max_age is None:
                raise ConfigurationError(
                    f"The instance keeps no dashboard scores ASM gave for company {company_id} in this window; run the "
                    "command without `cache_only` to ask ASM."
                )
            raise self._held_back(company_id, kept, now, reason, max_age)
        failure = kept.failure(now)
        note = f"Answered from the instance's kept answer of {FeedDate.of_epoch(kept.answered)}; ASM was not asked ({reason})."
        if kept.in_flight(now):
            note += f" A request to ASM has been in flight since {FeedDate.of_epoch(kept.asked)}."
        elif failure:
            note += f" The last request to ASM, at {FeedDate.of_epoch(kept.asked)}, failed: {failure}"
        return self._score_result(company_id, replace(kept, error=failure), note)

    @staticmethod
    def _held_back(company_id: str, kept: KeptDashboardScores, now: float, reason: str, max_age: int) -> RequestHeldBack:
        """The error for a `max_age` call held back without a kept answer: when ASM is asked again, and by which call."""
        again = f"ASM is asked again after {FeedDate.of_epoch(kept.asked + max_age * SECONDS_IN_MINUTE)} ({reason}), or now by "
        callers = "a call without `max_age`"
        if kept.in_flight(now):
            last = f" went out at {FeedDate.of_epoch(kept.asked)} and has not completed."
        else:
            last = f", at {FeedDate.of_epoch(kept.asked)}, waited {kept.waited} s and failed: {kept.failure(now)}"
            if kept.retry_wait <= ConnectionSettings.MAX_REPORT_TIMEOUT:
                callers += f" or with a `timeout` of at least {kept.retry_wait} s"
        text = f"The last dashboard-scores request for company {company_id}{last} {again}{callers}."
        return RequestHeldBack(RequestHeldBack.MARK + text)

    def _score_result(
        self, company_id: str, kept: KeptDashboardScores, note: str = "", from_cache: bool = True
    ) -> CommandResults:
        """The result for the scores in `kept`, which must hold an answer; `note` says where they come from."""
        scores = ASMDashboardScores(raw_response=cast(dict[str, Any], kept.answer))
        overall = self._overall(scores)
        trend = self._trend(overall)
        retrieved_at = FeedDate.of_epoch(cast(float, kept.answered))
        outputs = {
            **self._score_outputs(company_id, scores, trend),
            "retrieved_at": retrieved_at,
            "from_cache": from_cache,
            "refresh_error": kept.error or None,
        }
        readable = self._score_table(company_id, scores, overall, trend, retrieved_at)
        return CommandResults(
            outputs_prefix="GIBASM.DashboardScore",
            outputs_key_field="company_id",
            outputs=outputs,
            readable_output=f"{readable}\n{note}" if note else readable,
            raw_response=kept.answer,
            ignore_auto_extract=True,
        )

    @staticmethod
    def _overall(scores: Any) -> Mapping[str, Any]:
        """The raw overall score block; empty for a company without reports.

        Read raw because the SDK turns a missing score into 0.0, the worst posture on this scale.
        """
        raw = scores.raw_response if isinstance(scores.raw_response, dict) else {}
        overall = raw.get("overallScore")
        return overall if isinstance(overall, dict) else {}

    @staticmethod
    def _trend(overall: Mapping[str, Any]) -> str | None:
        """The direction of the overall score's change; None when ASM reports no number.

        The SDK would read a missing change as 0.0, `stable`; a company without a previous period has no trend.
        """
        change = overall.get("change")
        if isinstance(change, bool) or not isinstance(change, int | float):
            return None
        if change > 0:
            return "improving"
        return "declining" if change < 0 else "stable"

    @classmethod
    def _score_outputs(cls, company_id: Any, scores: Any, trend: Any) -> dict[str, Any]:
        raw = scores.raw_response if isinstance(scores.raw_response, dict) else {}
        overall = cls._overall(scores)
        checks = cls._category_checks(scores)
        return {
            "company_id": company_id,
            "current_score": overall.get("current"),
            "previous_score": overall.get("previous"),
            "score_change": overall.get("change"),
            "score_trend": trend,
            "counters": scores.counters_summary,
            "severity": scores.severity_summary,
            "categories": scores.categories_summary,
            "lowest_scoring_category": cls._lowest_category(checks),
            "top_confirmed_assets": scores.top_confirmed_assets,
            "industry_score": raw.get("industryScore"),
            "category_checks": checks,
            "graph": scores.graph_data,
        }

    @staticmethod
    def _lowest_category(checks: Sequence[Mapping[str, Any]]) -> str | None:
        """The name of the lowest-scoring category, skipping those without a name or a numeric score; None if none is left.

        Computed here because the SDK's `get_dashboard_summary` raises on a null score or change.
        """
        scored = [
            check
            for check in checks
            if check["name"] and isinstance(check["last_score"], int | float) and not isinstance(check["last_score"], bool)
        ]
        return min(scored, key=lambda check: check["last_score"])["name"] if scored else None

    @staticmethod
    def _category_checks(scores: Any) -> list[dict[str, Any]]:
        """Each category's last score and its findings by severity, new in the window and in total.

        The SDK's `category_charts` already skips null charts and entries that are not objects.
        """
        return [
            {
                "name": chart.get("name"),
                "last_score": chart.get("lastScore"),
                "new": chart.get("new"),
                "total": chart.get("total"),
            }
            for chart in scores.category_charts
        ]

    @staticmethod
    def _score_table(company_id: Any, scores: Any, overall: Mapping[str, Any], trend: Any, retrieved_at: str) -> str:
        readable = tableToMarkdown(
            f"Group-IB ASM score for company {company_id}",
            [
                {
                    "current": overall.get("current"),
                    "previous": overall.get("previous"),
                    "change": overall.get("change"),
                    "trend": trend,
                    "retrieved_at": retrieved_at,
                }
            ],
            headers=["current", "previous", "change", "trend", "retrieved_at"],
        )
        readable += tableToMarkdown("Detected issues by severity in the window", [scores.severity_summary], removeNull=True)
        readable += tableToMarkdown("Counters in the window", [scores.counters_summary], removeNull=True)
        return readable

    def get_last_report(self, args: CommandArgs) -> CommandResults:
        company_id = args.company_id()
        with self.client.waiting(args.timeout()):
            data = self.client.get_last_report(company_id)
        return CommandResults(
            outputs_prefix="GIBASM.Report",
            outputs_key_field="id",
            outputs=data,
            readable_output=self._report_table(f"Group-IB ASM last report for company {company_id}", data),
            raw_response=data,
            ignore_auto_extract=True,
        )

    @staticmethod
    def _report_table(title: str, data: Any) -> str:
        """The War Room summary of a report: its ID, score, scan date, root indicators and checks by category.

        A report carries thousands of findings; they go to the context only.
        """
        report = data if isinstance(data, dict) else {}
        readable = tableToMarkdown(
            title,
            [
                {
                    "id": report.get("id"),
                    "score": report.get("score"),
                    "scanDate": report.get("scanDate"),
                    "rootIndicators": ", ".join(map(str, report.get("rootIndicators") or [])),
                }
            ],
            headers=["id", "score", "scanDate", "rootIndicators"],
            removeNull=True,
        )
        detailed = report.get("detailedList") or []
        if detailed:
            readable += tableToMarkdown("Checks by category", detailed, removeNull=True)
        return readable

    def get_short_report(self, args: CommandArgs) -> CommandResults:
        company_id = args.company_id()
        with self.client.waiting(args.timeout()):
            data = self.client.get_short_report(company_id)
        return self._list_result("GIBASM.Report", f"Group-IB ASM reports for company {company_id}", data)

    def get_report_by_id(self, args: CommandArgs) -> list[Any] | CommandResults:
        args.require("report_id")
        report_id = args["report_id"]
        with self.client.waiting(args.timeout()):
            if args.flag("as_file"):
                return self._report_file(report_id)
            data = self.client.get_report(report_id)
        return CommandResults(
            outputs_prefix="GIBASM.Report",
            outputs_key_field="id",
            outputs=data,
            readable_output=self._report_table(f"Group-IB ASM report {report_id}", data),
            raw_response=data,
            ignore_auto_extract=True,
        )

    def _report_file(self, report_id: Any) -> list[Any]:
        """The report as a War Room file with the extension its bytes call for, and a context entry for it."""
        content = self.client.download_report(report_id)
        if isinstance(content, str):
            content = content.encode("utf-8")
        # The ID goes into the file name, so it keeps only characters that cannot break out of one.
        name = re.sub(r"[^A-Za-z0-9._-]", "_", str(report_id))
        entry = fileResult(f"GIB_ASM_report_{name}{ApiPayload.file_extension(content)}", content)
        # The report names the company's own assets, not indicators.
        entry["IgnoreAutoExtract"] = True
        return [
            entry,
            CommandResults(
                outputs_prefix="GIBASM.Report",
                outputs_key_field="id",
                outputs={"id": report_id, "delivered_as": "file"},
                readable_output=f"Report {report_id} downloaded as a file.",
                ignore_auto_extract=True,
            ),
        ]


class FetchStateCommands(CommandGroup):
    """`gibasm-get-fetch-state`: where the instance's fetch stands for each company and collection."""

    COMMAND: ClassVar[str] = "gibasm-get-fetch-state"
    NAMES_KEY: ClassVar[str] = "gib_asm_company_names"
    NAMES_TTL_SECONDS: ClassVar[int] = SECONDS_IN_DAY
    NOT_FETCHED: ClassVar[str] = (
        "This instance has kept no fetch state yet. The state appears after the first fetch of an instance with "
        "`Fetch incidents` on."
    )
    HEADERS: ClassVar[tuple[str, ...]] = (
        "company_id",
        "company_name",
        "collection",
        "watermark",
        "walk",
        "walk_from",
        "walk_records",
        "last_full_walk",
        "last_read",
        "last_incidents",
        "last_failure",
    )

    def routes(self) -> dict[str, Callable[[CommandArgs], Any]]:
        return {"gibasm-get-fetch-state": self.get_fetch_state}

    def get_fetch_state(self, args: CommandArgs) -> CommandResults:
        state = FetchStateStore.load()
        wanted = set(text_list(args.get("company_id")))
        targets = [
            row
            for row in state.get("targets") or []
            if isinstance(row, dict) and (not wanted or str(row.get("company_id")) in wanted)
        ]
        if not state.get("targets"):
            readable = self._failure_line(state).lstrip("\n") or self.NOT_FETCHED
            return CommandResults(readable_output=readable, raw_response=state or None, ignore_auto_extract=True)
        names = self._company_names({str(row.get("company_id")) for row in targets})
        rows = [{**row, "company_name": names.get(str(row.get("company_id")), "")} for row in targets]
        return CommandResults(
            outputs_prefix="GIBASM.FetchState",
            outputs_key_field=["company_id", "collection"],
            outputs=rows,
            readable_output=self._table(state, rows),
            raw_response=state,
            ignore_auto_extract=True,
        )

    def _company_names(self, wanted: set[str]) -> dict[str, str]:
        """The names of the active companies by ID, kept for `NAMES_TTL_SECONDS` while they name every `wanted` ID.

        The dashboard widget runs the command on every render, and ASM can take long to list the companies. Without
        an answer the rows show the IDs alone.
        """
        kept = self._kept_names()
        if kept is not None and wanted <= kept.keys():
            return kept
        try:
            companies = self.client.list_companies(status=CompanyStatus.ACTIVE.value)
        except ApiError as exc:
            demisto.debug(f"[GIBASM][{self.COMMAND}] the company names could not be read: {exc}")
            return kept or {}
        names = {
            str(company.get("id")): clean_text(company.get("name"))
            for company in companies
            if isinstance(company, dict) and company.get("id")
        }
        try:
            set_to_integration_context_with_retries({self.NAMES_KEY: {"at": time.time(), "names": names}})
        except Exception as exc:  # noqa: BLE001 - the names are shown; the next run asks ASM again
            demisto.debug(f"[GIBASM][{self.COMMAND}] the company names could not be kept: {exc}")
        return names

    @classmethod
    def _kept_names(cls) -> dict[str, str] | None:
        raw = get_integration_context().get(cls.NAMES_KEY)
        try:
            kept = json_loads(raw) if isinstance(raw, str) else None
        except ValueError:
            return None
        if not isinstance(kept, dict) or not isinstance(kept.get("names"), dict):
            return None
        at = kept.get("at")
        if not FetchState._seconds(at) or not 0 <= time.time() - at < cls.NAMES_TTL_SECONDS:
            return None
        return {str(key): str(value) for key, value in kept["names"].items()}

    @classmethod
    def _table(cls, state: Mapping[str, Any], rows: list[dict[str, Any]]) -> str:
        fetched = state.get("fetched")
        when = FeedDate.of_epoch(fetched) if FetchState._seconds(fetched) else "an unknown time"
        readable = tableToMarkdown(
            f"Group-IB ASM fetch state, as the fetch of {when} left it",
            [cls._shown(row) for row in rows],
            headers=list(cls.HEADERS),
            removeNull=True,
        )
        readable += cls._failure_line(state)
        discovered = state.get("discovered")
        if FetchState._seconds(discovered):
            readable += f"\nThe companies were last discovered at {FeedDate.of_epoch(discovered)}."
        else:
            readable += "\nThe companies are the ones typed in `Company IDs`."
        if state.get("next_target"):
            readable += f"\nThe next fetch starts with {state['next_target']}."
        readable += cls._rule_line(state)
        if state.get("omitted"):
            readable += f"\n{state['omitted']} more target(s) of the fetch are not kept in the state."
        return readable

    @staticmethod
    def _rule_line(state: Mapping[str, Any]) -> str:
        """What the fetch's last look at the pre-processing rule found; empty where the rule is not checked."""
        checked = state.get("rule_checked")
        if not FetchState._seconds(checked):
            return ""
        when = FeedDate.of_epoch(checked)
        if state.get("rule_state") == RuleState.COMMAND_CHECKED:
            confirmed = PreProcessRuleCheck.confirmed_at()
            by_command = f"at {FeedDate.of_epoch(confirmed)}" if confirmed is not None else "before"
            return (
                f"\nAt {when} the fetch could not read the pre-processing rules; `gibasm-check-preprocessing-rule` "
                f"checked the rule `{PreProcessRuleCheck.RULE_NAME}` {by_command}."
            )
        return f"\nThe fetch last checked the pre-processing rule `{PreProcessRuleCheck.RULE_NAME}` at {when}."

    @staticmethod
    def _failure_line(state: Mapping[str, Any]) -> str:
        """What stopped the last fetch, when it failed after the state shown was kept; empty when it delivered."""
        failed, failure = state.get("failed"), clean_text(state.get("failure"))
        if not FetchState._seconds(failed) or not failure:
            return ""
        return f"\n**The last fetch failed** at {FeedDate.of_epoch(failed)}: {failure}"

    @staticmethod
    def _shown(row: Mapping[str, Any]) -> dict[str, Any]:
        """The row for the War Room: the walk's two counts as one cell, and an empty text as no value."""
        shown = {key: value for key, value in row.items() if value not in ("", None)}
        read, total = row.get("walk_records_read"), row.get("walk_records_total")
        if read is not None and total is not None:
            shown["walk_records"] = f"{read} of {total}"
        return shown


class CommandRouter:
    """Maps each `gibasm-` command to the method that runs it."""

    GROUPS: ClassVar[tuple[type[CommandGroup], ...]] = (
        TenancyCommands,
        ProvisioningCommands,
        IssueCommands,
        AssetCommands,
        LeakCommands,
        ReportCommands,
        FetchStateCommands,
    )

    def __init__(self, client: Client, options: ParseOptions, limits: RequestLimits) -> None:
        routes: dict[str, Callable[[CommandArgs], Any]] = {}
        for group in self.GROUPS:
            routes.update(group(client, options, limits).routes())
        self.routes: Mapping[str, Callable[[CommandArgs], Any]] = MappingProxyType(routes)

    def route(self, command: str, args: Mapping[str, Any]) -> Any:
        run = self.routes.get(command)
        if run is None:
            raise NotImplementedError(f"Command not implemented: {command}")
        return run(CommandArgs(args))


def main() -> None:
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    client: Client | None = None
    try:
        connection = ConnectionSettings.from_params(params)
        options = ParseOptions.from_params(params, connection.base_url)
        client = Client.from_settings(connection)
        # Parsed on every run, so a bad delay or page-size ceiling fails the connection test too.
        limits = RequestLimits.from_params(params)

        if command == "test-module":
            return_results(ConnectionTest(client, params).run())
        elif command == "gibasm-check-preprocessing-rule":
            delivery = IncidentDelivery.chosen(DeliveryChoice.from_setting(params.get("incident_delivery")))
            rule = PreProcessRuleCheck.from_params(params, "[GIBASM][gibasm-check-preprocessing-rule]")
            return_results(rule.check_now(updates=delivery is IncidentDelivery.UPDATES))
        elif command == "fetch-incidents":
            rule = PreProcessRuleCheck.from_params(params, FetchCycle.LOG_TAG)
            FetchCycle(client, FetchPlan.from_params(params), options, demisto.getLastRun() or {}, rule=rule).run()
        else:
            return_results(CommandRouter(client, options, limits).route(command, args))
    except Exception as exc:  # noqa: BLE001 - XSOAR command boundary
        if is_refusal(exc):
            demisto.debug(f"[GIBASM][{command}] refused: {exc}")
        else:
            demisto.error(f"[GIBASM][{command}] {format_exc()}")
        # `AsmError` is a DemistoException; a ValueError is the operator's bad input, as CommonServerPython's argument
        # helpers and the SDK's request model report it. The XSOAR linter allows one return_error call per integration.
        kind = "Error" if isinstance(exc, DemistoException | ValueError) else "Unexpected error"
        if command == "fetch-incidents":
            FetchStateStore.note_failure(f"{kind}: {exc}", time.time())
        return_error(f"Failed to execute {command}. {kind}: {exc}")
    finally:
        if client is not None:
            client.close()


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
