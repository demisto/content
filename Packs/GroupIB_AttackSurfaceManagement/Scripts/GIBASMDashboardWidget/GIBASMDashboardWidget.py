"""Dashboard widget of the Group-IB ASM pack: the ASM security score of one company or of up to ten active ones.

ASM computes a score when it is asked, which can take minutes, so the widget asks with `max_age` and the instance
answers from the scores it keeps. A render keeps to `time_budget`; a recurring job running the
Group-IB ASM - Refresh Security Scores playbook keeps the scores fresh where ASM is slower than a render.
"""

import re
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from traceback import format_exc
from typing import Any, Self

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401


ASM_BRAND = "Group-IB Attack Surface Management"
SCORE_SCALE = 10
# A render may ask ASM once per company, and the API takes one request a second.
MAX_COMPANIES = 10
TREND_ARROWS = {"improving": "↑", "stable": "→", "declining": "↓"}
# How long a company's kept score answers a render before ASM is asked again.
DEFAULT_MAX_AGE_MINUTES = 60
# Below the three minutes Cortex gives an automation by default, with a minute to spare.
DEFAULT_TIME_BUDGET_SECONDS = 120
# Per command run, beside the wait for ASM.
COMMAND_OVERHEAD_SECONDS = 5
# Per request, beside the wait: the connection and the rate-limit retries.
REQUEST_MARGIN_SECONDS = 15
# Under load ASM takes longer than this to compute a score.
MIN_REQUEST_SECONDS = 30
MAX_REQUEST_SECONDS = 1800
MIN_TIME_BUDGET_SECONDS = MIN_REQUEST_SECONDS + COMMAND_OVERHEAD_SECONDS + REQUEST_MARGIN_SECONDS
REASON_LIMIT = 300
NOT_ASKED = "not asked in this render, and no earlier score is kept; a later render asks ASM."
# How the scoring command words a `cache_only` call that finds nothing kept.
KEEPS_NOTHING = "keeps no dashboard scores"
# How the scoring command opens the answer of a call that sent no request: the last one is running or failed.
HELD_BACK_MARK = "No request went out:"
NO_SCORE = "the scoring command returned no score."
STALE_NOTE = "ASM did not answer the latest request; the score is the last one it gave."
# The server's prefix of an integration's error entry.
ERROR_PREFIX = re.compile(r"^Failed to execute .+?\. (?:Unexpected )?[Ee]rror: ")
# A gateway's error page can reach an answer.
MARKUP = re.compile(r"<[^>]*>")
MARKDOWN_SPECIALS = re.compile(r"[\\`*_|\[\]<>#]")


class AsmCommand(StrEnum):
    """The integration commands the widget runs."""

    LIST_COMPANIES = "gibasm-list-companies"
    GET_DASHBOARD_SCORES = "gibasm-get-dashboard-scores"


class AsmContext(StrEnum):
    """The context keys the widget reads; an entry's key may carry a merge rule in parentheses."""

    COMPANY = "GIBASM.Company"
    DASHBOARD_SCORE = "GIBASM.DashboardScore"

    def matches(self, entry_key: str) -> bool:
        return entry_key == self.value or entry_key.startswith(f"{self.value}(")


class CompanyNotResolvedError(DemistoException):
    """No `company_id` was given and no enabled instance named an active company."""

    def __init__(self, answer: str | None) -> None:
        detail = "" if answer is None else f" The company lookup answered: {answer}"
        super().__init__(
            "No company could be resolved. Set the widget's `company_id` argument, or check that an enabled "
            f"{ASM_BRAND} instance can reach an active company.{detail}"
        )


class CommandNotRunError(DemistoException):
    """The server raised instead of answering a command."""

    def __init__(self, command: AsmCommand, answer: Exception) -> None:
        super().__init__(f"The server did not run {command}: {answer}. Check that an enabled {ASM_BRAND} instance exists.")


def whole_argument(args: Mapping[str, Any], name: str, default: int, minimum: int) -> int:
    """A whole-number argument of at least `minimum`; `default` when it is not given."""
    value = args.get(name)
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    text = str(value).strip()
    if isinstance(value, bool) or not text.lstrip("-").isdigit():
        raise DemistoException(f"`{name}` must be a whole number; got {value!r}.")
    number = int(text)
    if number < minimum:
        raise DemistoException(f"`{name}` must be {minimum} or greater; got {number}.")
    return number


@dataclass(frozen=True)
class WidgetSettings:
    """`max_age`: minutes a kept score answers a render, 0 to ask ASM every time; `time_budget`: seconds per render."""

    max_age: int = DEFAULT_MAX_AGE_MINUTES
    time_budget: int = DEFAULT_TIME_BUDGET_SECONDS

    @classmethod
    def from_args(cls, args: Mapping[str, Any]) -> Self:
        return cls(
            max_age=whole_argument(args, "max_age", DEFAULT_MAX_AGE_MINUTES, 0),
            time_budget=whole_argument(args, "time_budget", DEFAULT_TIME_BUDGET_SECONDS, MIN_TIME_BUDGET_SECONDS),
        )


def monotonic_now() -> float:
    return time.monotonic()


@dataclass
class RenderBudget:
    """The time a render may spend, so that the script answers within its timeout.

    A request waits only for what is left once every company still to read has its command run. After a failed
    request the render asks ASM no more: under load the next one would fail the same way.
    """

    seconds: float
    clock: Callable[[], float] = monotonic_now
    started: float = field(init=False)
    stopped: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        self.started = self.clock()

    def request_timeout(self, companies_left: int = 1) -> int | None:
        """How long the next request may wait, `companies_left` counting it; None when too little is left."""
        if self.stopped:
            return None
        spent = self.clock() - self.started
        left = int(self.seconds - spent - COMMAND_OVERHEAD_SECONDS * companies_left - REQUEST_MARGIN_SECONDS)
        return min(left, MAX_REQUEST_SECONDS) if left >= MIN_REQUEST_SECONDS else None

    def stop_asking(self) -> None:
        self.stopped = True


@dataclass(frozen=True)
class Company:
    """A company the widget reports on, and the instance to ask; None asks every enabled instance.

    A discovered company carries its name, so that its number is never read as another company's.
    """

    id: str
    name: str | None = None
    instance: str | None = None

    @classmethod
    def from_context(cls, value: Mapping[str, Any], instance: str | None) -> Self:
        name = value.get("name")
        return cls(id=str(value["id"]), name=str(name) if name else None, instance=instance)

    @property
    def ordering(self) -> tuple[str, str]:
        """Name, then id: the instances answer in no stable order."""
        return (self.name or "").lower(), self.id

    @property
    def label(self) -> str:
        return self.name or self.id


@dataclass(frozen=True)
class CompanySelection:
    """The companies the widget reports on, and how many active ones did not fit."""

    companies: tuple[Company, ...]
    left_out: int = 0


@dataclass(frozen=True)
class DashboardScore:
    """A `GIBASM.DashboardScore` entry. A missing value stays None and shows as a dash: 0.0 is the worst ASM score."""

    current: object
    change: object
    trend: str | None
    retrieved_at: str | None = None
    refresh_error: str | None = None

    @classmethod
    def from_context(cls, value: Mapping[str, Any]) -> Self:
        trend, retrieved_at, refresh_error = value.get("score_trend"), value.get("retrieved_at"), value.get("refresh_error")
        return cls(
            current=value.get("current_score"),
            change=value.get("score_change"),
            trend=str(trend) if trend else None,
            retrieved_at=str(retrieved_at) if retrieved_at else None,
            refresh_error=str(refresh_error) if refresh_error else None,
        )


@dataclass(frozen=True)
class CompanyScore:
    """A company with its dashboard score, or with the reason it has none."""

    company: Company
    score: DashboardScore | None
    reason: str | None = None

    @property
    def worst_first(self) -> tuple[bool, float, tuple[str, str]]:
        """Lowest score first, no score last, ties by name."""
        current = as_number(self.score.current) if self.score else None
        return current is None, current or 0.0, self.company.ordering


@dataclass(frozen=True)
class CommandAnswers:
    """The entries one command returned from the instances it ran on.

    An instance that cannot serve the request answers with an error while another answers with context, so an
    error matters only when no context came back.
    """

    entries: tuple[dict[str, Any], ...]

    def context(self, key: AsmContext) -> Iterator[tuple[str | None, dict[str, Any]]]:
        for entry in self.entries:
            if is_error(entry):
                continue
            instance = self._instance(entry)
            for value in self._objects_under(entry, key):
                yield instance, value

    def first_error(self) -> str | None:
        return next((str(entry.get("Contents")) for entry in self.entries if is_error(entry)), None)

    @staticmethod
    def _instance(entry: dict[str, Any]) -> str | None:
        metadata = entry.get("Metadata")
        name = (metadata.get("instance") if isinstance(metadata, dict) else None) or entry.get("ModuleName")
        return str(name) if name else None

    @staticmethod
    def _objects_under(entry: dict[str, Any], key: AsmContext) -> list[dict[str, Any]]:
        objects: list[dict[str, Any]] = []
        for entry_key, value in (entry.get("EntryContext") or {}).items():
            if key.matches(entry_key):
                objects.extend(item for item in (value if isinstance(value, list) else [value]) if isinstance(item, dict))
        return objects


class AsmIntegration:
    """The integration commands the widget runs, on one named instance or on every enabled one."""

    def resolve_companies(self, args: Mapping[str, Any]) -> CompanySelection:
        """The first `company_id` given, or the active companies the enabled instances reach, ten at most by name.

        A script cannot read an instance's parameters, so the companies come from the API, not from `Company IDs`.
        """
        instance = (args.get("instance") or "").strip() or None
        explicit = [text for text in (str(value).strip() for value in argToList(args.get("company_id"))) if text]
        if explicit:
            return CompanySelection((Company(id=explicit[0], instance=instance),))
        return self._discover_companies(instance)

    def read_scores(self, selection: CompanySelection, budget: RenderBudget, max_age: int) -> tuple[CompanyScore, ...]:
        companies = selection.companies
        return tuple(self.read_score(company, budget, max_age, len(companies) - index) for index, company in enumerate(companies))

    def read_score(self, company: Company, budget: RenderBudget, max_age: int, companies_left: int = 1) -> CompanyScore:
        """A company's dashboard score, or the reason there is none.

        With too little budget left only a kept score is read. A failed request ends the render's requests to ASM;
        a held-back company sent none and ends nothing. Of the scores several instances return, ASM's latest is shown.
        """
        args: dict[str, Any] = {"company_id": company.id}
        if max_age:
            args["max_age"] = str(max_age)
        timeout = budget.request_timeout(companies_left)
        if timeout is None:
            args["cache_only"] = "true"
        else:
            args["timeout"] = str(timeout)
        answers = self.run(AsmCommand.GET_DASHBOARD_SCORES, args, company.instance)
        scores = [DashboardScore.from_context(value) for _, value in answers.context(AsmContext.DASHBOARD_SCORE)]
        if scores:
            return CompanyScore(company, max(scores, key=lambda score: score.retrieved_at or ""))
        error = answers.first_error()
        if timeout is None:
            return CompanyScore(company, None, NOT_ASKED if error is None or KEEPS_NOTHING in error else reason_from(error))
        if not held_back(error):
            budget.stop_asking()
        return CompanyScore(company, None, reason_from(error))

    def run(self, command: AsmCommand, args: dict[str, Any], instance: str | None) -> CommandAnswers:
        command_args = {**args, "using": instance} if instance else dict(args)
        try:
            responses = demisto.executeCommand(command.value, command_args) or []
        except Exception as exc:  # noqa: BLE001 - the server raised rather than answered; its words are reported
            demisto.debug(f"[GIBASM][GIBASMDashboardWidget] {command.value} raised: {exc}")
            raise CommandNotRunError(command, exc) from None
        return CommandAnswers(tuple(entry for entry in responses if isinstance(entry, dict)))

    def _discover_companies(self, instance: str | None) -> CompanySelection:
        """The active companies the enabled instances reach, each once, with the first instance that sees it."""
        answers = self.run(AsmCommand.LIST_COMPANIES, {"status": "active"}, instance)
        found = [
            Company.from_context(value, owner or instance)
            for owner, value in answers.context(AsmContext.COMPANY)
            if value.get("id")
        ]
        if not found:
            raise CompanyNotResolvedError(answers.first_error())
        unique: dict[str, Company] = {}
        for company in sorted(found, key=lambda company: company.ordering):
            unique.setdefault(company.id, company)
        companies = tuple(unique.values())
        return CompanySelection(companies[:MAX_COMPANIES], max(0, len(companies) - MAX_COMPANIES))


def held_back(answer: str | None) -> bool:
    """Whether the scoring command held the company back and sent no request to ASM."""
    return answer is not None and ERROR_PREFIX.sub("", answer.strip()).startswith(HELD_BACK_MARK)


def reason_from(answer: str | None) -> str:
    """Why a company has no score: the integration's message on one line, without markup, cut and escaped."""
    if answer is None:
        return NO_SCORE
    text = " ".join(MARKUP.sub(" ", ERROR_PREFIX.sub("", answer.strip())).replace("\\r\\n", " ").split())
    text = text if len(text) <= REASON_LIMIT else text[: REASON_LIMIT - 3] + "..."
    return MARKDOWN_SPECIALS.sub(r"\\\g<0>", text)


def as_number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def as_decimal(value: object) -> str:
    number = as_number(value)
    return "-" if number is None else f"{number:.1f}"


def as_signed_change(value: object) -> str:
    """A signed score change to one decimal; a change that rounds to zero reads `0.0`."""
    number = as_number(value)
    if number is None:
        return "-"
    shown = round(number, 1) or 0.0
    return f"{'+' if shown > 0 else ''}{shown:.1f}"


def as_trend(trend: str | None) -> str:
    """A trend with its arrow; an unknown trend as the API names it."""
    if not trend:
        return "-"
    arrow = TREND_ARROWS.get(trend.lower())
    return f"{arrow} {trend}" if arrow else trend


def as_time(value: str) -> str:
    """A time to the minute in UTC; text that is no time is returned as it is."""
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    return (moment if moment.tzinfo else moment.replace(tzinfo=UTC)).astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


@dataclass(frozen=True)
class ScoreWidget:
    """The widget entry: one company as a heading with its trend, several as a table.

    A number widget takes only a whole number from a script, and an ASM score is a decimal, so the widget is Markdown.
    """

    scores: tuple[CompanyScore, ...]
    left_out: int = 0

    def entry(self) -> dict[str, Any]:
        markdown = self.markdown()
        return {
            "Type": EntryType.NOTE,
            "ContentsFormat": EntryFormat.MARKDOWN,
            "Contents": markdown,
            "HumanReadable": markdown,
        }

    def markdown(self) -> str:
        if len(self.scores) == 1:
            return self._figure(self.scores[0])
        return self._table()

    @staticmethod
    def _figure(item: CompanyScore) -> str:
        subject = f" for {item.company.name}" if item.company.name else ""
        score = item.score
        if score is None:
            return f"## - / {SCORE_SCALE}\n**ASM security score**{subject}: not available. {item.reason}"
        figure = (
            f"## {as_decimal(score.current)} / {SCORE_SCALE}\n"
            f"**ASM security score**{subject}: {as_trend(score.trend)}, "
            f"{as_signed_change(score.change)} against the previous score"
        )
        if score.retrieved_at:
            stale = "; ASM did not answer the latest request" if score.refresh_error else ""
            figure += f"\n\nAs of {as_time(score.retrieved_at)}{stale}."
        return figure

    def _table(self) -> str:
        ordered = sorted(self.scores, key=lambda item: item.worst_first)
        rows = [self._row(item) for item in ordered]
        markdown = "## ASM security score\n" + tableToMarkdown("", rows, headers=["Company", "Score", "Trend", "Change", "As of"])
        paragraphs = [f"\\* {STALE_NOTE}"] if any(item.score and item.score.refresh_error for item in ordered) else []
        missing = [f"- No score for {item.company.label}: {item.reason}" for item in ordered if item.score is None]
        if missing:
            paragraphs.append("\n".join(missing))
        if self.left_out == 1:
            paragraphs.append("1 more active company is not shown; set `company_id` to report on it.")
        elif self.left_out:
            paragraphs.append(f"{self.left_out} more active companies are not shown; set `company_id` to report on one of them.")
        return markdown + "\n" + "\n\n".join(paragraphs) if paragraphs else markdown

    @staticmethod
    def _row(item: CompanyScore) -> dict[str, str]:
        score = item.score
        as_of = "-"
        if score and score.retrieved_at:
            as_of = as_time(score.retrieved_at) + (" \\*" if score.refresh_error else "")
        return {
            "Company": item.company.label,
            "Score": f"**{as_decimal(score.current if score else None)}** / {SCORE_SCALE}",
            "Trend": as_trend(score.trend if score else None),
            "Change": as_signed_change(score.change if score else None),
            "As of": as_of,
        }


def main() -> None:
    try:
        args = demisto.args()
        settings = WidgetSettings.from_args(args)
        budget = RenderBudget(settings.time_budget)
        integration = AsmIntegration()
        selection = integration.resolve_companies(args)
        scores = integration.read_scores(selection, budget, settings.max_age)
        return_results(ScoreWidget(scores, selection.left_out).entry())
    except Exception as exc:  # noqa: BLE001 - the widget boundary
        demisto.debug(format_exc())
        return_error(f"GIBASMDashboardWidget failed: {exc}", error=exc)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
