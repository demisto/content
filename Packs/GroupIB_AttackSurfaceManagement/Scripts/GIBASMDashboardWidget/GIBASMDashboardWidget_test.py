from pathlib import Path

import pytest

import GIBASMDashboardWidget as WIDGET


def _scores_entry(company_id, current, change, trend, instance=None):
    entry = {
        "Type": 1,
        "EntryContext": {
            "GIBASM.DashboardScore(val.company_id == obj.company_id)": {
                "company_id": company_id,
                "current_score": current,
                "previous_score": None if current is None or change is None else current - change,
                "score_change": change,
                "score_trend": trend,
            }
        },
    }
    if instance:
        entry["Metadata"] = {"instance": instance, "brand": WIDGET.ASM_BRAND}
    return entry


SCORES_ENTRY = _scores_entry("company-id-1", 7.9, 0.3, "improving")


def _companies_entry(instance, *companies):
    return {
        "Type": 1,
        "Metadata": {"instance": instance, "brand": WIDGET.ASM_BRAND},
        "EntryContext": {"GIBASM.Company(val.id && val.id == obj.id)": list(companies)},
    }


ERROR_ENTRY = {"Type": 4, "Metadata": {"instance": "asm_other"}, "Contents": "Failed to execute the command. Error: HTTP 403"}


def _one(company_id, name=None, instance=None):
    """The selection of one company, as `resolve_companies` builds it."""
    return WIDGET.CompanySelection((WIDGET.Company(company_id, name, instance),))


class _Clock:
    """A monotonic clock that reads the given times in turn and keeps the last one."""

    def __init__(self, *times):
        self.times = list(times)

    def __call__(self):
        return self.times.pop(0) if len(self.times) > 1 else self.times[0]


def _budget(seconds=WIDGET.DEFAULT_TIME_BUDGET_SECONDS, *times):
    return WIDGET.RenderBudget(seconds, clock=_Clock(*(times or (0.0,))))


def _read(company_id, instance, budget=None, max_age=WIDGET.DEFAULT_MAX_AGE_MINUTES):
    company = WIDGET.Company(company_id, instance=instance)
    return WIDGET.AsmIntegration().read_score(company, budget or _budget(), max_age)


ROOMY_TIMEOUT = str(WIDGET.DEFAULT_TIME_BUDGET_SECONDS - WIDGET.COMMAND_OVERHEAD_SECONDS - WIDGET.REQUEST_MARGIN_SECONDS)


def _score(current, change, trend):
    return WIDGET.DashboardScore.from_context({"current_score": current, "score_change": change, "score_trend": trend})


def _widget(scores, company_name=None):
    """The entry for one company, named when the widget discovered it."""
    item = WIDGET.CompanyScore(WIDGET.Company("company-id-1", company_name), WIDGET.DashboardScore.from_context(scores))
    return WIDGET.ScoreWidget((item,)).entry()


def _kept_scores_entry(company_id, current, retrieved_at, refresh_error=None, instance=None):
    entry = _scores_entry(company_id, current, 0.0, "stable", instance)
    [value] = entry["EntryContext"].values()
    value.update(retrieved_at=retrieved_at, from_cache=refresh_error is not None, refresh_error=refresh_error)
    return entry


def _table(*rows, left_out=0):
    """The entry for several companies: (name, current, change, trend) each."""
    scores = tuple(
        WIDGET.CompanyScore(WIDGET.Company(f"id-{name}", name), _score(current, change, trend))
        for name, current, change, trend in rows
    )
    return WIDGET.ScoreWidget(scores, left_out).entry()


def _answering(answers):
    """An `executeCommand` side effect that answers each command from a dict, or from a callable of the arguments."""

    def execute(command, args):
        answer = answers[command]
        return answer(args) if callable(answer) else answer

    return execute


def test_company_id_argument_wins_and_costs_no_lookup(mocker):
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand")
    expected = _one("company-arg", None, "asm_prod")
    assert WIDGET.AsmIntegration().resolve_companies({"company_id": " company-arg ", "instance": "asm_prod"}) == expected
    execute.assert_not_called()


def test_a_blank_entry_of_the_company_id_argument_is_skipped(mocker):
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand")
    assert WIDGET.AsmIntegration().resolve_companies({"company_id": " , company-x"}) == _one("company-x")
    execute.assert_not_called()


def test_the_first_of_several_company_ids_is_the_one_the_widget_reports_on(mocker):
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand")
    assert WIDGET.AsmIntegration().resolve_companies({"company_id": "company-a, company-b"}) == _one("company-a")
    execute.assert_not_called()


def test_a_blank_company_id_argument_leaves_the_companies_to_discovery(mocker):
    execute = mocker.patch.object(
        WIDGET.demisto, "executeCommand", return_value=[_companies_entry("asm_prod", {"id": "company-id-1", "name": "Acme"})]
    )
    assert WIDGET.AsmIntegration().resolve_companies({"company_id": " "}) == _one("company-id-1", "Acme", "asm_prod")
    assert execute.call_args.args[0] == WIDGET.AsmCommand.LIST_COMPANIES


def test_companies_are_discovered_from_the_api_when_no_argument_is_given(mocker):
    """`demisto.getModules()` carries no instance parameters, so the companies come from the API."""
    execute = mocker.patch.object(
        WIDGET.demisto,
        "executeCommand",
        return_value=[_companies_entry("asm_prod", {"id": "company-id-1", "name": "Acme", "status": "active"})],
    )
    assert WIDGET.AsmIntegration().resolve_companies({}) == _one("company-id-1", "Acme", "asm_prod")
    assert execute.call_args.args == (WIDGET.AsmCommand.LIST_COMPANIES, {"status": "active"})


def test_discovery_reports_on_every_active_company_ordered_by_name_ignoring_case(mocker):
    """The order in which instances answer is not stable."""
    mocker.patch.object(
        WIDGET.demisto,
        "executeCommand",
        return_value=[
            _companies_entry("asm_zeta", {"id": "company-z", "name": "Zeta"}),
            _companies_entry("asm_beta", {"id": "company-b", "name": "Beta"}),
            _companies_entry("asm_acme", {"id": "company-a", "name": "acme"}),
        ],
    )
    assert WIDGET.AsmIntegration().resolve_companies({}) == WIDGET.CompanySelection(
        (
            WIDGET.Company("company-a", "acme", "asm_acme"),
            WIDGET.Company("company-b", "Beta", "asm_beta"),
            WIDGET.Company("company-z", "Zeta", "asm_zeta"),
        )
    )


def test_two_companies_of_the_same_name_are_ordered_by_id(mocker):
    mocker.patch.object(
        WIDGET.demisto,
        "executeCommand",
        return_value=[
            _companies_entry("asm_b", {"id": "company-2", "name": "Acme"}),
            _companies_entry("asm_a", {"id": "company-1", "name": "acme"}),
        ],
    )
    companies = WIDGET.AsmIntegration().resolve_companies({}).companies
    assert companies == (WIDGET.Company("company-1", "acme", "asm_a"), WIDGET.Company("company-2", "Acme", "asm_b"))


def test_a_company_two_instances_both_see_is_reported_on_once(mocker):
    mocker.patch.object(
        WIDGET.demisto,
        "executeCommand",
        return_value=[
            _companies_entry("asm_b", {"id": "company-1", "name": "Acme"}),
            _companies_entry("asm_a", {"id": "company-1", "name": "Acme"}),
        ],
    )
    assert WIDGET.AsmIntegration().resolve_companies({}) == _one("company-1", "Acme", "asm_b")


def test_discovery_keeps_ten_companies_and_counts_the_rest(mocker):
    """Each company costs a score call on every render, against an API that takes one request a second."""
    companies = [{"id": f"company-{index:02d}", "name": f"Company {index:02d}"} for index in range(12)]
    mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[_companies_entry("asm_prod", *reversed(companies))])
    selection = WIDGET.AsmIntegration().resolve_companies({})
    assert [company.id for company in selection.companies] == [f"company-{index:02d}" for index in range(10)]
    assert selection.left_out == 2


def test_company_discovery_targets_a_named_instance(mocker):
    execute = mocker.patch.object(
        WIDGET.demisto, "executeCommand", return_value=[_companies_entry("asm_prod", {"id": "company-id-1", "name": "Acme"})]
    )
    WIDGET.AsmIntegration().resolve_companies({"instance": "asm_prod"})
    assert execute.call_args.args[1]["using"] == "asm_prod"


def test_an_instance_that_cannot_answer_does_not_hide_the_others(mocker):
    mocker.patch.object(
        WIDGET.demisto,
        "executeCommand",
        return_value=[ERROR_ENTRY, _companies_entry("asm_prod", {"id": "company-id-1", "name": "Acme"})],
    )
    assert WIDGET.AsmIntegration().resolve_companies({}) == _one("company-id-1", "Acme", "asm_prod")


def test_no_reachable_company_is_an_error_that_quotes_the_lookup(mocker):
    mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[ERROR_ENTRY])
    with pytest.raises(WIDGET.CompanyNotResolvedError, match="No company could be resolved.*HTTP 403"):
        WIDGET.AsmIntegration().resolve_companies({})


def test_discovery_skips_a_company_without_an_id_and_falls_back_to_the_named_instance(mocker):
    entry = {"Type": 1, "EntryContext": {"GIBASM.Company(val.id && val.id == obj.id)": [{"name": "Aaa"}, {"id": "company-b"}]}}
    mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[entry])
    assert WIDGET.AsmIntegration().resolve_companies({"instance": " asm_prod "}) == _one("company-b", None, "asm_prod")


def test_an_unnamed_company_sorts_first_and_is_not_named_under_the_score(mocker):
    mocker.patch.object(
        WIDGET.demisto,
        "executeCommand",
        return_value=[_companies_entry("asm_prod", {"id": "company-b", "name": "Beta"}, {"id": "company-z", "name": ""})],
    )
    companies = WIDGET.AsmIntegration().resolve_companies({}).companies
    assert companies[0] == WIDGET.Company("company-z", None, "asm_prod")
    assert (
        " for "
        not in _widget({"current_score": 7.0, "score_change": 0.0, "score_trend": "stable"}, companies[0].name)["Contents"]
    )


def test_score_reader_reads_past_an_instance_that_answers_with_an_error(mocker):
    """Without `using` every enabled instance answers, and the ones that cannot see the company fail."""
    mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[ERROR_ENTRY, SCORES_ENTRY])
    assert _read("company-id-1", None).score.current == 7.9


def test_score_reader_extracts_the_context_entry(mocker):
    mocker.patch.object(
        WIDGET.demisto, "executeCommand", return_value=[_kept_scores_entry("company-id-1", 7.9, "2025-04-17T12:00:00Z")]
    )
    assert _read("company-id-1", None).score == WIDGET.DashboardScore(
        current=7.9, change=0.0, trend="stable", retrieved_at="2025-04-17T12:00:00Z", refresh_error=None
    )


def test_score_reader_asks_with_max_age_and_the_wait_the_budget_leaves(mocker):
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[SCORES_ENTRY])
    _read("company-id-1", "asm_prod", _budget(150, 0.0, 40.0), max_age=30)
    assert execute.call_args.args == (
        WIDGET.AsmCommand.GET_DASHBOARD_SCORES,
        {"company_id": "company-id-1", "max_age": "30", "timeout": "90", "using": "asm_prod"},
    )


def test_score_reader_asks_asm_on_every_render_when_max_age_is_zero(mocker):
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[SCORES_ENTRY])
    _read("company-id-1", None, max_age=0)
    assert execute.call_args.args == (
        WIDGET.AsmCommand.GET_DASHBOARD_SCORES,
        {"company_id": "company-id-1", "timeout": ROOMY_TIMEOUT},
    )


def test_score_reader_takes_the_kept_score_alone_once_the_budget_is_spent(mocker):
    """The script must answer within its own timeout; a request that could not finish would cost the whole render."""
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[SCORES_ENTRY])
    _read("company-id-1", None, _budget(150, 0.0, 121.0))
    assert execute.call_args.args == (
        WIDGET.AsmCommand.GET_DASHBOARD_SCORES,
        {"company_id": "company-id-1", "max_age": "60", "cache_only": "true"},
    )


def test_a_company_without_a_kept_score_once_the_budget_is_spent_waits_for_a_later_render(mocker):
    refusal = {
        "Type": 4,
        "Contents": "Failed to execute gibasm-get-dashboard-scores. Error: The instance keeps no dashboard scores.",
    }
    mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[refusal])
    reading = _read("company-id-1", None, _budget(150, 0.0, 140.0))
    assert (reading.score, reading.reason) == (None, WIDGET.NOT_ASKED)
    # "Refresh" names the Refresh Security Scores job; the widget speaks of its own renders.
    assert reading.reason == "not asked in this render, and no earlier score is kept; a later render asks ASM."


@pytest.mark.parametrize(
    "answer,reason",
    [
        ([ERROR_ENTRY], "HTTP 403"),
        (
            [{"Type": 4, "Contents": "Failed to execute gibasm-get-dashboard-scores. Error: ASM did not answer in time."}],
            "ASM did not answer in time.",
        ),
        ([{"Type": 4, "Contents": "Failed to execute x. Unexpected error: boom"}], "boom"),
        ([{"Type": 1, "EntryContext": {}}], WIDGET.NO_SCORE),
        ([{"Type": 1, "EntryContext": {"GIBASM.DashboardScore(val.x)": []}}], WIDGET.NO_SCORE),
        (["not an entry"], WIDGET.NO_SCORE),
    ],
    ids=["error-entry", "integration-error", "unexpected-error", "no-context", "empty-context", "no-entry"],
)
def test_a_score_that_cannot_be_read_comes_back_with_the_reason(mocker, answer, reason):
    mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=answer)
    reading = _read("company-id-1", None)
    assert (reading.company.id, reading.score, reading.reason) == ("company-id-1", None, reason)


def test_a_long_reason_is_cut(mocker):
    long_answer = {"Type": 4, "Contents": "Failed to execute x. Error: " + "y" * 400}
    mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[long_answer])
    reason = _read("company-id-1", None).reason
    assert len(reason) == WIDGET.REASON_LIMIT
    assert reason.endswith("...")


def test_scores_are_read_per_company_on_the_instance_that_returned_it_and_one_that_fails_stops_none(mocker):
    execute = mocker.patch.object(
        WIDGET.demisto,
        "executeCommand",
        side_effect=_answering(
            {
                WIDGET.AsmCommand.GET_DASHBOARD_SCORES: lambda args: [_scores_entry(args["company_id"], 6.5, -0.2, "declining")]
                if args["company_id"] == "company-a"
                else [ERROR_ENTRY]
            }
        ),
    )
    selection = WIDGET.CompanySelection(
        (WIDGET.Company("company-a", "Acme", "asm_a"), WIDGET.Company("company-b", "Beta", "asm_b"))
    )
    readings = WIDGET.AsmIntegration().read_scores(selection, _budget(), WIDGET.DEFAULT_MAX_AGE_MINUTES)
    assert [(item.company.id, item.score and item.score.current, item.reason) for item in readings] == [
        ("company-a", 6.5, None),
        ("company-b", None, "HTTP 403"),
    ]
    assert [call.args[1]["using"] for call in execute.call_args_list] == ["asm_a", "asm_b"]


def test_the_budget_leaves_a_request_what_remains_once_every_company_still_to_read_has_its_share():
    budget = _budget(150, 0.0, 0.0, 10.0, 125.0)
    margin = WIDGET.REQUEST_MARGIN_SECONDS
    assert budget.request_timeout() == 150 - WIDGET.COMMAND_OVERHEAD_SECONDS - margin
    assert budget.request_timeout(companies_left=4) == 150 - 10 - 4 * WIDGET.COMMAND_OVERHEAD_SECONDS - margin
    assert budget.request_timeout() is None


def test_a_request_never_waits_longer_than_the_scoring_command_takes():
    assert _budget(5000).request_timeout() == WIDGET.MAX_REQUEST_SECONDS


def test_after_a_failed_request_the_render_asks_asm_no_more(mocker):
    """Under load the next request would fail the same way, after its own wait."""
    execute = mocker.patch.object(
        WIDGET.demisto,
        "executeCommand",
        side_effect=_answering(
            {
                WIDGET.AsmCommand.GET_DASHBOARD_SCORES: lambda args: [ERROR_ENTRY]
                if args["company_id"] == "company-a"
                else [_scores_entry(args["company_id"], 6.5, 0.0, "stable")]
            }
        ),
    )
    selection = WIDGET.CompanySelection((WIDGET.Company("company-a", "Acme"), WIDGET.Company("company-b", "Beta")))
    readings = WIDGET.AsmIntegration().read_scores(selection, _budget(), WIDGET.DEFAULT_MAX_AGE_MINUTES)
    assert [item.reason for item in readings] == ["HTTP 403", None]
    assert execute.call_args_list[1].args[1] == {"company_id": "company-b", "max_age": "60", "cache_only": "true"}


HELD_BACK_ENTRY = {
    "Type": 4,
    "Contents": (
        "Failed to execute gibasm-get-dashboard-scores. Error: No request went out: The last dashboard-scores request "
        "for company company-a went out at 2025-04-17T12:00:00Z and has not completed. ASM is asked again after "
        "2025-04-17T13:00:00Z (`max_age` 60 minutes), or now by a call without `max_age`."
    ),
}


def test_a_held_back_company_costs_no_request_and_the_render_goes_on_asking_asm(mocker):
    """The instance holds a company back, with nothing kept, while its last request runs or failed within `max_age`."""
    execute = mocker.patch.object(
        WIDGET.demisto,
        "executeCommand",
        side_effect=_answering(
            {
                WIDGET.AsmCommand.GET_DASHBOARD_SCORES: lambda args: [HELD_BACK_ENTRY]
                if args["company_id"] == "company-a"
                else [_scores_entry(args["company_id"], 6.5, 0.0, "stable")]
            }
        ),
    )
    selection = WIDGET.CompanySelection(
        (WIDGET.Company("company-a", "Acme"), WIDGET.Company("company-b", "Beta"), WIDGET.Company("company-c", "Tango"))
    )
    readings = WIDGET.AsmIntegration().read_scores(selection, _budget(), WIDGET.DEFAULT_MAX_AGE_MINUTES)
    assert [(item.score and item.score.current, item.reason) for item in readings] == [
        (None, WIDGET.reason_from(HELD_BACK_ENTRY["Contents"])),
        (6.5, None),
        (6.5, None),
    ]
    assert [sorted(call.args[1]) for call in execute.call_args_list] == [["company_id", "max_age", "timeout"]] * 3
    assert readings[0].reason.startswith(f"{WIDGET.HELD_BACK_MARK} The last dashboard-scores request")


def test_a_failure_that_quotes_the_held_back_mark_past_its_start_still_stops_the_asking(mocker):
    quoting = {"Type": 4, "Contents": f"Failed to execute x. Error: ASM failed: HTTP 502 ({WIDGET.HELD_BACK_MARK} x)"}
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[quoting])
    selection = WIDGET.CompanySelection((WIDGET.Company("company-a", "Acme"), WIDGET.Company("company-b", "Beta")))
    WIDGET.AsmIntegration().read_scores(selection, _budget(), WIDGET.DEFAULT_MAX_AGE_MINUTES)
    assert "cache_only" in execute.call_args_list[1].args[1]


def test_of_the_scores_several_instances_return_the_one_asm_gave_last_is_shown(mocker):
    mocker.patch.object(
        WIDGET.demisto,
        "executeCommand",
        return_value=[
            _kept_scores_entry("company-id-1", 5.0, "2025-04-16T12:00:00Z", "ASM did not answer.", "asm_a"),
            _kept_scores_entry("company-id-1", 6.0, "2025-04-17T12:00:00Z", None, "asm_b"),
        ],
    )
    assert _read("company-id-1", None).score.current == 6.0


def test_a_kept_score_that_cannot_be_read_says_why(mocker):
    held = {"Type": 4, "Contents": "Failed to execute gibasm-get-dashboard-scores. Error: The last request failed."}
    mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[held])
    assert _read("company-id-1", None, _budget(150, 0.0, 140.0)).reason == "The last request failed."


def test_a_reason_that_quotes_a_gateway_page_is_shown_as_one_line_of_text():
    answer = (
        "Failed to execute gibasm-get-dashboard-scores. Error: ASM failed: Unexpected HTTP status code: 502. "
        "Response: '<html>\\r\\n<head><title>502 Bad Gateway</title></head>\\r\\n<body>*</body></html>'"
    )
    assert WIDGET.reason_from(answer) == "ASM failed: Unexpected HTTP status code: 502. Response: ' 502 Bad Gateway \\* '"
    assert WIDGET.reason_from("Error: `max_age` | x_y") == "Error: \\`max\\_age\\` \\| x\\_y"


@pytest.mark.parametrize(
    "args,expected",
    [
        ({}, (60, 120)),
        ({"max_age": "", "time_budget": ""}, (60, 120)),
        ({"max_age": "0", "time_budget": "600"}, (0, 600)),
        ({"max_age": 15, "time_budget": 90}, (15, 90)),
    ],
)
def test_the_widget_settings_come_from_its_arguments(args, expected):
    settings = WIDGET.WidgetSettings.from_args(args)
    assert (settings.max_age, settings.time_budget) == expected


@pytest.mark.parametrize(
    "args,message",
    [
        ({"max_age": "-1"}, "`max_age` must be 0 or greater; got -1."),
        ({"max_age": "soon"}, "`max_age` must be a whole number; got 'soon'."),
        ({"time_budget": "49"}, "`time_budget` must be 50 or greater; got 49."),
        ({"time_budget": "1.5"}, "`time_budget` must be a whole number; got '1.5'."),
    ],
)
def test_an_unusable_widget_argument_is_refused_by_its_name(args, message):
    with pytest.raises(WIDGET.DemistoException) as raised:
        WIDGET.WidgetSettings.from_args(args)
    assert str(raised.value) == message


def test_the_error_text_carries_no_answer_when_no_instance_returned_an_error():
    assert str(WIDGET.CompanyNotResolvedError(None)) == (
        "No company could be resolved. Set the widget's `company_id` argument, or check that an enabled "
        "Group-IB Attack Surface Management instance can reach an active company."
    )


def test_command_answers_name_the_instance_from_the_module_without_metadata():
    answers = WIDGET.CommandAnswers(
        ({"Type": 1, "ModuleName": "asm_prod", "EntryContext": {"GIBASM.Company(val.id == obj.id)": {"id": "company-id-1"}}},)
    )
    assert list(answers.context(WIDGET.AsmContext.COMPANY)) == [("asm_prod", {"id": "company-id-1"})]


def test_command_answers_read_only_the_objects_under_the_key():
    answers = WIDGET.CommandAnswers(
        (
            {
                "Type": 1,
                "EntryContext": {
                    "GIBASM.Company(val.id == obj.id)": [{"id": "company-id-1"}, "company-id-2", None],
                    "GIBASM.CompanyLog(val.id == obj.id)": [{"id": "log-1"}],
                    "GIBASM.DashboardScore(val.company_id == obj.company_id)": {"company_id": "company-id-1"},
                },
            },
        )
    )
    assert list(answers.context(WIDGET.AsmContext.COMPANY)) == [(None, {"id": "company-id-1"})]


def test_command_answers_read_a_key_without_a_merge_rule():
    answers = WIDGET.CommandAnswers(({"Type": 1, "EntryContext": {"GIBASM.Company": {"id": "company-id-1"}}},))
    assert list(answers.context(WIDGET.AsmContext.COMPANY)) == [(None, {"id": "company-id-1"})]


def test_command_answers_report_the_first_error_only():
    second = {"Type": 4, "Contents": "Failed to execute the command. Error: HTTP 500"}
    assert WIDGET.CommandAnswers((SCORES_ENTRY, ERROR_ENTRY, second)).first_error() == ERROR_ENTRY["Contents"]
    assert WIDGET.CommandAnswers((SCORES_ENTRY,)).first_error() is None


def test_widget_names_the_company_it_discovered():
    widget = _widget({"current_score": 7.9, "score_change": 0.3, "score_trend": "improving"}, "Acme")
    assert "**ASM security score** for Acme: ↑ improving, +0.3" in widget["Contents"]


@pytest.mark.parametrize(("trend", "arrow"), [("improving", "↑"), ("stable", "→"), ("declining", "↓")])
def test_widget_shows_the_trend_with_its_arrow(trend, arrow):
    widget = _widget({"current_score": 8.1, "score_change": 0.2, "score_trend": trend})
    assert f": {arrow} {trend}, " in widget["Contents"]


def test_widget_shows_a_trend_it_does_not_know_as_the_api_names_it():
    widget = _widget({"current_score": 8.1, "score_change": 0.2, "score_trend": "volatile"})
    assert ": volatile, " in widget["Contents"]


def test_widget_reports_the_score_out_of_ten_under_a_second_level_heading_and_the_change():
    """A first-level heading fills the whole row of a dashboard cell and pushes the trend line out of sight."""
    widget = _widget({"current_score": 7.9, "score_change": 0.3, "score_trend": "improving"})
    assert widget["Contents"].splitlines()[0] == "## 7.9 / 10"
    assert "+0.3 against the previous score" in widget["Contents"]


def test_widget_reports_a_falling_score_with_its_sign():
    widget = _widget({"current_score": 7.0, "score_change": -0.2, "score_trend": "declining"})
    assert widget["Contents"] == "## 7.0 / 10\n**ASM security score**: ↓ declining, -0.2 against the previous score"


def test_widget_entry_is_markdown_a_text_widget_can_render():
    """A dashboard number widget refuses a decimal from a script, so the entry is Markdown."""
    widget = _widget({"current_score": 7.9, "score_change": 0.3, "score_trend": "improving"})
    assert widget["Type"] == WIDGET.EntryType.NOTE
    assert widget["ContentsFormat"] == WIDGET.EntryFormat.MARKDOWN
    assert widget["HumanReadable"] == widget["Contents"]


def test_widget_renders_a_missing_value_as_a_dash():
    """0.0 is the worst ASM score; a score the entry does not carry must not read as one."""
    assert _widget({})["Contents"] == "## - / 10\n**ASM security score**: -, - against the previous score"
    widget = _widget({"current_score": None, "score_change": None, "score_trend": ""})
    assert widget["Contents"] == "## - / 10\n**ASM security score**: -, - against the previous score"


def test_a_zero_score_and_a_zero_change_are_rendered_as_zero_without_a_sign():
    widget = _widget({"current_score": 0.0, "score_change": 0.0, "score_trend": "stable"})
    assert widget["Contents"] == "## 0.0 / 10\n**ASM security score**: → stable, 0.0 against the previous score"


@pytest.mark.parametrize("change", [0.04, -0.04])
def test_a_change_that_rounds_to_zero_is_rendered_as_zero_without_a_sign(change):
    """The widget shows one decimal, so a sign on `0.0` would claim a direction the figure shown does not have."""
    widget = _widget({"current_score": 7.0, "score_change": change, "score_trend": "stable"})
    assert widget["Contents"] == "## 7.0 / 10\n**ASM security score**: → stable, 0.0 against the previous score"


def test_widget_renders_a_value_that_is_not_a_number_as_a_dash():
    widget = _widget({"current_score": "7.9", "score_change": "n/a", "score_trend": "stable"})
    assert widget["Contents"] == "## - / 10\n**ASM security score**: → stable, - against the previous score"
    widget = _widget({"current_score": 7.0, "score_change": True, "score_trend": "improving"})
    assert widget["Contents"] == "## 7.0 / 10\n**ASM security score**: ↑ improving, - against the previous score"


def test_a_score_says_when_asm_gave_it():
    widget = _widget(
        {"current_score": 7.9, "score_change": 0.3, "score_trend": "improving", "retrieved_at": "2025-04-17T12:00:59Z"}
    )
    assert widget["Contents"] == (
        "## 7.9 / 10\n**ASM security score**: ↑ improving, +0.3 against the previous score\n\nAs of 2025-04-17 12:00 UTC."
    )


def test_a_kept_score_asm_did_not_refresh_says_so():
    widget = _widget(
        {
            "current_score": 7.9,
            "score_change": 0.3,
            "score_trend": "improving",
            "retrieved_at": "2025-04-17T12:00:00Z",
            "refresh_error": "x",
        }
    )
    assert widget["Contents"].endswith("\n\nAs of 2025-04-17 12:00 UTC; ASM did not answer the latest request.")


def test_a_time_the_widget_cannot_read_is_shown_as_it_came():
    widget = _widget({"current_score": 7.9, "retrieved_at": "yesterday"})
    assert widget["Contents"].endswith("\n\nAs of yesterday.")


def test_a_company_without_a_score_says_why():
    item = WIDGET.CompanyScore(WIDGET.Company("company-id-1", "Acme"), None, "ASM did not answer in time.")
    assert WIDGET.ScoreWidget((item,)).markdown() == (
        "## - / 10\n**ASM security score** for Acme: not available. ASM did not answer in time."
    )


def test_several_companies_are_a_table_worst_score_first():
    widget = _table(("Delta Corp", 6.4, 0.3, "improving"), ("Tango", 5.8, -0.4, "declining"), ("Beta", 9.0, 0.0, "stable"))
    assert widget["Contents"].splitlines() == [
        "## ASM security score",
        "|Company|Score|Trend|Change|As of|",
        "|---|---|---|---|---|",
        "| Tango | **5.8** / 10 | ↓ declining | -0.4 | - |",
        "| Delta Corp | **6.4** / 10 | ↑ improving | +0.3 | - |",
        "| Beta | **9.0** / 10 | → stable | 0.0 | - |",
    ]
    assert widget["ContentsFormat"] == WIDGET.EntryFormat.MARKDOWN
    assert widget["HumanReadable"] == widget["Contents"]


def test_the_table_puts_a_company_without_a_score_last_and_orders_equal_scores_by_name():
    widget = _table(("zeta", 6.0, 0.0, "stable"), ("Alpha", 6.0, 0.0, "stable"), ("Gamma", None, None, None))
    rows = [line.split(" | ")[0].lstrip("| ") for line in widget["Contents"].splitlines()[3:]]
    assert rows == ["Alpha", "zeta", "Gamma"]
    assert "| Gamma | **-** / 10 | - | - | - |" in widget["Contents"]


def test_the_table_names_a_company_without_a_name_by_its_id():
    item = WIDGET.CompanyScore(WIDGET.Company("company-x"), _score(4.0, -1.0, "declining"))
    other = WIDGET.CompanyScore(WIDGET.Company("company-y", "Ypsilon"), _score(8.0, 1.0, "improving"))
    assert "| company-x | **4.0** / 10 |" in WIDGET.ScoreWidget((item, other)).markdown()


def test_the_table_says_when_asm_gave_each_score_and_marks_one_asm_did_not_refresh():
    fresh = WIDGET.DashboardScore(6.0, 0.0, "stable", "2025-04-17T12:00:00Z")
    kept = WIDGET.DashboardScore(5.0, 0.0, "stable", "2025-04-16T08:30:00Z", "ASM did not answer in time.")
    widget = WIDGET.ScoreWidget(
        (WIDGET.CompanyScore(WIDGET.Company("a", "Acme"), fresh), WIDGET.CompanyScore(WIDGET.Company("b", "Beta"), kept))
    )
    assert widget.markdown().splitlines()[3:] == [
        "| Beta | **5.0** / 10 | → stable | 0.0 | 2025-04-16 08:30 UTC \\* |",
        "| Acme | **6.0** / 10 | → stable | 0.0 | 2025-04-17 12:00 UTC |",
        "",
        "\\* ASM did not answer the latest request; the score is the last one it gave.",
    ]


def test_the_table_lists_a_company_without_a_score_last_and_says_why():
    scored = WIDGET.CompanyScore(WIDGET.Company("a", "Acme"), _score(6.0, 0.0, "stable"))
    missing = WIDGET.CompanyScore(WIDGET.Company("b", "Beta"), None, WIDGET.NOT_ASKED)
    assert WIDGET.ScoreWidget((missing, scored), left_out=1).markdown().splitlines()[3:] == [
        "| Acme | **6.0** / 10 | → stable | 0.0 | - |",
        "| Beta | **-** / 10 | - | - | - |",
        "",
        f"- No score for Beta: {WIDGET.NOT_ASKED}",
        "",
        "1 more active company is not shown; set `company_id` to report on it.",
    ]


def test_the_table_says_how_many_active_companies_were_left_out():
    widget = _table(("A", 5.0, 0.0, "stable"), ("B", 6.0, 0.0, "stable"), left_out=3)
    assert widget["Contents"].endswith("\n\n3 more active companies are not shown; set `company_id` to report on one of them.")
    widget = _table(("A", 5.0, 0.0, "stable"), ("B", 6.0, 0.0, "stable"), left_out=1)
    assert widget["Contents"].endswith("\n\n1 more active company is not shown; set `company_id` to report on it.")
    assert "more active compan" not in _table(("A", 5.0, 0.0, "stable"), ("B", 6.0, 0.0, "stable"))["Contents"]


@pytest.fixture
def frozen_clock(mocker):
    """The script's clock stands still, so a render leaves each request the whole budget."""
    mocker.patch.object(WIDGET.time, "monotonic", return_value=0.0)


def test_main_reads_the_score_from_the_instance_that_sees_the_discovered_company(mocker, frozen_clock):
    answers = {
        WIDGET.AsmCommand.LIST_COMPANIES: [_companies_entry("asm_prod", {"id": "company-id-1", "name": "Acme"})],
        WIDGET.AsmCommand.GET_DASHBOARD_SCORES: [SCORES_ENTRY],
    }
    mocker.patch.object(WIDGET.demisto, "args", return_value={})
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand", side_effect=_answering(answers))
    results = mocker.patch.object(WIDGET.demisto, "results")
    WIDGET.main()
    assert execute.call_args.args == (
        WIDGET.AsmCommand.GET_DASHBOARD_SCORES,
        {"company_id": "company-id-1", "max_age": "60", "timeout": ROOMY_TIMEOUT, "using": "asm_prod"},
    )
    assert results.call_args.args[0]["Contents"] == (
        "## 7.9 / 10\n**ASM security score** for Acme: ↑ improving, +0.3 against the previous score"
    )


def test_main_renders_the_companies_of_a_multi_company_account_as_a_table(mocker, frozen_clock):
    scores = {"company-t": (5.8, -0.4, "declining"), "company-e": (6.4, 0.3, "improving")}
    answers = {
        WIDGET.AsmCommand.LIST_COMPANIES: [
            _companies_entry("asm_prod", {"id": "company-e", "name": "Delta Corp"}, {"id": "company-t", "name": "Tango"})
        ],
        WIDGET.AsmCommand.GET_DASHBOARD_SCORES: lambda args: [
            _scores_entry(args["company_id"], *scores[args["company_id"]], "asm_prod")
        ],
    }
    mocker.patch.object(WIDGET.demisto, "args", return_value={})
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand", side_effect=_answering(answers))
    results = mocker.patch.object(WIDGET.demisto, "results")
    WIDGET.main()
    assert [call.args for call in execute.call_args_list] == [
        (WIDGET.AsmCommand.LIST_COMPANIES, {"status": "active"}),
        (
            WIDGET.AsmCommand.GET_DASHBOARD_SCORES,
            {"company_id": "company-e", "max_age": "60", "timeout": "95", "using": "asm_prod"},
        ),
        (
            WIDGET.AsmCommand.GET_DASHBOARD_SCORES,
            {"company_id": "company-t", "max_age": "60", "timeout": ROOMY_TIMEOUT, "using": "asm_prod"},
        ),
    ]
    assert results.call_args.args[0]["Contents"].splitlines()[3:] == [
        "| Tango | **5.8** / 10 | ↓ declining | -0.4 | - |",
        "| Delta Corp | **6.4** / 10 | ↑ improving | +0.3 | - |",
    ]


def test_main_with_a_company_id_renders_that_company_alone_as_the_figure(mocker, frozen_clock):
    mocker.patch.object(
        WIDGET.demisto,
        "args",
        return_value={"company_id": "company-id-1", "instance": "asm_prod", "max_age": "15", "time_budget": "60"},
    )
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[SCORES_ENTRY])
    results = mocker.patch.object(WIDGET.demisto, "results")
    WIDGET.main()
    execute.assert_called_once_with(
        WIDGET.AsmCommand.GET_DASHBOARD_SCORES,
        {"company_id": "company-id-1", "max_age": "15", "timeout": "40", "using": "asm_prod"},
    )
    assert (
        results.call_args.args[0]["Contents"]
        == "## 7.9 / 10\n**ASM security score**: ↑ improving, +0.3 against the previous score"
    )


def test_main_reports_a_command_the_server_refused_to_run_with_the_server_s_words(mocker, frozen_clock):
    refusal = ValueError("Command gibasm-list-companies was not found in module supports list")
    mocker.patch.object(WIDGET.demisto, "args", return_value={})
    mocker.patch.object(WIDGET.demisto, "executeCommand", side_effect=refusal)
    results = mocker.patch.object(WIDGET.demisto, "results")
    debug = mocker.patch.object(WIDGET.demisto, "debug")
    return_error = mocker.patch.object(WIDGET, "return_error")
    WIDGET.main()
    reason = (
        "The server did not run gibasm-list-companies: Command gibasm-list-companies "
        "was not found in module supports list. Check that an enabled Group-IB Attack Surface Management instance exists."
    )
    return_error.assert_called_once()
    assert return_error.call_args.args == (f"GIBASMDashboardWidget failed: {reason}",)
    assert str(return_error.call_args.kwargs["error"]) == reason
    assert debug.call_args.args[0].startswith("Traceback")
    results.assert_not_called()


def test_main_renders_a_score_it_cannot_read_with_the_reason_rather_than_failing(mocker, frozen_clock):
    mocker.patch.object(WIDGET.demisto, "args", return_value={"company_id": "company-id-1"})
    mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[ERROR_ENTRY])
    results = mocker.patch.object(WIDGET.demisto, "results")
    return_error = mocker.patch.object(WIDGET, "return_error")
    WIDGET.main()
    return_error.assert_not_called()
    assert results.call_args.args[0]["Contents"] == "## - / 10\n**ASM security score**: not available. HTTP 403"


def test_main_reports_an_unusable_argument_as_one_error_entry(mocker):
    mocker.patch.object(WIDGET.demisto, "args", return_value={"max_age": "soon"})
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand")
    return_error = mocker.patch.object(WIDGET, "return_error")
    WIDGET.main()
    return_error.assert_called_once()
    assert return_error.call_args.args == ("GIBASMDashboardWidget failed: `max_age` must be a whole number; got 'soon'.",)
    execute.assert_not_called()


def test_the_script_ships_to_cortex_xsoar_alone_as_the_refresh_playbook_does():
    """demisto-sdk ships a widget and a dashboard to Cortex XSOAR only; on another marketplace nothing would run the script."""
    import yaml

    here = Path(__file__).resolve().parent
    script = yaml.safe_load((here / "GIBASMDashboardWidget.yml").read_text(encoding="utf-8"))
    playbook_path = here.parents[1] / "Playbooks" / "Group-IB_ASM_-_Refresh_Security_Scores.yml"
    playbook = yaml.safe_load(playbook_path.read_text(encoding="utf-8"))
    assert script.get("marketplaces") == playbook["marketplaces"] == ["xsoar"]
