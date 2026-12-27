import pytest

import GIBASMFetchStateWidget as WIDGET


CONTEXT = "GIBASM.FetchState(val.company_id && val.company_id == obj.company_id && val.collection == obj.collection)"
FETCHED = 1744891200.0  # 2025-04-17 12:00 UTC


def _row(company_id="company-id-1", collection="issues/updated", **changed):
    return {
        "company_id": company_id,
        "company_name": "Delta Corp",
        "collection": collection,
        "watermark": "2025-04-17T11:58:03Z",
        "walk": "complete",
        "walk_records_read": None,
        "walk_records_total": None,
        "last_read": "2025-04-17T12:00:00Z",
        "last_incidents": 2,
        "last_failure": "",
        **changed,
    }


def _entry(*rows, instance="asm_main", **summary):
    return {
        "Type": 1,
        "Metadata": {"instance": instance, "brand": WIDGET.ASM_BRAND},
        "Contents": {"fetched": FETCHED, "omitted": 0, **summary},
        "EntryContext": {CONTEXT: list(rows)},
    }


def _markdown(*entries, max_rows=WIDGET.DEFAULT_MAX_ROWS):
    states = tuple(WIDGET.InstanceState.from_entry(entry) for entry in entries)
    return WIDGET.FetchStateWidget(states, max_rows).markdown()


def test_one_instance_shows_when_it_last_fetched_and_a_row_per_company_and_collection():
    markdown = _markdown(_entry(_row(), _row(collection="assets/updated", last_incidents=0)))
    assert markdown.startswith("## ASM fetch state\nlast fetch 2025-04-17 12:00 UTC.\n")
    assert "|Company|Collection|Readupto|Walk|Lastread|Incidents|Lastfailure|" in markdown.replace(" ", "")
    assert (
        "| Delta Corp (company-id-1) | issues/updated | 2025-04-17 11:58 UTC | complete | 2025-04-17 12:00 UTC | 2 |  |"
        in markdown
    )
    assert "asm_main" not in markdown
    assert "The last fetch failed" not in markdown


def test_failed_reads_come_first_then_walks_in_progress_then_the_rest_by_company():
    rows = [
        _row("company-id-3", company_name="Alpha"),
        _row("company-id-2", company_name="Tango", walk="in progress", walk_records_read=200, walk_records_total=250),
        _row("company-id-1", company_name="Zulu", last_failure="ASM fetch failed: HTTP 500: down"),
        _row("company-id-4", company_name="Bravo"),
    ]
    markdown = _markdown(_entry(*rows))
    order = [markdown.index(name) for name in ("Zulu", "Tango", "Alpha", "Bravo")]
    assert order == sorted(order)
    assert "| in progress, 200 of 250 |" in markdown
    assert "ASM fetch failed: HTTP 500: down" in markdown


def test_rows_past_the_limit_and_rows_the_instance_did_not_keep_are_counted_under_the_table():
    rows = [_row(f"company-id-{number}") for number in range(5)]
    markdown = _markdown(_entry(*rows, omitted=4), max_rows=3)
    assert markdown.count("issues/updated") == 3
    assert markdown.endswith("6 more row(s) are not shown; `!gibasm-get-fetch-state` lists the rows the instance keeps.")
    assert "more row(s)" not in _markdown(_entry(*rows), max_rows=5)


def test_a_fetch_that_failed_since_is_named_above_the_table_with_its_time_and_reason():
    reason = "Error: The fetch could not read the pre-processing rules (GET /preprocess/rules, HTTP 403)"
    markdown = _markdown(_entry(_row(), failed=FETCHED + 60, failure=reason))
    assert (
        "last fetch 2025-04-17 12:00 UTC.\n**The last fetch failed** at 2025-04-17 12:01 UTC: Error: The fetch could" in markdown
    )
    assert "The last fetch failed" not in _markdown(_entry(_row()))
    assert "The last fetch failed" not in _markdown(_entry(_row(), failed=FETCHED + 60, failure=""))


def test_several_instances_are_shown_each_under_its_name_and_one_without_a_state_with_its_own_message():
    waiting = {
        "Type": 1,
        "ModuleName": "asm_new",
        "HumanReadable": "This instance has kept no fetch state yet. The state appears after the first fetch.",
    }
    failed = {"Type": 4, "Metadata": {"instance": "asm_down"}, "Contents": "Failed to execute the command. Error: HTTP 403"}
    markdown = _markdown(_entry(_row()), waiting, failed)
    down, main, new = markdown.removeprefix("## ASM fetch state\n").split("\n\n")
    assert down == "**asm_down**: the fetch state could not be read: HTTP 403"
    assert main.startswith("**asm_main**: last fetch 2025-04-17 12:00 UTC.")
    assert new == "**asm_new**: This instance has kept no fetch state yet. The state appears after the first fetch."


def test_an_instance_whose_fetch_failed_before_it_kept_rows_shows_the_failure_unescaped_and_comes_first():
    reason = "ASM fetch failed: HTTP 401: Bad Credentials"
    stopped = {
        "Type": 1,
        "Metadata": {"instance": "asm_stopped"},
        "Contents": {"failed": FETCHED + 60, "failure": reason},
        "HumanReadable": f"**The last fetch failed** at 2025-04-17 12:01 UTC: {reason}",
    }
    with_failed_read = _entry(_row(last_failure="ASM fetch failed: HTTP 500: down"), instance="asm_read")
    markdown = _markdown(_entry(_row(), instance="asm_fine"), with_failed_read, stopped)
    sections = markdown.removeprefix("## ASM fetch state\n").split("\n\n")
    assert [section.split("**")[1] for section in sections] == ["asm_read", "asm_stopped", "asm_fine"]
    assert sections[1] == f"**asm_stopped**: **The last fetch failed** at 2025-04-17 12:01 UTC: {reason}"
    assert "\\" not in markdown


def test_an_entry_without_rows_or_a_message_and_a_summary_that_is_no_object_are_shown_as_they_can_be():
    assert _markdown({"Type": 1}) == f"## ASM fetch state\n{WIDGET.NO_ANSWER}"
    entry = {**_entry(_row()), "Contents": "not a summary"}
    assert _markdown(entry).startswith("## ASM fetch state\nlast fetch -.\n")
    plain_key = {"Type": 1, "Contents": {"fetched": FETCHED}, "EntryContext": {"GIBASM.FetchState": _row(), "Other": {"a": 1}}}
    assert "Delta Corp (company-id-1)" in _markdown(plain_key)


def test_a_row_shows_what_it_has_and_keeps_markup_out_of_the_table():
    row = WIDGET.TargetRow.from_context(
        {"company_id": "company-id-1", "collection": "issues/updated", "last_failure": "<html>502 | Bad *Gateway*</html>"}
    )
    assert row.cells() == {
        "Company": "company-id-1",
        "Collection": "issues/updated",
        "Read up to": "-",
        "Walk": "-",
        "Last read": "-",
        "Incidents": "-",
        "Last failure": "502 | Bad *Gateway*",
    }
    assert WIDGET.TargetRow.from_context({"company_name": "Delta Corp"}).company == "Delta Corp"
    assert WIDGET.TargetRow.from_context({}).company == "-"
    assert WIDGET.as_text("x" * 300) == "x" * 197 + "..."
    table = _markdown(_entry(_row(last_failure="<html>502 | Bad *Gateway*</html>")))
    assert "| 502 \\| Bad *Gateway* |" in table


@pytest.mark.parametrize(
    "value,shown",
    [
        (FETCHED, "2025-04-17 12:00 UTC"),
        ("2025-04-17T14:30:00+02:00", "2025-04-17 12:30 UTC"),
        ("2025-04-17T12:00:00", "2025-04-17 12:00 UTC"),
        ("soon", "soon"),
        (None, "-"),
        ("", "-"),
        (True, "-"),
    ],
)
def test_a_time_is_shown_to_the_minute_in_utc(value, shown):
    assert WIDGET.as_time(value) == shown


def test_the_arguments_name_the_instance_the_companies_and_the_most_rows():
    settings = WIDGET.WidgetSettings.from_args(
        {"instance": " asm_main ", "company_id": "company-id-1, ,company-id-2", "max_rows": "5"}
    )
    assert settings == WIDGET.WidgetSettings("asm_main", ("company-id-1", "company-id-2"), 5)
    assert WIDGET.WidgetSettings.from_args({"max_rows": " "}) == WIDGET.WidgetSettings()
    for unusable in ("0", "-1", "many", True, "2.5"):
        with pytest.raises(WIDGET.DemistoException, match="`max_rows` must be a whole number, 1 or greater"):
            WIDGET.WidgetSettings.from_args({"max_rows": unusable})


def test_the_reader_runs_the_command_on_the_named_instance_for_the_named_companies(mocker):
    execute = mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[_entry(_row()), "not an entry"])
    states = WIDGET.FetchStateReader().read(WIDGET.WidgetSettings("asm_main", ("company-id-1", "company-id-2")))
    execute.assert_called_once_with("gibasm-get-fetch-state", {"company_id": "company-id-1,company-id-2", "using": "asm_main"})
    assert [state.instance for state in states] == ["asm_main"]
    WIDGET.FetchStateReader().read(WIDGET.WidgetSettings())
    assert execute.call_args.args == ("gibasm-get-fetch-state", {})


def test_the_reader_says_when_no_instance_took_the_command(mocker):
    mocker.patch.object(WIDGET.demisto, "executeCommand", side_effect=ValueError("Command was not found"))
    with pytest.raises(WIDGET.DemistoException) as raised:
        WIDGET.FetchStateReader().read(WIDGET.WidgetSettings())
    assert str(raised.value) == (
        "The server did not run gibasm-get-fetch-state: Command was not found. Check that an enabled Group-IB Attack "
        "Surface Management instance exists."
    )
    mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=None)
    with pytest.raises(WIDGET.DemistoException, match="^gibasm-get-fetch-state returned nothing."):
        WIDGET.FetchStateReader().read(WIDGET.WidgetSettings())


def test_main_returns_the_widget_as_a_markdown_entry(mocker):
    mocker.patch.object(WIDGET.demisto, "args", return_value={"max_rows": "1"})
    mocker.patch.object(WIDGET.demisto, "executeCommand", return_value=[_entry(_row(), _row("company-id-2"))])
    results = mocker.patch.object(WIDGET.demisto, "results")
    WIDGET.main()
    entry = results.call_args.args[0]
    assert (entry["Type"], entry["ContentsFormat"]) == (WIDGET.EntryType.NOTE, WIDGET.EntryFormat.MARKDOWN)
    assert entry["Contents"] == entry["HumanReadable"]
    assert entry["Contents"].endswith("1 more row(s) are not shown; `!gibasm-get-fetch-state` lists the rows the instance keeps.")


def test_main_reports_a_failure_as_the_widget_s_own(mocker):
    mocker.patch.object(WIDGET.demisto, "args", return_value={"max_rows": "none"})
    debug = mocker.patch.object(WIDGET.demisto, "debug")
    failed = mocker.patch.object(WIDGET, "return_error")
    WIDGET.main()
    reason = "`max_rows` must be a whole number, 1 or greater; got 'none'."
    assert failed.call_args.args == (f"GIBASMFetchStateWidget failed: {reason}",)
    assert str(failed.call_args.kwargs["error"]) == reason
    assert debug.call_args.args[0].startswith("Traceback")


def test_the_script_yaml_declares_the_arguments_the_script_reads():
    import yaml
    from pathlib import Path

    declared = yaml.safe_load((Path(__file__).parent / "GIBASMFetchStateWidget.yml").read_text(encoding="utf-8"))
    assert [argument["name"] for argument in declared["args"]] == ["instance", "company_id", "max_rows"]
    assert (declared["commonfields"]["id"], declared["name"], declared["tags"]) == (
        "GIBASMFetchStateWidget",
        "GIBASMFetchStateWidget",
        ["widget"],
    )
    assert next(argument["defaultValue"] for argument in declared["args"] if argument["name"] == "max_rows") == str(
        WIDGET.DEFAULT_MAX_ROWS
    )
