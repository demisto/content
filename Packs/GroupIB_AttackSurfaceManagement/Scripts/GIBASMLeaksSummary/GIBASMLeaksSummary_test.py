import json

import pytest
from CommonServerPython import CommandResults

import GIBASMLeaksSummary as SUMMARY

NOT_APPLICABLE_TAIL = "this tab is filled for Leaked Credentials and Darkweb mentions issues only."
NO_CATEGORY = (
    "This issue carries no ASM category; "
    "the Leaks & Darkweb tab is filled for Leaked Credentials and Darkweb mentions issues only."
)
NO_POSTS = "**Darkweb mentions** - no post is recorded on this issue."
PASSWORD = "masked-at-source"
WITHHELD = "withheld by the instance's Leaked credential rows setting"
NOT_HERE = "not in this incident"
ROWS_NOT_HERE = "none in this incident (withheld by the Leaked credential rows setting, or not received)"
REST_NOT_HERE = "the rest not copied by the Maximum credential rows per record setting, or not received"


def _rendered(incident):
    """The Markdown of the section for `incident`."""
    return SUMMARY.LeaksSection.of(incident).markdown()


def _issue(category="Leaked Credentials", incident_type="GIB ASM Issue", **fields):
    custom = {"gibasmcategory": category, **fields}
    return {"id": "302", "type": incident_type, "CustomFields": custom}


def _record(domain="example.com", login="user1@example.com", password=PASSWORD, leak_name="leak-a", date="2025-04-16"):
    return {"domain": domain, "login": login, "password": password, "leak_name": leak_name, "date": date}


def _mention(datetime="2025-04-16T07:30:00Z", forum="forum.example", nickname="invented-nick", topic="Access for sale"):
    return {"datetime": datetime, "forum": forum, "nickname": nickname, "topic": topic, "message": "Selling access, DM me."}


def test_a_leaked_credential_issue_is_summarized_from_its_fields_without_its_passwords():
    issue = _issue(
        gibasmleaktype="Combolist, Stealer logs",
        gibasmleakcount=3,
        gibasmleakaccounts=["user1@example.com", "user2@example.com"],
        gibasmleakdomains=["example.com", "mail.example.com"],
        gibasmleakrecords=[
            _record(),
            _record(login="user2@example.com", domain="mail.example.com", leak_name="leak-b", date="2025-03-01"),
            _record(login="", password="", date="2025-04-02"),
        ],
    )
    assert _rendered(issue) == (
        "**Leaked Credentials** - Combolist, Stealer logs: 3 records\n"
        "- **Accounts (2):** user1@example.com, user2@example.com\n"
        "- **Domains (2):** example.com, mail.example.com\n"
        "- **Leaks (2):** leak-a, leak-b\n"
        "- **Dates:** 2025-03-01 to 2025-04-16\n"
        "- **Passwords:** present in 2 of 3 records (not shown here)"
    )
    assert PASSWORD not in _rendered(issue)


def test_the_accounts_and_domains_fall_back_to_the_grid_when_their_fields_are_empty():
    issue = _issue(gibasmleakrecords=[_record(), _record(login="user2@example.com", domain="example.net")])
    rendered = _rendered(issue)
    assert "- **Accounts (2):** user1@example.com, user2@example.com" in rendered
    assert "- **Domains (2):** example.com, example.net" in rendered


def test_the_record_count_falls_back_to_the_grid_and_says_when_the_grid_holds_fewer_rows():
    without_count = _issue(gibasmleakrecords=[_record(), _record(date="2025-04-16")])
    assert _rendered(without_count).startswith("**Leaked Credentials** - leak of an unknown type: 2 records\n")
    assert "- **Dates:** 2025-04-16\n" in _rendered(without_count)
    partial = _issue(gibasmleaktype="Combolist", gibasmleakcount=12, gibasmleakrecords=[_record(login="user@example.com")])
    assert _rendered(partial) == (
        f"**Leaked Credentials** - Combolist: 12 records, 1 of them in this incident ({REST_NOT_HERE})\n"
        "- **Accounts (1):** user@example.com\n"
        "- **Domains (1):** example.com\n"
        "- **Leaks (1):** leak-a (of the 1 record in this incident)\n"
        "- **Dates:** 2025-04-16 (of the 1 record in this incident)\n"
        "- **Passwords:** present in 1 of 1 record (not shown here)"
    )


def test_a_grid_cut_by_the_row_limit_names_every_account_and_scopes_what_it_reads_from_the_grid():
    """`Maximum credential rows per record` copies the first rows of a mass leak; a cut row looks like one never received.
    The accounts and domains fields cover every row; the leaks and dates only the rows in the grid."""
    issue = _issue(
        gibasmleaktype="Combolist",
        gibasmleakcount=3,
        gibasmleakaccounts=["user1@example.com", "user2@example.com", "user3@example.com"],
        gibasmleakdomains=["example.com", "example.net"],
        gibasmleakrecords=[_record(), _record(login="user2@example.com", leak_name="leak-b", date="2025-03-01")],
    )
    assert _rendered(issue) == (
        f"**Leaked Credentials** - Combolist: 3 records, 2 of them in this incident ({REST_NOT_HERE})\n"
        "- **Accounts (3):** user1@example.com, user2@example.com, user3@example.com\n"
        "- **Domains (2):** example.com, example.net\n"
        "- **Leaks (2):** leak-a, leak-b (of the 2 records in this incident)\n"
        "- **Dates:** 2025-03-01 to 2025-04-16 (of the 2 records in this incident)\n"
        "- **Passwords:** present in 2 of 2 records (not shown here)"
    )


def test_a_grid_that_holds_more_rows_than_the_count_says_how_many_it_holds():
    longer = _issue(gibasmleaktype="Combolist", gibasmleakcount=1, gibasmleakrecords=[_record(), _record(date="2025-03-01")])
    assert _rendered(longer) == (
        "**Leaked Credentials** - Combolist: 1 record, 2 rows in the Leaked Records grid\n"
        "- **Accounts (1):** user1@example.com\n"
        "- **Domains (1):** example.com\n"
        "- **Leaks (1):** leak-a\n"
        "- **Dates:** 2025-03-01 to 2025-04-16\n"
        "- **Passwords:** present in 2 of 2 records (not shown here)"
    )


def test_an_empty_grid_under_a_count_above_zero_says_its_rows_are_not_in_the_incident():
    """`omit` and rows that never reached the grid look alike, so neither is blamed."""
    without_rows = _issue(gibasmleaktype="Combolist", gibasmleakcount=12)
    assert _rendered(without_rows) == (
        f"**Leaked Credentials** - Combolist: 12 records, {ROWS_NOT_HERE}\n"
        f"- **Accounts:** {NOT_HERE}\n"
        f"- **Domains:** {NOT_HERE}\n"
        f"- **Passwords:** {NOT_HERE}"
    )
    assert WITHHELD not in _rendered(without_rows)
    named = _rendered(_issue(gibasmleakcount=2, gibasmleakaccounts=["user1@example.com"]))
    assert f"- **Accounts (1):** user1@example.com\n- **Domains:** {NOT_HERE}\n" in named


def test_the_placeholder_row_of_an_unfilled_grid_counts_as_neither_a_record_nor_a_post():
    """A grid field that was never filled can be stored as `[{}]`."""
    placeholder = _issue(gibasmleaktype="Combolist", gibasmleakcount=12, gibasmleakrecords=[{}])
    assert _rendered(placeholder) == (
        f"**Leaked Credentials** - Combolist: 12 records, {ROWS_NOT_HERE}\n"
        f"- **Accounts:** {NOT_HERE}\n"
        f"- **Domains:** {NOT_HERE}\n"
        f"- **Passwords:** {NOT_HERE}"
    )
    assert _rendered(_issue(category="Darkweb mentions", gibasmdarkwebmentions=[{}, {"forum": ""}])) == NO_POSTS


def test_an_empty_grid_without_a_count_above_zero_names_no_account():
    for issue in (_issue(gibasmleaktype="Combolist", gibasmleakcount=0), _issue(gibasmleaktype="Combolist")):
        assert _rendered(issue) == (
            "**Leaked Credentials** - Combolist: 0 records\n- **Accounts (0):** none\n- **Domains (0):** none"
        )


def test_a_redacted_grid_says_the_accounts_and_passwords_are_withheld():
    rows = [
        {"domain": "example.com", "leak_name": "leak-a", "date": "2025-04-16"},
        {"domain": "example.net", "leak_name": "leak-a", "date": "2025-04-16"},
    ]
    domains = ["example.com", "example.net"]
    issue = _issue(gibasmleaktype="Combolist", gibasmleakcount=2, gibasmleakdomains=domains, gibasmleakrecords=rows)
    assert _rendered(issue) == (
        "**Leaked Credentials** - Combolist: 2 records\n"
        f"- **Accounts:** {WITHHELD}\n"
        "- **Domains (2):** example.com, example.net\n"
        "- **Leaks (1):** leak-a\n"
        "- **Dates:** 2025-04-16\n"
        f"- **Passwords:** {WITHHELD}"
    )


def test_rows_that_carry_empty_logins_and_passwords_say_the_passwords_are_absent():
    issue = _issue(gibasmleakcount=1, gibasmleakrecords=[_record(login="", password="")])
    rendered = _rendered(issue)
    assert "- **Accounts (0):** none\n" in rendered
    assert rendered.endswith("- **Passwords:** absent from the 1 record")


def test_a_long_list_is_cut_at_ten_values():
    accounts = [f"user{index}@example.com" for index in range(12)]
    rendered = _rendered(_issue(gibasmleakcount=12, gibasmleakaccounts=accounts))
    assert f"- **Accounts (12):** {', '.join(accounts[:10])} +2 more" in rendered


def test_dates_that_are_not_iso_dates_are_listed_as_they_are():
    issue = _issue(gibasmleakrecords=[_record(date="16.04.2025"), _record(date="unknown")])
    assert "- **Dates:** 16.04.2025, unknown" in _rendered(issue)


@pytest.mark.parametrize(
    "value,expected",
    [(12, 12), (12.0, 12), ("7", 7), (" 3 ", 3), (True, None), ("many", None), ("", None), (None, None)],
)
def test_a_count_is_read_as_a_whole_number_or_not_at_all(value, expected):
    assert SUMMARY.IncidentFields.as_whole_number(value) == expected


def test_a_darkweb_mentions_issue_is_summarized_without_the_posts_text():
    issue = _issue(
        "Darkweb mentions",
        gibasmdarkwebmentions=[
            _mention(),
            _mention(datetime="2025-04-14T09:30:00Z", forum="forum-b", nickname="other", topic="Leak"),
            _mention(datetime="16.04.2025 07:30", forum="forum-b", nickname="", topic=""),
        ],
    )
    rendered = _rendered(issue)
    assert rendered == (
        "**Darkweb mentions** - 3 posts\n"
        "- **Newest post:** 2025-04-16T07:30:00Z (oldest 2025-04-14T09:30:00Z)\n"
        "- **Forums (2):** forum.example, forum-b\n"
        "- **Nicknames (2):** invented-nick, other\n"
        "- **Topics (2):** Access for sale, Leak"
    )
    assert "Selling access" not in rendered


def test_one_post_names_no_oldest_post_and_a_post_without_a_date_names_none():
    one = _issue("Darkweb mentions", gibasmdarkwebmentions=[_mention()])
    assert "- **Newest post:** 2025-04-16T07:30:00Z\n" in _rendered(one)
    undated = _issue("Darkweb mentions", gibasmdarkwebmentions=[_mention(datetime="")])
    assert "Newest post" not in _rendered(undated)
    assert "- **Forums (1):** forum.example" in _rendered(undated)


def test_a_darkweb_mentions_issue_without_posts_says_so():
    assert _rendered(_issue("darkweb MENTIONS")) == NO_POSTS


def test_third_party_text_of_a_darkweb_issue_renders_as_written_on_one_line():
    """Forums, nicknames, topics and post dates are text from darkweb posts."""
    topic = "Fresh access [support portal](https://phish.example/login)\n![x](https://tracker.example/p.png)"
    mentions = [
        _mention(datetime="2025-04-16T07:30:00Z <b>x</b>", forum="forum`s\\", nickname="**seller**", topic=topic),
        _mention(datetime="2025-04-14T09:30:00Z ~~y~~", forum="forum.example", nickname="_nick_", topic="Leak"),
    ]
    assert _rendered(_issue("Darkweb mentions", gibasmdarkwebmentions=mentions)) == (
        "**Darkweb mentions** - 2 posts\n"
        "- **Newest post:** 2025-04-16T07:30:00Z \\<b\\>x\\</b\\> (oldest 2025-04-14T09:30:00Z \\~\\~y\\~\\~)\n"
        "- **Forums (2):** forum\\`s\\\\, forum.example\n"
        "- **Nicknames (2):** \\*\\*seller\\*\\*, \\_nick\\_\n"
        "- **Topics (2):** Fresh access \\[support portal\\](https://phish.example/login) "
        "!\\[x\\](https://tracker.example/p.png), Leak"
    )


def test_third_party_text_of_a_leak_renders_as_written_on_one_line():
    """Leak types, leak names, logins and dates come from the leaks ASM found, and the category from ASM."""
    record = _record(login="**admin**@example.com", leak_name="[leak](https://phish.example)\nsecond line", date="x <i>")
    issue = _issue(gibasmleaktype="Combolist <img src=https://tracker.example/p.png>", gibasmleakrecords=[record])
    assert _rendered(issue) == (
        "**Leaked Credentials** - Combolist \\<img src=https://tracker.example/p.png\\>: 1 record\n"
        "- **Accounts (1):** \\*\\*admin\\*\\*@example.com\n"
        "- **Domains (1):** example.com\n"
        "- **Leaks (1):** \\[leak\\](https://phish.example) second line\n"
        "- **Dates:** x \\<i\\>\n"
        "- **Passwords:** present in 1 of 1 record (not shown here)"
    )
    dated = _issue(gibasmleakrecords=[_record(date="2025-04-16 *a*"), _record(date="2025-03-01 _b_")])
    assert "- **Dates:** 2025-03-01 \\_b\\_ to 2025-04-16 \\*a\\*\n" in _rendered(dated)
    assert _rendered(_issue("[Vulnerabilities](https://phish.example)")) == (
        f"**\\[Vulnerabilities\\](https://phish.example)** issues carry no leaked credentials or darkweb mentions; "
        f"{NOT_APPLICABLE_TAIL}"
    )


@pytest.mark.parametrize(
    "category", ["SSL/TLS Security", "Vulnerabilities", "Network Security", "DNS & Domains", "Email Security"]
)
def test_an_issue_of_another_category_gets_one_line_saying_the_tab_does_not_apply(category):
    rendered = _rendered(_issue(category, gibasmleakrecords=[_record()]))
    assert rendered == f"**{category}** issues carry no leaked credentials or darkweb mentions; {NOT_APPLICABLE_TAIL}"


def test_an_issue_without_a_category_gets_one_line_too():
    assert _rendered(_issue("")) == NO_CATEGORY
    assert _rendered({"type": "GIB ASM Issue"}) == NO_CATEGORY


def test_an_incident_of_another_type_gets_one_line_naming_the_type():
    rendered = _rendered(_issue(incident_type="GIB ASM Leak", gibasmleakrecords=[_record()]))
    assert rendered == (
        "GIBASMLeaksSummary renders the Leaks & Darkweb tab of GIB ASM Issue incidents; this incident is of type GIB ASM Leak."
    )


def test_an_incident_without_a_type_is_read_by_its_category():
    assert _rendered(_issue(incident_type="", gibasmleakcount=1)).startswith("**Leaked Credentials** - ")


@pytest.mark.parametrize(
    "fields",
    [
        {"gibasmleakrecords": "not a list", "gibasmleakaccounts": 7, "gibasmleakdomains": {"a": 1}, "gibasmleakcount": "many"},
        {"gibasmleakrecords": [1, "row", None], "gibasmleakaccounts": None},
        {"gibasmleakrecords": {"domain": "example.com"}, "gibasmleaktype": None},
    ],
    ids=["strings-and-numbers", "non-object-rows", "object-instead-of-list"],
)
def test_malformed_leak_fields_read_as_empty(fields):
    assert _rendered(_issue(**fields)) == (
        "**Leaked Credentials** - leak of an unknown type: 0 records\n- **Accounts (0):** none\n- **Domains (0):** none"
    )


def test_a_grid_handed_as_json_text_is_read_and_a_multi_select_handed_as_text_is_split():
    issue = _issue(
        gibasmleakrecords=json.dumps([_record(), _record(leak_name="leak-b")]),
        gibasmleakaccounts="user1@example.com, user2@example.com, , user1@example.com",
        gibasmleakdomains="example.com",
    )
    rendered = _rendered(issue)
    assert "- **Accounts (2):** user1@example.com, user2@example.com" in rendered
    assert "- **Leaks (2):** leak-a, leak-b" in rendered


@pytest.mark.parametrize(
    "value", ["{not json", ["row", 1], {"forum": "x"}, None], ids=["text", "non-object-rows", "object", "none"]
)
def test_malformed_mention_fields_read_as_no_posts(value):
    assert _rendered(_issue("Darkweb mentions", gibasmdarkwebmentions=value)) == NO_POSTS


def test_custom_fields_that_are_not_an_object_read_as_empty():
    assert _rendered({"type": "GIB ASM Issue", "CustomFields": "none"}) == NO_CATEGORY
    assert _rendered({}) == NO_CATEGORY


def test_main_returns_the_summary_as_a_readable_entry(mocker):
    mocker.patch.object(SUMMARY.demisto, "incident", return_value=_issue("SSL/TLS Security"))
    return_results = mocker.patch.object(SUMMARY, "return_results")
    SUMMARY.main()
    [result] = return_results.call_args.args
    assert isinstance(result, CommandResults)
    assert result.readable_output == (
        f"**SSL/TLS Security** issues carry no leaked credentials or darkweb mentions; {NOT_APPLICABLE_TAIL}"
    )
    assert result.outputs is None


def test_main_reads_an_incident_that_is_not_an_object_as_empty(mocker):
    mocker.patch.object(SUMMARY.demisto, "incident", return_value=None)
    return_results = mocker.patch.object(SUMMARY, "return_results")
    SUMMARY.main()
    assert return_results.call_args.args[0].readable_output == _rendered({})


def test_main_reports_a_failure_as_one_error_entry(mocker):
    mocker.patch.object(SUMMARY.demisto, "incident", side_effect=RuntimeError("no incident in this context"))
    return_results = mocker.patch.object(SUMMARY, "return_results")
    debug = mocker.patch.object(SUMMARY.demisto, "debug")
    return_error = mocker.patch.object(SUMMARY, "return_error")
    SUMMARY.main()
    return_error.assert_called_once()
    assert return_error.call_args.args == ("GIBASMLeaksSummary failed: no incident in this context",)
    assert str(return_error.call_args.kwargs["error"]) == "no incident in this context"
    assert debug.call_args.args[0].startswith("Traceback")
    return_results.assert_not_called()
