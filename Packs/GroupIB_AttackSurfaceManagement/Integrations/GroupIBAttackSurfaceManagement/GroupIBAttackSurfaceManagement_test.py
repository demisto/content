"""Unit tests for the Group-IB ASM integration. In `test_data/`, the `*_updated_example.json` fixtures are the Postman
examples, nested by company; the `*_updated_flat_example.json` ones carry the envelope the API answers with: a flat
`items` list, a cumulative `"N of M"` count and an integer cursor."""

import ast
import base64
import hashlib
import io
import json
import logging
import os
import re
from datetime import datetime, UTC

import pytest
import yaml
from ciaops.exception import NotFoundException
from urllib3 import HTTPResponse, disable_warnings as urllib3_disable_warnings
from urllib3.connectionpool import HTTPConnectionPool
from urllib3.exceptions import (
    InsecureRequestWarning,
    MaxRetryError,
    NewConnectionError,
    ProtocolError,
    ReadTimeoutError,
    ResponseError,
)

import GroupIBAttackSurfaceManagement as ASM

urllib3_disable_warnings(InsecureRequestWarning)

REALPATH = os.path.dirname(os.path.realpath(__file__))
PACK_ROOT = os.path.abspath(os.path.join(REALPATH, "..", ".."))
BASE_URL = "https://asm.group-ib.com"


def _options(**overrides):
    """Parse options whose portal links start at `BASE_URL`, with the given settings changed."""
    return ASM.ParseOptions(portal=ASM.PortalLink(base_url=BASE_URL), **overrides)


DEFAULT_OPTIONS = _options()
UNPACED = ASM.RequestLimits(request_delay=0.0)
BUILTIN_MAPPING_TARGETS = {"occurred", "severity", "name", "details", "owner"}
# Common Types fields the mapper fills, by display name; the pack defines none, and its layouts show them on Incident
# Info, except those of `COMMON_FIELDS_ON_THE_PACK_TAB`.
NATIVE_MAPPING_TARGETS = {
    "External Link",
    "External Category Name",
    "Sub Category",
    "Asset Name",
    "Domain Name",
    "Device External IPs",
    "ASN",
    "Registration Email",
    "Affected Hosts",
    "MITRE Technique ID",
    "MITRE Technique Name",
    "CVE ID",
    "Vulnerable Product",
    "Alert tags",
    "External Status",
    "External Severity",
    "External System ID",
}
# Fields that carry the instance's policy and the fetch's findings to the pre-processing script; no layout shows them.
POLICY_MAPPING_TARGETS = {
    "GIB ASM Close Reason",
    "GIB ASM Skip Unchanged Updates",
    "GIB ASM Source Unchanged",
    "GIB ASM Outside Filters",
}
# Fields no layout shows: the policy fields and the indicator script's input, which is empty without an indicator.
HIDDEN_MAPPING_TARGETS = POLICY_MAPPING_TARGETS | {"GIB ASM Indicator Data"}
# Keeps the record's title for search and widgets; no layout shows it, since layouts show the incident name.
NAME_MAPPING_TARGETS = {"GIB ASM Title"}
NOW = datetime(2025, 4, 17, 12, 0, tzinfo=UTC).timestamp()
SECONDS_IN_AN_HOUR = 3600


def load_fixture(name):
    with open(f"{REALPATH}/test_data/{name}", encoding="utf-8") as handle:
        return json.load(handle)


ISSUES_RESPONSE = load_fixture("issues_updated_example.json")
ISSUES_FLAT_RESPONSE = load_fixture("issues_updated_flat_example.json")
ASSETS_RESPONSE = load_fixture("assets_updated_example.json")
ASSETS_FLAT_RESPONSE = load_fixture("assets_updated_flat_example.json")
LEAKS_RESPONSE = load_fixture("leaks_updated_example.json")
LEAKS_FLAT_RESPONSE = load_fixture("leaks_updated_flat_example.json")
EVIDENCE_RESPONSE = load_fixture("issue_evidence_example.json")
EVIDENCE_BULK_RESPONSE = load_fixture("issue_evidence_bulk_example.json")
COMPANY_SCOPE_RESPONSE = load_fixture("company_assets_example.json")
COMPANIES_RESPONSE = load_fixture("companies_example.json")
COMPANY_LOGS_RESPONSE = load_fixture("company_logs_example.json")
USER_LOGS_RESPONSE = load_fixture("user_logs_example.json")
LAST_REPORT_RESPONSE = load_fixture("last_report_example.json")
DASHBOARD_RESPONSE = load_fixture("dashboard_scores_example.json")


@pytest.fixture(autouse=True)
def integration_context(mocker):
    """An empty integration context per test; CommonServerPython reads it versioned or plain, so both forms share one store."""
    store: dict = {}

    def replace(context, version=-1, sync=False):
        store.clear()
        store.update(context)

    mocker.patch.object(ASM.demisto, "getIntegrationContext", side_effect=lambda: dict(store))
    mocker.patch.object(ASM.demisto, "setIntegrationContext", side_effect=replace)
    mocker.patch.object(
        ASM.demisto, "getIntegrationContextVersioned", side_effect=lambda refresh=False: {"context": dict(store), "version": 1}
    )
    mocker.patch.object(ASM.demisto, "setIntegrationContextVersioned", side_effect=replace)
    return store


@pytest.fixture(autouse=True)
def server_api(mocker):
    """A server whose pre-processing rules read as an empty list, so a fetch finds no rule to check."""
    return mocker.patch.object(ASM.demisto, "internalHttpRequest", return_value={"statusCode": 200, "body": "[]"})


@pytest.fixture
def options():
    return _options()


@pytest.fixture
def client():
    return ASM.Client(
        base_url=BASE_URL,
        auth=("user@example.com", "API_KEY"),
        verify=True,
        proxy=False,
    )


@pytest.fixture
def tenancy_commands(client, options):
    return ASM.TenancyCommands(client, options, UNPACED)


@pytest.fixture
def provisioning_commands(client, options):
    return ASM.ProvisioningCommands(client, options, UNPACED)


@pytest.fixture
def issue_commands(client, options):
    return ASM.IssueCommands(client, options, UNPACED)


@pytest.fixture
def asset_commands(client, options):
    return ASM.AssetCommands(client, options, UNPACED)


@pytest.fixture
def leak_commands(client, options):
    return ASM.LeakCommands(client, options, UNPACED)


@pytest.fixture
def report_commands(client, options):
    return ASM.ReportCommands(client, options, UNPACED)


@pytest.fixture
def router(client, options):
    return ASM.CommandRouter(client, options, UNPACED)


class _Portion:
    """Stand-in for `ciaops.ASMParser` carrying only what the fetcher reads."""

    def __init__(self, raw_dict):
        self.raw_dict = raw_dict
        self.sequpdate = raw_dict.get("seqUpdate")
        self.count = raw_dict.get("count")


def _portions(*raw_dicts):
    """The pages of a walk, each handed over as given, unlike the SDK's generator, which stops at an empty or unreadable page."""
    return iter([_Portion(raw) for raw in raw_dicts])


def _send_pages(client, mocker, *pages):
    """Answer the real ciaops generator's requests with `pages`, one per request, without its pause."""
    mocker.patch("ciaops.generators.asm.time.sleep")
    return mocker.patch.object(client.poller, "send_request", side_effect=list(pages))


def _settings(**overrides):
    """Fetch settings with no delay between requests."""
    overrides.setdefault("limits", UNPACED)
    return ASM.FetchSettings(**overrides)


def _fetcher(fetcher_cls, client, **overrides):
    defaults = {
        "client": client,
        "last_run": {},
        "company_id": "company-id-1",
        "settings": _settings(),
        "options": DEFAULT_OPTIONS,
        "budget": ASM.FetchBudget(200),
        "now": NOW,
    }
    kwargs = {**defaults, **overrides}
    kwargs.setdefault(
        "seen_cache",
        ASM.SeenCache.load(
            kwargs["last_run"].get(fetcher_cls.parser.SEEN_CACHE_KEY),
            ASM.SeenCache.retention_seconds(kwargs["settings"].dedup_lookback_days),
            now=NOW,
        ),
    )
    return fetcher_cls(**kwargs)


def _feed_state(next_run, collection=ASM.Collection.ISSUES, company_id="company-id-1"):
    return next_run[ASM.LastRunKey.FEEDS][company_id][collection]


def _pending_walk(date_from, cursor, **extra):
    """A `lastRun` whose issues walk for company-id-1 did not finish last time."""
    walk = {"date_from": date_from, "full": False, "cursor": cursor, "high": None, "pages": 1, "total": None, **extra}
    return {ASM.LastRunKey.FEEDS: {"company-id-1": {ASM.Collection.ISSUES: {"walk": walk, "floor": "2025-01-01T00:00:00Z"}}}}


def _run_fetch_cycle(client, params):
    """One fetch as `main` wires it, from the `lastRun` XSOAR hands over, at `NOW`."""
    options = ASM.ParseOptions.from_params(params, BASE_URL)
    ASM.FetchCycle(client, ASM.FetchPlan.from_params(params), options, ASM.demisto.getLastRun() or {}, now=NOW).run()


def _cycle(client, params, last_run=None):
    """A fetch cycle at `NOW` for the instance `params` describes, with no delay between requests."""
    plan = ASM.FetchPlan.from_params({"rate_limit_delay": "0", **params})
    return ASM.FetchCycle(client, plan, DEFAULT_OPTIONS, {} if last_run is None else last_run, now=NOW)


def _run_fetch_incidents(client, mocker, params, generator=None):
    """Drive one fetch against mocked XSOAR state; return its two sinks."""
    params = {"rate_limit_delay": "0", **params}
    mocker.patch.object(
        client,
        "create_collection_generator",
        side_effect=generator or (lambda **_: _portions(ISSUES_RESPONSE)),
    )
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    _run_fetch_cycle(client, params)
    return set_last_run, emitted


TODAY = ASM.SeenCache.day_of(NOW)


def _fetched(parser, record, policy=None, options=DEFAULT_OPTIONS, extraction=None):
    """A record as a first-read fetch emits it: parsed, stamped, and marked neither unchanged nor outside the filters."""
    stamped = (policy or ASM.IncidentPolicy()).stamp(parser.COLLECTION, parser.parse(record, options))
    return {**(extraction or ASM.IndicatorSelection()).stamp(stamped), "source_unchanged": False, "outside_filters": False}


def _seen(company_id, *fetched_records, day=None):
    """A deduplication cache that has already seen these records, unchanged, in entries that keep no source head."""
    day = TODAY if day is None else day
    return {company_id: {record["id"]: f"{ASM.ContentHash.of(record)[:16]}:{day}" for record in fetched_records}}


def _baseline_entries(company_id, parser, *records, day=None):
    """The cache entries a fetch under the default settings writes for `records`: the record's content and source heads."""
    day = TODAY if day is None else day
    return {
        company_id: {
            record["id"]: f"{ASM.ContentHash.of(_fetched(parser, record))[:16]}:{ASM.SourceHash.of(parser, record)[:16]}:{day}"
            for record in records
        }
    }


def _issue_record():
    return ASM.FeedPage.flatten(ISSUES_RESPONSE["items"])[0]


def _leak_issue_record():
    return next(record for record in ISSUES_FLAT_RESPONSE["items"] if record["body"]["category"] == "Leaked Credentials")


def _asset_record(asset_type="domain"):
    return next(record for record in ASM.FeedPage.flatten(ASSETS_RESPONSE["items"]) if record["type"] == asset_type)


def _flat_asset_record(asset_type):
    return next(record for record in ASSETS_FLAT_RESPONSE["items"] if record["type"] == asset_type)


def _leak_record():
    return ASM.FeedPage.flatten(LEAKS_RESPONSE["items"])[0]


def _vulnerability_issue_record(cve):
    """A vulnerability issue in the shape the feed serves, naming `cve` in its additional info."""
    record = json.loads(json.dumps(ISSUES_FLAT_RESPONSE["items"][0]))
    record["body"].update({"category": "Vulnerabilities", "type": "CVE vulnerability"})
    record["additionInfo"] = {"Cve": cve, "Port": 443, "Score": 7.5, "Software": "nginx", "Version": "1.0"}
    return record


def _software_asset_record(vulnerabilities):
    """A software asset in the shape the feed serves, with `vulnerabilities` as its `softwareVulnerabilities` text."""
    address_keys = {"asn", "netname", "ports", "sharedHosting"}
    return {
        **{key: value for key, value in _flat_asset_record("ip").items() if key not in address_keys},
        "id": "software-id-001",
        "type": "software",
        "software": "Postfix",
        "version": "3.8",
        "softwareType": "Mail transfer",
        "softwarePort": 25,
        "softwareVulnerabilities": vulnerabilities,
        "location": "\u2014",
    }


def _all_indicators():
    """Every indicator type the instance can select, as the YAML default selects them."""
    return ASM.IndicatorSelection(frozenset(ASM.IndicatorType))


def test_flatten_issues_walks_company_then_status():
    records = ASM.FeedPage.flatten(ISSUES_RESPONSE["items"])
    assert [record["id"] for record in records] == ["issue-id-1", "issue-id-2"]
    assert {record["companyId"] for record in records} == {"company-id-1"}


def test_flatten_assets_walks_company_then_type_then_status():
    records = ASM.FeedPage.flatten(ASSETS_RESPONSE["items"])
    assert {record["type"] for record in records} == {"domain", "ssl", "software", "login_form"}
    assert all(record.get("companyId") for record in records)


def test_flatten_leaks_injects_company_identity_from_the_bucket_key():
    records = ASM.FeedPage.flatten(LEAKS_RESPONSE["items"])
    assert len(records) == 1
    # The documented leak alert carries no companyId of its own.
    assert records[0]["companyId"] == "company-id-1"
    assert records[0]["companyName"] == "Company A"


def test_flatten_reads_the_flat_envelope_the_api_answers_with():
    records = ASM.FeedPage.flatten(ISSUES_FLAT_RESPONSE["items"])
    assert [record["id"] for record in records] == ["issue-id-1", "issue-id-3", "issue-id-2"]


def test_flatten_accepts_an_already_flat_list():
    assert ASM.FeedPage.flatten([{"id": "a"}, {"id": "b"}]) == [{"id": "a"}, {"id": "b"}]


def test_flatten_reads_a_renamed_grouping_key():
    payload = {"company-1": {"count": 1, "records": [{"id": "x"}]}}
    assert ASM.FeedPage.flatten(payload) == [{"companyId": "company-1", "id": "x"}]


def test_a_grouping_envelope_nested_past_the_assets_depth_yields_no_record_and_no_recursion_error():
    """The assets nest by company, type and status; a deeper or circular body is not the feed's."""
    at_the_limit = {"company-1": {"type": {"status": {"extra": [{"id": "deep"}]}}}}
    assert ASM.FeedPage.flatten(at_the_limit) == [{"companyId": "company-1", "id": "deep"}]
    too_deep = {"company-1": {"type": {"status": {"extra": {"more": [{"id": "deeper"}]}}}}}
    assert ASM.FeedPage.flatten(too_deep) == []
    circular: dict = {}
    circular["self"] = circular
    assert ASM.FeedPage.flatten({"company-1": circular}) == []
    assert ASM.FeedPage.flatten([[[[[{"id": "x"}]]]]]) == []


def test_flatten_empty_payloads():
    assert ASM.FeedPage.flatten({}) == []
    assert ASM.FeedPage.flatten(None) == []
    assert ASM.FeedPage.flatten({"company-1": {"count": 0, "items": {}}}) == []


def test_company_logs_are_flattened_with_their_company():
    rows = ASM.ApiPayload.company_log_rows(COMPANY_LOGS_RESPONSE)
    assert rows == [
        {
            "companyId": "company-id-1",
            "companyName": "Company A",
            "action": "change status",
            "reason": "issue issue-id-1",
            "timestamp": "2025-04-02T10:00:00+00:00",
            "value": "under review",
        }
    ]
    assert ASM.ApiPayload.company_log_rows({"items": []}) == []


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Medium severity", "medium"),
        ("Critical severity", "critical"),
        ("Low Severity", "low"),
        ("crit", "crit"),
        ({"level": "High severity"}, "high"),
        (None, ""),
        ("", ""),
    ],
)
def test_severity_map_reads_the_bare_label(raw, expected):
    assert ASM.SeverityMap.label(raw) == expected


@pytest.mark.parametrize(
    "label,expected",
    [("crit", 4), ("critical", 4), ("high", 3), ("medium", 2), ("low", 1), ("unknown-token", 0)],
)
def test_default_severity_mapping(label, expected, options):
    assert options.severity(label) == expected


@pytest.mark.parametrize("placeholder", ["—", "-", "n/a", "N/A", "  —  ", "None", "No context", "no context", "No description"])
def test_clean_text_drops_placeholder_markers(placeholder):
    assert ASM.clean_text(placeholder) == ""


def test_clean_text_keeps_real_values():
    assert ASM.clean_text("  example.com ") == "example.com"
    assert ASM.clean_text(42) == "42"
    assert ASM.clean_text(None) == ""


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("2025-04-16T04:13:30+00:00", datetime(2025, 4, 16, 4, 13, 30, tzinfo=UTC)),
        ("2025-04-16T04:13:30Z", datetime(2025, 4, 16, 4, 13, 30, tzinfo=UTC)),
        ("2025-04-16T06:13:30+02:00", datetime(2025, 4, 16, 4, 13, 30, tzinfo=UTC)),
        ("2025-04-16", datetime(2025, 4, 16, tzinfo=UTC)),
        ("—", None),
        ("", None),
        (None, None),
        ("not a date", None),
        # A date at the edge of the calendar cannot be moved to UTC.
        ("9999-12-31T23:59:59-01:00", None),
    ],
)
def test_feed_date_parse(raw, expected):
    assert ASM.FeedDate.parse(raw) == expected


def test_feed_date_format_renders_utc_in_the_form_the_feed_takes():
    assert ASM.FeedDate.format(datetime(2025, 4, 16, 6, 13, 30, tzinfo=UTC)) == "2025-04-16T06:13:30Z"


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("2025-04-16", "2025-04-16"),
        ("2025-04-16T04:13:30+00:00", "2025-04-16T04:13:30Z"),
        ("2025-04-16T04:13:30Z", "2025-04-16T04:13:30Z"),
        ("2025-4-1", "2025-04-01"),
        ("", None),
        (None, None),
        # What an unset incident date field renders as.
        ("0001-01-01T00:00:00Z", None),
        ("0001-01-01", None),
    ],
)
def test_feed_date_normalize(raw, expected):
    """An incident field's ISO timestamp becomes the form the feeds accept."""
    assert ASM.FeedDate.normalize(raw) == expected


@pytest.mark.parametrize("junk", ["yesterday", "09-09-2026", "2026/09/09"])
def test_an_unreadable_date_is_refused(junk):
    """The feeds answer such a date with an HTTP 422 or 400 that names no field."""
    with pytest.raises(ASM.DemistoException, match="date_from"):
        ASM.FeedDate.normalize(junk, "date_from")


@pytest.mark.parametrize(
    "raw,expected", [("1712", 1712), (" 1712 ", 1712), ("", None), (1712, 1712), ("abc", "abc"), (None, None)]
)
def test_feed_page_normalizes_a_cursor(raw, expected):
    assert ASM.FeedPage.normalize_cursor(raw) == expected


@pytest.mark.parametrize(
    "raw,expected", [("40 of 125", 125), ("0 of 0", 0), (30, None), ("30", None), (None, None), ("x of y", None)]
)
def test_a_feed_page_reads_the_total_from_count(raw, expected):
    assert ASM.FeedPage.count_total(raw) == expected


@pytest.mark.parametrize(
    "raw,expected", [("40 of 125", (40, 125)), ("0 of 0", (0, 0)), (30, None), ("x of 5", None), (None, None)]
)
def test_a_feed_page_reads_how_far_the_walk_got_from_count(raw, expected):
    assert ASM.FeedPage.count_progress(raw) == expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("clean", False),
        ("Clean", False),
        ("false", False),
        ("FALSE", False),
        ("", False),
        ("\u2014", False),
        (" - ", False),
        ("n/a", False),
        ("High severity", True),
        (True, True),
        (False, False),
    ],
)
def test_asset_has_issues_reads_the_label(raw, expected):
    """An empty label and the API's no-value marks read as clean: they are no evidence of a finding."""
    assert ASM.AssetParser.has_issues(raw) is expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("clean", "clean"),
        ("Critical severity", "critical"),
        ("High severity", "high"),
        ("Medium severity", "medium"),
        (True, "has issues"),
        ("", "clean"),
        ("\u2014", "clean"),
    ],
)
def test_an_asset_health_label_names_the_level_of_its_worst_finding(raw, expected):
    assert ASM.AssetParser.health_label(raw) == expected


def test_render_mitre_handles_the_issue_mapping_shape():
    assert ASM.RecordParser.render_mitre({"T1046": "Network Service Scanning"}) == ["T1046 - Network Service Scanning"]


def test_render_mitre_handles_the_leak_list_shape():
    assert ASM.RecordParser.render_mitre([{"mitre_id": "T1078", "name": "Valid Accounts"}]) == ["T1078 - Valid Accounts"]


def test_render_ports_normalizes_every_shape():
    assert ASM.RecordParser.render_ports([80, 443]) == ["80", "443"]
    assert ASM.RecordParser.render_ports(443) == ["443"]
    assert ASM.RecordParser.render_ports("22, 25, 8888") == ["22", "25", "8888"]
    assert ASM.RecordParser.render_ports("—") == []
    assert ASM.RecordParser.render_ports(None) == []


def test_an_empty_port_list_does_not_hide_the_ports_of_the_range():
    """An address and a range describe the same facts under different keys; an empty `ports` list is no port."""
    assert ASM.AssetParser._network({"ports": [], "rangePorts": "80, 443"})["ports"] == ["80", "443"]
    assert ASM.AssetParser._network({"ports": [22], "rangePorts": "80, 443"})["ports"] == ["22"]
    assert ASM.AssetParser._network({})["ports"] == []


def test_a_403_is_explained_as_a_company_id_problem():
    forbidden = ASM.ConnectionException("HTTP 403: Something is wrong with your account.")
    text = ASM.ApiError.describe(forbidden)
    assert text.endswith(
        " On the ASM API a 403 usually means a company ID this account cannot see; check the company ID against "
        "`!gibasm-list-companies` before suspecting the key or the network."
    )
    assert ASM.ApiError.describe(ASM.ConnectionException("HTTP 500: boom")) == "HTTP 500: boom"


def test_a_403_to_a_request_that_names_no_company_keeps_the_sdk_text():
    """An account-level read names no company, so the SDK's text about keys and allowlists stands alone."""
    forbidden = ASM.ConnectionException("HTTP 403: Something is wrong with your account.")
    assert ASM.ApiError.describe(forbidden, names_a_company=False) == "HTTP 403: Something is wrong with your account."


def test_asset_health_label_is_remappable_like_any_severity():
    options = _options(severity_map=ASM.SeverityMap.parse("clean=unknown"))
    assert ASM.AssetParser.parse(_asset_record(), options)["severity_xsoar"] == ASM.IncidentSeverity.UNKNOWN


def test_severity_map_accepts_numeric_and_named_overrides():
    severity_map = ASM.SeverityMap.parse("medium=1, crit=high")
    assert severity_map.table["medium"] == 1
    assert severity_map.table["crit"] == ASM.IncidentSeverity.HIGH
    # Unlisted labels keep their defaults.
    assert severity_map.table["low"] == ASM.IncidentSeverity.LOW


@pytest.mark.parametrize("override", ["crit=high", "critical=high", "critical=3"])
def test_a_critical_override_reaches_a_critical_issue_under_either_spelling(override):
    """The record says `critical`; the issue filter says `crit`. An override of either applies to both."""
    record = dict(_issue_record(), body={**_issue_record()["body"], "status": "Critical severity"})
    parsed = ASM.IssueParser.parse(record, _options(severity_map=ASM.SeverityMap.parse(override)))
    assert parsed["severity_label"] == "critical"
    assert parsed["severity_xsoar"] == ASM.IncidentSeverity.HIGH
    assert ASM.SeverityMap.parse(override).table["crit"] == ASM.IncidentSeverity.HIGH


def test_severity_overrides_may_stand_one_per_line():
    severity_map = ASM.SeverityMap.parse("medium=low\nhigh=critical")
    assert (severity_map.severity("medium"), severity_map.severity("high")) == (ASM.IncidentSeverity.LOW, 4)


@pytest.mark.parametrize("bad", ["medium", "medium=nonsense", "=2", "medium=9", "medium=1.5", "high=2.7", "low=nan", "low=-0.5"])
def test_severity_map_rejects_unusable_overrides(bad):
    with pytest.raises(ASM.ConfigurationError):
        ASM.SeverityMap.parse(bad)


def test_an_override_may_name_only_a_severity_xsoar_has():
    """XSOAR has 0, 0.5, 1, 2, 3 and 4; `1.5` would reach the incident as a severity the server does not show."""
    with pytest.raises(ASM.ConfigurationError) as raised:
        ASM.SeverityMap.parse("medium=1.5")
    assert (
        str(raised.value)
        == "Invalid severity mapping entry 'medium=1.5': '1.5' is no XSOAR severity; use one of 0, 0.5, 1, 2, 3, 4."
    )
    assert ASM.SeverityMap.parse("medium=0.5").severity("medium") == ASM.IncidentSeverity.INFO
    assert ASM.SeverityMap.parse("medium=2.0").severity("medium") == 2
    assert isinstance(ASM.SeverityMap.parse("medium=2.0").severity("medium"), int)


def test_severity_override_reaches_the_parsed_record():
    options = _options(severity_map=ASM.SeverityMap.parse("medium=low"))
    parsed = ASM.IssueParser.parse(_issue_record(), options)
    assert parsed["severity_label"] == "medium"
    assert parsed["severity_xsoar"] == ASM.IncidentSeverity.LOW


def test_a_record_links_to_its_page_in_the_portal_by_its_company_and_its_id(options):
    """The portal opens an issue at `/issues?companyId=...&issueId=...`; a leak is an issue record with the same ID."""
    issue = ASM.IssueParser.parse(dict(_issue_record(), companyId="company-id-1", id="issue-id-1"), options)
    assert issue["portal_link"] == f"{BASE_URL}/issues?companyId=company-id-1&issueId=issue-id-1"
    leak = ASM.LeakParser.parse(dict(_leak_record(), companyId="company-id-1", id="leak-id-1"), options)
    assert leak["portal_link"] == f"{BASE_URL}/issues?companyId=company-id-1&issueId=leak-id-1"
    asset = ASM.AssetParser.parse(dict(_asset_record(), companyId="company-id-1", id="asset-id-1"), options)
    assert asset["portal_link"] == f"{BASE_URL}/assets?companyId=company-id-1&assetId=asset-id-1"


def test_a_portal_link_quotes_the_values_it_carries():
    link = ASM.PortalLink(base_url=BASE_URL).link(ASM.IssueParser.PORTAL, "issue 1&x", "company/1")
    assert link == f"{BASE_URL}/issues?companyId=company%2F1&issueId=issue%201%26x"


def test_a_portal_link_is_omitted_when_a_value_its_template_uses_is_missing():
    portal = ASM.PortalLink(base_url=BASE_URL)
    assert portal.link(ASM.IssueParser.PORTAL, "issue-id-1", "") == ""
    assert portal.link(ASM.IssueParser.PORTAL, "", "company-id-1") == ""
    assert ASM.PortalLink(base_url=BASE_URL, template="{base}/{section}/{id}").link(ASM.IssueParser.PORTAL, "issue-id-1", "") == (
        f"{BASE_URL}/issues/issue-id-1"
    )


def test_the_portal_follows_the_instance_url_unless_a_portal_url_is_set():
    assert ASM.ParseOptions.from_params({}, "https://asm.example.com").portal.base_url == "https://asm.example.com"
    assert (
        ASM.ParseOptions.from_params({"portal_url": "https://portal.example.com/"}, "https://asm.example.com").portal.base_url
        == "https://portal.example.com"
    )


@pytest.mark.parametrize(
    "portal_url", ["https://asm.example.com/api/v1", "https://asm.example.com/api/v1/", "https://asm.example.com/api"]
)
def test_a_portal_url_typed_with_the_api_path_loses_it_as_the_instance_url_does(portal_url):
    """The documentation writes the URL with `/api/v1`; a link under it opens no page in the portal."""
    portal = ASM.PortalLink.from_params({"portal_url": portal_url}, BASE_URL)
    assert portal.base_url == "https://asm.example.com"
    assert portal.link(ASM.IssueParser.PORTAL, "issue-1", "company-1") == (
        "https://asm.example.com/issues?companyId=company-1&issueId=issue-1"
    )


def test_portal_link_follows_the_configured_template():
    options = ASM.ParseOptions(
        portal=ASM.PortalLink(base_url="https://portal.example.com", template="{base}/#/company/issues?id={id}")
    )
    parsed = ASM.IssueParser.parse(_issue_record(), options)
    assert parsed["portal_link"] == "https://portal.example.com/#/company/issues?id=issue-id-1"


def test_portal_link_is_omitted_when_the_template_is_empty():
    parsed = ASM.IssueParser.parse(_issue_record(), ASM.ParseOptions(portal=ASM.PortalLink(base_url=BASE_URL, template="")))
    assert parsed["portal_link"] == ""


def test_portal_link_degrades_on_an_invalid_template():
    options = ASM.ParseOptions(portal=ASM.PortalLink(base_url=BASE_URL, template="{base}/{nonexistent}"))
    assert ASM.IssueParser.parse(_issue_record(), options)["portal_link"] == ""


def test_raw_evidence_can_be_withheld():
    parsed = ASM.IssueParser.parse(_issue_record(), _options(include_evidence=False))
    assert parsed["evidence"] == ""
    # The structured fields stay filled.
    assert parsed["category"] == "Network Security"


# The shape the feed serves first, then the documented alert shape, with the row count each states.
LEAK_SHAPES = pytest.mark.parametrize("record,count", [(_leak_issue_record(), 2), (_leak_record(), 427)], ids=["issue", "alert"])


@pytest.mark.parametrize(
    "mode,expected_keys",
    [
        (ASM.LeakRecordsMode.FULL, {"domain", "leak_name", "date", "login", "password"}),
        (ASM.LeakRecordsMode.REDACTED, {"domain", "leak_name", "date"}),
    ],
)
@LEAK_SHAPES
def test_leak_record_disclosure_modes(mode, expected_keys, record, count):
    options = _options(disclosure=ASM.LeakDisclosure(mode))
    parsed = ASM.LeakParser.parse(record, options)
    assert set(parsed["leaks"][0]) == expected_keys


@LEAK_SHAPES
def test_leak_records_can_be_omitted(record, count):
    options = _options(disclosure=ASM.LeakDisclosure(ASM.LeakRecordsMode.OMIT))
    parsed = ASM.LeakParser.parse(record, options)
    assert parsed["leaks"] == []
    # The count stays, so the incident still states the scale of the exposure.
    assert parsed["count"] == count


@pytest.mark.parametrize("parser,record", [(ASM.IssueParser, _leak_issue_record()), (ASM.LeakParser, _leak_issue_record())])
def test_the_raw_evidence_is_the_whole_record_under_the_disclosure_mode(parser, record):
    redacted = parser.parse(record, _options(disclosure=ASM.LeakDisclosure(ASM.LeakRecordsMode.REDACTED)))
    assert "user1@example.com" not in redacted["evidence"]
    assert record["body"]["leaks"][0]["domain"] in redacted["evidence"]
    omitted = parser.parse(record, _options(disclosure=ASM.LeakDisclosure(ASM.LeakRecordsMode.OMIT)))
    assert json.loads(omitted["evidence"])["body"]["leaks"] == []
    full = json.loads(parser.parse(record, _options(disclosure=ASM.LeakDisclosure(ASM.LeakRecordsMode.FULL)))["evidence"])
    assert full == record


def test_the_raw_evidence_cuts_a_long_text_and_says_so(options):
    """A darkweb post can run to hundreds of kilobytes."""
    post = "x" * (ASM.RecordParser.EVIDENCE_TEXT_LIMIT + 10)
    record = dict(_issue_record(), body={**_issue_record()["body"], "mentions": [{"message": post}]})
    evidence = json.loads(ASM.IssueParser.parse(record, options)["evidence"])
    message = evidence["body"]["mentions"][0]["message"]
    limit = ASM.RecordParser.EVIDENCE_TEXT_LIMIT
    assert message == "x" * limit + f" [cut at {limit} of {limit + 10} characters]"


@pytest.mark.parametrize("owner,kept", [("Jane Example", "[masked]"), ("\u2014", "\u2014")], ids=["registrant", "placeholder"])
def test_the_raw_evidence_masks_the_registrant_of_a_look_alike_domain(owner, kept, options):
    record = dict(_flat_asset_record("typosq"), typosqOwner=owner)
    evidence = json.loads(ASM.AssetParser.parse(record, options)["evidence"])
    assert evidence["typosqOwner"] == kept
    assert {key: value for key, value in evidence.items() if key != "typosqOwner"} == {
        key: value for key, value in record.items() if key != "typosqOwner"
    }
    assert record["typosqOwner"] == owner


def test_name_template_renders_from_the_parsed_record():
    parsed = ASM.IssueParser.parse(_issue_record(), _options())
    rendered = ASM.NameTemplate("{severity_label} | {category} | {asset}").render(parsed, fallback="fallback")
    assert rendered == "medium | Network Security | 203.0.113.10"


def test_name_template_falls_back_when_unusable():
    assert ASM.NameTemplate("{nonexistent}").render({"id": "1"}, fallback="fallback") == "fallback"
    assert ASM.NameTemplate("{missing} - {gone}").render({}, fallback="fallback") == "fallback"


@pytest.mark.parametrize(
    "template,values,expected",
    [
        (
            ASM.IssueParser.NAME_TEMPLATE,
            {"headline": "Open port", "asset": "203.0.113.10", "short_id": "a1b2c3d4"},
            "Open port - 203.0.113.10 [a1b2c3d4]",
        ),
        (
            ASM.IssueParser.NAME_TEMPLATE,
            {"headline": "CVE vulnerability - CVE-2099-1001", "asset": None, "short_id": "a1b2c3d4"},
            "CVE vulnerability - CVE-2099-1001 [a1b2c3d4]",
        ),
        (
            ASM.IssueParser.NAME_TEMPLATE,
            {"headline": "", "asset": "203.0.113.10", "short_id": "a1b2c3d4"},
            "203.0.113.10 [a1b2c3d4]",
        ),
        (
            ASM.IssueParser.NAME_TEMPLATE,
            {"headline": "Open port", "asset": "203.0.113.10", "short_id": ""},
            "Open port - 203.0.113.10 []",
        ),
        (
            "{type} - {asset}:{port_text}",
            {"type": "Open port", "asset": "203.0.113.10", "port_text": "443, 2053"},
            "Open port - 203.0.113.10:443, 2053",
        ),
        (
            "{type} - {asset}:{port_text}",
            {"type": "Open port", "asset": "203.0.113.10", "port_text": ""},
            "Open port - 203.0.113.10",
        ),
        (
            ASM.AssetParser.NAME_TEMPLATE,
            {
                "asset_category": "Software asset",
                "asset_label": "198.51.100.12",
                "vulnerable_product": "nginx",
                "typosquat_root_domain": "",
                "short_id": "1a2b3c4d",
            },
            "Software asset: 198.51.100.12 - nginx [1a2b3c4d]",
        ),
        (
            ASM.AssetParser.NAME_TEMPLATE,
            {"asset_category": "", "asset_label": "example.com", "short_id": "1a2b3c4d"},
            "example.com [1a2b3c4d]",
        ),
        (
            ASM.AssetParser.NAME_TEMPLATE,
            {"asset_category": "Domain asset", "asset_label": "", "short_id": "1a2b3c4d"},
            "Domain asset [1a2b3c4d]",
        ),
        (
            ASM.AssetParser.NAME_TEMPLATE,
            {"asset_category": "Software asset", "asset_label": "", "vulnerable_product": "nginx 1.0", "short_id": "1a2b3c4d"},
            "Software asset - nginx 1.0 [1a2b3c4d]",
        ),
        (
            ASM.LeakParser.NAME_TEMPLATE,
            {"leak_type": "", "asset": "example.com", "count_text": "", "leak_date": "", "short_id": "7b8c9d0e"},
            "Leaked credentials: example.com [7b8c9d0e]",
        ),
        (
            ASM.LeakParser.NAME_TEMPLATE,
            {"leak_type": "combo list", "asset": "", "count_text": "", "leak_date": "2026-07-17", "short_id": "7b8c9d0e"},
            "Leaked credentials: combo list - 2026-07-17 [7b8c9d0e]",
        ),
        (
            "{severity_label} | {category} | {asset} ({company_name})",
            {"severity_label": "high", "category": "", "asset": "a", "company_name": "C"},
            "high | a (C)",
        ),
    ],
    ids=[
        "issue",
        "issue-no-asset-before-the-id",
        "issue-asset-only",
        "issue-no-id-keeps-the-brackets",
        "issue-ports-after-a-colon",
        "issue-no-port-takes-the-colon",
        "asset-no-root-domain-before-the-id",
        "asset-no-category",
        "asset-no-label",
        "asset-product-only",
        "leak-type-count-and-date-missing",
        "leak-no-asset-no-count",
        "operator",
    ],
)
def test_a_name_joins_only_the_fields_the_record_carries(template, values, expected):
    """An empty field drops the joiner beside it, so no `Open port -  - 203.0.113.10`; brackets and parentheses stay."""
    assert ASM.NameTemplate(template).render(values, fallback="fallback") == expected


def test_every_built_in_name_ends_with_the_first_eight_characters_of_the_record_id(options):
    record = _vulnerability_issue_record("CVE-2099-1101")
    first = ASM.IssueParser.parse(dict(record, id="a1b2c3d4e5f60718293a4b5c6d7e8f90"), options)
    rescored = dict(record, id="b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7", additionInfo={**record["additionInfo"], "Score": 3.7})
    second = ASM.IssueParser.parse(rescored, options)
    assert (first["short_id"], second["short_id"]) == ("a1b2c3d4", "b2c3d4e5")
    assert first["title"] == "CVE vulnerability - CVE-2099-1101 on port 443 - 203.0.113.10 [a1b2c3d4]"
    assert second["title"] == "CVE vulnerability - CVE-2099-1101 on port 443 - 203.0.113.10 [b2c3d4e5]"
    assert first["title"].removesuffix(" [a1b2c3d4]") == second["title"].removesuffix(" [b2c3d4e5]")
    for parser, item in (
        (ASM.IssueParser, _issue_record()),
        (ASM.AssetParser, _flat_asset_record("ip")),
        (ASM.LeakParser, _leak_record()),
    ):
        parsed = parser.parse(item, options)
        assert parsed["short_id"] == parsed["id"][: ASM.RecordParser.SHORT_ID_LENGTH], parser.COLLECTION
        assert parsed["title"].endswith(f" [{parsed['short_id']}]"), parser.COLLECTION
    assert ASM.RecordParser.SHORT_ID_LENGTH == 8


def test_the_short_id_is_the_id_as_the_api_spells_it_whole_when_shorter_and_empty_without_one(options):
    """The fetch skips a record without an ID, so no incident is named `[]`; a parse of one still has every key."""
    assert ASM.RecordParser.short_id("ABCDEF0123456789ABCDEF0123456789") == "ABCDEF01"
    assert ASM.RecordParser.short_id("issue-1") == "issue-1"
    assert ASM.RecordParser.short_id("") == ""
    record = {key: value for key, value in _issue_record().items() if key != "id"}
    parsed = ASM.IssueParser.parse(record, options)
    assert (parsed["id"], parsed["short_id"]) == ("", "")
    assert parsed["title"] == "Found HTTP response header: Server - 203.0.113.10 []"


def test_the_short_id_is_derived_and_a_template_may_name_it():
    """It renders the hashed `id`, so it moves no content hash; the connection test accepts a template that uses it."""
    assert "short_id" in ASM.ContentHash.EXCLUDED_FIELDS
    for parser in ASM.PARSERS:
        assert "short_id" in ASM.NameTemplate.placeholders(parser.NAME_TEMPLATE), parser.COLLECTION
        assert parser.sample()["short_id"] == "record-i"
        ASM.NameTemplate("{asset} [{short_id}]").check(parser.NAME_DISPLAY, parser.sample())


def test_the_built_in_issue_name_of_a_record_without_a_cve_is_the_reason_sentence_and_the_asset(options):
    """The category stays out of the name: it repeats the type and costs width in an incident list."""
    parsed = ASM.IssueParser.parse(_issue_record(), options)
    assert parsed["cve_label"] == ""
    assert parsed["category"] == "Network Security"
    assert parsed["headline"] == "Found HTTP response header: Server"
    assert parsed["title"] == "Found HTTP response header: Server - 203.0.113.10 [issue-id]"
    assert "Network Security" not in parsed["title"]
    assert " -  - " not in parsed["title"]


@pytest.mark.parametrize(
    "reason,expected",
    [
        ("Server uses old protocol: TLS1.1 on port 8443!", "Server uses old protocol: TLS1.1 on port 8443"),
        ("Server supports weak ciphers on port 2053!", "Server supports weak ciphers on port 2053"),
        ("Found HTTP response header: Server. This information can be used by hackers.", "Found HTTP response header: Server"),
        ("Open port 22 on 203.0.113.10.", "Open port 22 on 203.0.113.10"),
        ("Is port 22 meant to be open? It answers on 203.0.113.10.", "Is port 22 meant to be open?"),
        ("  Server\tuses\n old   protocol on port 443. ", "Server uses old protocol on port 443"),
        ("There is missing header: Referrer-Policy. " * 3, "There is missing header: Referrer-Policy"),
        (
            "The certificate chain served on port 443 is incomplete and omits the intermediate certificate of the issuer",
            "The certificate chain served on port 443 is incomplete and omits the intermediate certifi…",
        ),
    ],
    ids=["protocol-and-port", "port", "two-sentences", "dots-inside", "question", "whitespace", "repeated", "long"],
)
def test_the_headline_of_an_issue_is_the_first_sentence_of_its_reason(reason, expected, options):
    """Two issues of one check on one host and port differ only in the reason: `TLS1.1` beside `TLS1.0`."""
    record = dict(_issue_record(), body=dict(_issue_record()["body"], reason=reason))
    parsed = ASM.IssueParser.parse(record, options)
    assert parsed["headline"] == expected
    assert len(parsed["headline"]) <= ASM.IssueParser.NAME_HEADLINE_LIMIT
    assert parsed["title"] == f"{expected} - 203.0.113.10 [issue-id]"


def test_the_headline_of_an_issue_falls_back_to_its_descriptions_and_then_to_its_type(options):
    record = _issue_record()
    body = {key: value for key, value in record["body"].items() if key != "reason"}
    parsed = ASM.IssueParser.parse(dict(record, body=body), options)
    assert parsed["headline"] == "Headers Excessive Information was detected in service response"
    body = {key: value for key, value in body.items() if key != "descriptions"}
    parsed = ASM.IssueParser.parse(dict(record, body=body), options)
    assert parsed["headline"] == "Insecure Network Headers"
    assert parsed["title"] == "Insecure Network Headers - 203.0.113.10 [issue-id]"
    body = {key: value for key, value in body.items() if key != "type"}
    parsed = ASM.IssueParser.parse(dict(record, body=body), options)
    assert parsed["headline"] == ""
    assert parsed["title"] == "203.0.113.10 [issue-id]"
    assert ASM.IssueParser.headline("", "", "", "") == ""


@pytest.mark.parametrize(
    "issue_type,port_text,expected",
    [
        ("CVE vulnerability", "80", "CVE vulnerability - CVE-2099-1101 on port 80"),
        ("CVE vulnerability", "80, 443", "CVE vulnerability - CVE-2099-1101 on ports 80, 443"),
        ("CVE vulnerability", "", "CVE vulnerability - CVE-2099-1101"),
        ("", "80", "CVE-2099-1101 on port 80"),
        ("", "", "CVE-2099-1101"),
    ],
    ids=["one-port", "several-ports", "no-port", "no-type", "neither"],
)
def test_the_headline_of_a_vulnerability_issue_is_its_type_its_cves_and_its_port_whatever_the_reason_says(
    issue_type, port_text, expected
):
    reason = "Found CVE-2099-1101 on port 8080!"
    assert ASM.IssueParser.headline(issue_type, "CVE-2099-1101", port_text, reason) == expected


def test_the_built_in_issue_name_names_the_cve_and_the_port_of_a_vulnerability_issue(options):
    """Vulnerability issues on one host differ by CVE, and one CVE on two services by the port."""
    record = _vulnerability_issue_record("CVE-2099-1101")
    parsed = ASM.IssueParser.parse(record, options)
    assert parsed["headline"] == "CVE vulnerability - CVE-2099-1101 on port 443"
    assert parsed["title"] == "CVE vulnerability - CVE-2099-1101 on port 443 - 203.0.113.10 [issue-id]"
    several = ASM.IssueParser.parse(dict(record, additionInfo={**record["additionInfo"], "Port": [443, 80]}), options)
    assert several["title"] == "CVE vulnerability - CVE-2099-1101 on ports 80, 443 - 203.0.113.10 [issue-id]"
    unported = ASM.IssueParser.parse(dict(record, additionInfo={"Cve": "CVE-2099-1101"}), options)
    assert unported["headline"] == "CVE vulnerability - CVE-2099-1101"
    assert unported["title"] == "CVE vulnerability - CVE-2099-1101 - 203.0.113.10 [issue-id]"


def test_the_port_text_of_an_issue_lists_its_ports_in_numeric_order(options):
    """For a template such as `{type} - {asset}:{port_text}`; the `:` goes with an empty port, as any joiner does."""
    assert ASM.IssueParser.port_text(["8880", "443", "2053", "443"]) == "443, 2053, 8880"
    assert ASM.IssueParser.port_text(["443", "n/a"]) == "443, n/a"
    assert ASM.IssueParser.port_text([]) == ""
    record = _issue_record()
    assert ASM.IssueParser.parse(record, options)["port_text"] == "80, 443"
    template = ASM.NameTemplate("{type} - {asset}:{port_text}")
    assert (
        template.render(ASM.IssueParser.parse(record, options), fallback="f") == "Insecure Network Headers - 203.0.113.10:80, 443"
    )
    unported = dict(record, additionInfo={})
    parsed = ASM.IssueParser.parse(unported, options)
    assert (parsed["ports"], parsed["port_text"]) == ([], "")
    assert template.render(parsed, fallback="f") == "Insecure Network Headers - 203.0.113.10"


def test_the_built_in_issue_name_spells_out_three_cves_and_counts_the_rest(options):
    """`cve_id` keeps every ID; the name stays readable in an incident list."""
    cves = "cve-2099-1005, CVE-2099-1001, CVE-2099-1003, CVE-2099-1002, CVE-2099-1004"
    parsed = ASM.IssueParser.parse(_vulnerability_issue_record(cves), options)
    assert parsed["cve_label"] == "CVE-2099-1001, CVE-2099-1002, CVE-2099-1003 +2"
    assert parsed["cve_id"] == "CVE-2099-1001, CVE-2099-1002, CVE-2099-1003, CVE-2099-1004, CVE-2099-1005"
    assert parsed["title"] == (
        "CVE vulnerability - CVE-2099-1001, CVE-2099-1002, CVE-2099-1003 +2 on port 443 - 203.0.113.10 [issue-id]"
    )
    three = ASM.IssueParser.parse(_vulnerability_issue_record("CVE-2099-1003, CVE-2099-1001, CVE-2099-1002"), options)
    assert three["cve_label"] == "CVE-2099-1001, CVE-2099-1002, CVE-2099-1003"
    assert ASM.RecordParser.cve_label([]) == ""


@pytest.mark.parametrize(
    "record,expected",
    [
        (lambda: _asset_record("domain"), "Domain asset: smtp.example-anon1.test [domain-i]"),
        (lambda: _flat_asset_record("ip"), "IP address asset: 203.0.113.25 [ip-id-00]"),
        (lambda: _software_asset_record("—"), "Software asset: 203.0.113.25 - Postfix 3.8 [software]"),
        (lambda: _flat_asset_record("typosq"), "Look-alike domain: example-anon1.example - example-anon1.test [typosq-i]"),
        (lambda: _asset_record("ssl"), "SSL certificate asset: cloud.example-anon1.test - ssl-hash-001 [ssl-id-0]"),
        (lambda: dict(_asset_record("ssl"), common=None), "SSL certificate asset: ssl-hash-001 [ssl-id-0]"),
        (lambda: dict(_asset_record("ssl"), common="ssl-hash-001"), "SSL certificate asset: ssl-hash-001 [ssl-id-0]"),
    ],
    ids=["domain", "ip", "software", "typosq", "ssl", "ssl-without-common-name", "ssl-named-by-its-common-name"],
)
def test_the_built_in_asset_name_shows_what_tells_assets_of_the_type_apart(record, expected, options):
    """A product on an address, the root domain a look-alike imitates, and a certificate by its common name before its hash."""
    assert ASM.AssetParser.parse(record(), options)["title"] == expected


def test_the_asset_label_of_a_certificate_puts_its_common_name_before_its_value():
    assert ASM.AssetParser.asset_label("ssl-hash-001", "www.example.com") == "www.example.com - ssl-hash-001"
    assert ASM.AssetParser.asset_label("ssl-hash-001", "") == "ssl-hash-001"
    assert ASM.AssetParser.asset_label("www.example.com", "www.example.com") == "www.example.com"


def test_the_built_in_leak_name_tells_leaks_of_one_type_on_one_domain_apart(options):
    """The account count and the day of the leak differ where the type and the domain do not."""
    parsed = ASM.LeakParser.parse(_leak_issue_record(), options)
    assert (parsed["count_text"], parsed["leak_date"]) == ("2 accounts", "2025-04-15")
    assert parsed["title"] == (
        "Leaked credentials: Combolist, Stealer logs cloud - example.com - 2 accounts - 2025-04-15 [issue-id]"
    )
    alert = ASM.LeakParser.parse(_leak_record(), options)
    assert alert["title"] == "Leaked credentials: TG Bot (Stealer logs) - smtp.example.net - 427 accounts - 2023-06-03 [hash-pla]"


def test_the_leak_date_is_the_utc_day_of_the_scanner_first_seen_date_or_of_the_record(options):
    """The scanner's first observation dates the leak itself."""
    record = _leak_issue_record()
    assert ASM.LeakParser.parse(record, options)["leak_date"] == "2025-04-15"
    without_scanner_date = dict(record, body={key: value for key, value in record["body"].items() if key != "firstSeen"})
    parsed = ASM.LeakParser.parse(without_scanner_date, options)
    assert (parsed["scanner_first_seen"], parsed["first_seen"]) == (None, "2025-04-16T02:30:11+00:00")
    assert parsed["leak_date"] == "2025-04-16"
    undated = {key: value for key, value in without_scanner_date.items() if key not in ("firstSeen", "lastSeen")}
    parsed = ASM.LeakParser.parse(undated, options)
    assert parsed["leak_date"] == ""
    assert parsed["title"] == "Leaked credentials: Combolist, Stealer logs cloud - example.com - 2 accounts [issue-id]"
    offset = dict(record, body=dict(record["body"], firstSeen="2025-04-15T23:30:00-03:00"))
    assert ASM.LeakParser.parse(offset, options)["leak_date"] == "2025-04-16"
    assert ASM.FeedDate.calendar_day("not a date") == ""


def test_the_count_text_of_a_leak_counts_its_rows_in_the_singular_and_the_plural(options):
    assert ASM.LeakParser.count_text(1) == "1 account"
    assert ASM.LeakParser.count_text(427) == "427 accounts"
    assert ASM.LeakParser.count_text(0) == "0 accounts"
    assert ASM.LeakParser.count_text(None) == ""
    record = _leak_issue_record()
    one = dict(record, body=dict(record["body"], leaksCount=1))
    assert ASM.LeakParser.parse(one, options)["title"].endswith(" - 1 account - 2025-04-15 [issue-id]")
    # The count states the scale of the exposure under every disclosure mode, `omit` included.
    omitted = ASM.LeakParser.parse(record, _options(disclosure=ASM.LeakDisclosure(ASM.LeakRecordsMode.OMIT)))
    assert omitted["leaks"] == []
    assert omitted["count_text"] == "2 accounts"
    uncounted = dict(record, body={key: value for key, value in record["body"].items() if key not in ("leaks", "leaksCount")})
    parsed = ASM.LeakParser.parse(uncounted, options)
    assert parsed["count"] is None
    assert parsed["count_text"] == ""
    assert parsed["title"] == "Leaked credentials: Combolist, Stealer logs cloud - example.com - 2025-04-15 [issue-id]"


@pytest.mark.parametrize(
    "value,expected",
    [
        ("Stealer logs cloud, Combolist", "Combolist, Stealer logs cloud"),
        ("Combolist, Stealer logs cloud", "Combolist, Stealer logs cloud"),
        (["Stealer logs cloud", "Combolist"], "Combolist, Stealer logs cloud"),
        ("TG Bot (Stealer logs)", "TG Bot (Stealer logs)"),
        ("Combolist, Combolist, , Stealer logs cloud", "Combolist, Stealer logs cloud"),
        ("—", ""),
        (None, ""),
    ],
    ids=["unsorted", "sorted", "list", "one", "duplicates-and-blanks", "placeholder", "none"],
)
def test_the_leak_types_of_a_record_are_one_value_whatever_order_asm_lists_them_in(value, expected):
    """One name, one label and one widget sector for `Combolist, Stealer logs cloud` and `Stealer logs cloud, Combolist`."""
    assert ASM.RecordParser.leak_types(value) == expected


@pytest.mark.parametrize("parser", [ASM.IssueParser, ASM.LeakParser])
def test_both_collections_sort_the_leak_types_of_a_leaked_credential_record(parser, options):
    assert parser.parse(_leak_issue_record(), options)["leak_type"] == "Combolist, Stealer logs cloud"


def test_the_keys_the_built_in_names_read_are_derived_and_left_out_of_the_content_hash():
    """They render fields already hashed, so a record hashes the same with or without them."""
    derived = {"headline", "cve_label", "port_text", "asset_label", "count_text", "leak_date", "short_id"}
    assert derived <= ASM.ContentHash.EXCLUDED_FIELDS
    for parser in ASM.PARSERS:
        assert derived & set(ASM.NameTemplate.placeholders(parser.NAME_TEMPLATE)), parser.COLLECTION
    for incident_type, parsed in _parsed_by_incident_type().items():
        emitted = derived & set(parsed)
        assert emitted, incident_type
        without_them = {key: value for key, value in parsed.items() if key not in emitted}
        assert ASM.ContentHash.of(without_them) == ASM.ContentHash.of(parsed)


@pytest.mark.parametrize("parser", ASM.PARSERS, ids=lambda parser: parser.COLLECTION)
def test_the_built_in_name_template_names_only_fields_the_collection_carries(parser):
    ASM.NameTemplate(parser.NAME_TEMPLATE).check(parser.NAME_DISPLAY, parser.sample())


def test_a_name_template_keeps_every_literal_that_says_more_than_a_joiner():
    assert ASM.NameTemplate("{a} and {b}").render({"a": "x", "b": ""}, fallback="f") == "x and"
    assert ASM.NameTemplate("{{a}} {a}").render({"a": "x"}, fallback="f") == "{a} x"
    assert ASM.NameTemplate("{a!r}: {b:>3}").render({"a": "x", "b": "y"}, fallback="f") == "'x':   y"


def test_issue_parser_on_the_collection_shape(options):
    parsed = ASM.IssueParser.parse(_issue_record(), options)

    assert parsed["id"] == "issue-id-1"
    assert parsed["status"] == "Detected"
    assert parsed["severity_label"] == "medium"
    assert parsed["severity_xsoar"] == 2
    assert parsed["category"] == "Network Security"
    assert parsed["ports"] == ["80", "443"]
    assert parsed["addition_info"] == {"Port": [80, 443]}
    assert "T1046 - Network Service Scanning" in parsed["mitre"]
    assert parsed["ioc_ips"] == ["203.0.113.10"]
    assert parsed["ioc_domains"] == ["example.com"]
    assert parsed["gibType"] == ASM.Collection.ISSUES
    # The outer pair are the lifecycle dates; the body pair are scanner dates.
    assert parsed["first_seen"] == "2023-12-05T23:38:32+00:00"
    assert parsed["scanner_first_seen"] == "2022-04-19T00:00:00+00:00"
    # An issue is detected, and its incident dated, when its lifecycle began.
    assert parsed["detected"] == parsed["occurred"] == "2023-12-05T23:38:32+00:00"
    # No credential rows on a network finding.
    assert parsed["count"] is None
    assert parsed["leaks"] == []
    assert parsed["mentions"] == []


@pytest.mark.parametrize("first_seen", ["-", "\u2014", None], ids=["hyphen", "em-dash", "absent"])
@pytest.mark.parametrize("parser", [ASM.IssueParser, ASM.LeakParser])
def test_a_record_without_its_own_first_seen_date_is_never_dated_by_the_scanner_s(parser, first_seen, options):
    """`body.firstSeen` is the scanner's first observation, years earlier on a re-detected CVE."""
    record = json.loads(json.dumps(_leak_issue_record()))
    record["body"]["firstSeen"] = "2021-11-18T00:00:00+00:00"
    if first_seen is None:
        record.pop("firstSeen")
    else:
        record["firstSeen"] = first_seen
    parsed = parser.parse(record, options)
    assert parsed["first_seen"] is None
    assert parsed["scanner_first_seen"] == "2021-11-18T00:00:00+00:00"
    assert parsed["occurred"] == record["lastSeen"]
    if parser is ASM.IssueParser:
        assert parsed["detected"] == record["lastSeen"]


def test_the_issue_flags_are_unknown_unless_the_request_filtered_on_them(options):
    """A record carries none of the four flags; a request that filtered on one knows it of every record."""
    unknown = ASM.IssueParser.parse(_issue_record(), options)
    assert [unknown[key] for key in ASM.FetchFilters.ISSUE_FLAGS] == [None, None, None, None]
    flagged = ASM.IssueParser.parse(_issue_record(), _options(request_flags=frozenset({"manual_review", "cloud_issue"})))
    assert (flagged["manual_review"], flagged["active_scan"], flagged["cloud_issue"]) == (True, None, True)


def test_an_issue_on_a_cloud_asset_is_a_cloud_issue(options):
    record = dict(_issue_record(), body={**_issue_record()["body"], "cloudInfo": {"provider": "example-cloud"}})
    parsed = ASM.IssueParser.parse(record, options)
    assert parsed["cloud_issue"] is True
    assert parsed["cloud_info"] == {"provider": "example-cloud"}


def test_a_vulnerability_issue_carries_the_score_asm_gives_the_finding(options):
    details = {"Cve": "CVE-2099-1001", "Port": 443, "Score": 9.8, "Software": "nginx", "Version": "1.0"}
    parsed = ASM.IssueParser.parse(dict(_issue_record(), additionInfo=details), options)
    assert parsed["score"] == 9.8
    assert parsed["addition_info"] == details
    assert ASM.IssueParser.parse(_issue_record(), options)["score"] is None


def test_a_vulnerability_issue_lists_its_details_known_ones_first_under_their_labels(options):
    """The details are text rows for the grid; `addition_info` stays in context as the API sends it."""
    info = {"Version": "1.0", "Exploits Count": 3, "Software": "nginx", "Port": 443, "Score": 9.8, "Cve": "CVE-2099-0001"}
    parsed = ASM.IssueParser.parse(dict(_issue_record(), additionInfo=info), options)
    assert parsed["details"] == [
        {"name": "CVE", "value": "CVE-2099-0001"},
        {"name": "ASM score", "value": "9.8"},
        {"name": "Software", "value": "nginx"},
        {"name": "Version", "value": "1.0"},
        {"name": "Port", "value": "443"},
        {"name": "Known exploits", "value": "3"},
    ]
    assert parsed["addition_info"] == info


@pytest.mark.parametrize(
    "info,rows",
    [
        ({"Port": [80, 443]}, [("Port", "80, 443")]),
        ({"Port": [22, "8080"]}, [("Port", "22, 8080")]),
        (
            {
                "Common": "*.example.com",
                "CountSSLHosts": 4,
                "Issuer": "Example CA",
                "NotAfter": "2026-01-01",
                "NotBefore": "2025-01-01",
            },
            [
                ("Common name", "*.example.com"),
                ("Issuer", "Example CA"),
                ("Valid from", "2025-01-01"),
                ("Valid until", "2026-01-01"),
                ("Hosts with this certificate", "4"),
            ],
        ),
        ({"Count": 12, "Leak Name": "Example leak"}, [("Leak", "Example leak"), ("Records", "12")]),
        ({"Value": "3600"}, [("Value", "3600")]),
        ({"Domain": "mail.example.com"}, [("Domain", "mail.example.com")]),
        (
            {"Cve": "CVE-2099-0001", "Port": 443, "Score": 7.5, "Software": "nginx", "Version": "1.0"},
            [("CVE", "CVE-2099-0001"), ("ASM score", "7.5"), ("Software", "nginx"), ("Version", "1.0"), ("Port", "443")],
        ),
        (
            {"Cve": "CVE-2099-0001", "Exploits Count": 3, "Port": 443, "Score": 9.8, "Software": "nginx", "Version": "1.0"},
            [
                ("CVE", "CVE-2099-0001"),
                ("ASM score", "9.8"),
                ("Software", "nginx"),
                ("Version", "1.0"),
                ("Port", "443"),
                ("Known exploits", "3"),
            ],
        ),
        ({}, []),
    ],
    ids=[
        "port-list",
        "port-mixed",
        "certificate",
        "massive-leak",
        "dns-value",
        "domain",
        "vulnerability",
        "vulnerability-with-exploits",
        "empty",
    ],
)
def test_finding_details_render_every_key_set_the_api_serves(info, rows):
    assert ASM.FindingDetails.rows(info) == [{"name": name, "value": value} for name, value in rows]


def test_a_finding_detail_the_pack_has_no_label_for_keeps_its_name_and_follows_the_known_ones():
    info = {"Zeta": "z", "Port": 443, "Alpha": {"Proto": "tcp", "Open": True}, "Flag": False}
    assert ASM.FindingDetails.rows(info) == [
        {"name": "Port", "value": "443"},
        {"name": "Zeta", "value": "z"},
        {"name": "Alpha", "value": "Proto: tcp; Open: yes"},
        {"name": "Flag", "value": "no"},
    ]


@pytest.mark.parametrize("empty", [None, "", "  ", "\u2014", [], {}, ["\u2014", None], {"Proto": None}])
def test_a_finding_detail_without_a_value_is_left_out(empty):
    assert ASM.FindingDetails.rows({"Value": empty, "Port": 443}) == [{"name": "Port", "value": "443"}]


@pytest.mark.parametrize("served", ["none", "n/a", "\u2013", "null", "No context"])
def test_a_finding_detail_that_reads_like_a_placeholder_elsewhere_is_shown_as_served(served):
    """A detail drops only the em dash and the hyphen."""
    assert ASM.FindingDetails.rows({"Value": served}) == [{"name": "Value", "value": served}]


@pytest.mark.parametrize("info", [None, [], "Port: 443", 7])
def test_finding_details_of_anything_but_an_object_are_empty(info):
    assert ASM.FindingDetails.rows(info) == []


def test_a_darkweb_mention_issue_lists_its_posts(options):
    """A new post on the same issue changes the record, so deduplication lets it through."""
    post = {"datetime": "2025-04-16T00:00:00+00:00", "forum": "forum-a", "id": 1, "message": "m" * 5000, "nickname": "nick"}
    record = dict(_issue_record(), body={**_issue_record()["body"], "mentions": [post]})
    parsed = ASM.IssueParser.parse(record, options)
    [row] = parsed["mentions"]
    message = row.pop("message")
    assert row == {"datetime": "2025-04-16T00:00:00Z", "forum": "forum-a", "nickname": "nick", "topic": ""}
    assert message.startswith("mmm")
    assert message.endswith("\u2026")
    assert len(message) <= ASM.MentionExcerpt.LENGTH
    another = dict(record, body={**record["body"], "mentions": [post, dict(post, forum="forum-b")]})
    assert ASM.ContentHash.of(parsed) != ASM.ContentHash.of(ASM.IssueParser.parse(another, options))


@pytest.mark.parametrize(
    "served,shown",
    [
        ("2025-04-16T10:30:00+03:00", "2025-04-16T07:30:00Z"),
        ("2025-04-16 07:30:00", "2025-04-16T07:30:00Z"),
        ("16.04.2025 07:30", "16.04.2025 07:30"),
        ("\u2014", ""),
        (None, ""),
    ],
    ids=["offset", "no-offset", "not-iso", "placeholder", "absent"],
)
def test_a_mention_is_dated_in_utc_when_its_date_reads_as_one(served, shown, options):
    record = dict(_issue_record(), body={**_issue_record()["body"], "mentions": [{"datetime": served, "message": "post"}]})
    assert ASM.IssueParser.parse(record, options)["mentions"][0]["datetime"] == shown


def test_a_mention_row_shows_the_post_around_the_asset_of_its_issue(options):
    """The issue names its asset in `body.asset`; the excerpt is the part of the post that names it."""
    filler = " ".join(f"word{index}" for index in range(100))
    post = {"datetime": "2025-04-16T00:00:00+00:00", "message": f"{filler} dump of 203.0.113.10 users {filler}"}
    record = dict(_issue_record(), body={**_issue_record()["body"], "mentions": [post]})
    message = ASM.IssueParser.parse(record, options)["mentions"][0]["message"]
    assert "dump of 203.0.113.10 users" in message
    assert message.startswith("\u2026")
    assert message.endswith("\u2026")


def _words(prefix, count):
    return " ".join(f"{prefix}{index}" for index in range(count))


def test_a_short_mention_is_the_whole_post_on_one_line():
    assert ASM.MentionExcerpt.of("Selling\n\taccess   to  example.com\r\n today", "example.com").text == (
        "Selling access to example.com today"
    )


def test_a_mention_excerpt_centers_on_the_first_mention_of_the_asset_whatever_its_case_and_cuts_between_words():
    post = f"{_words('before', 100)} admin panel of EXAMPLE.com for sale, ask about example.com {_words('after', 100)}"
    text = ASM.MentionExcerpt.of(post, "example.com").text
    assert len(text) <= ASM.MentionExcerpt.LENGTH
    assert text.startswith("\u2026")
    assert text.endswith("\u2026")
    assert "admin panel of EXAMPLE.com for sale" in text
    assert set(text.strip("\u2026").split(" ")) <= set(post.split(" "))
    lead, _, trail = text.partition("EXAMPLE.com")
    assert abs(len(lead) - len(trail)) < 20


def test_a_mention_excerpt_takes_the_opening_when_the_post_does_not_name_the_asset():
    post = _words("word", 200)
    text = ASM.MentionExcerpt.of(post, "example.com").text
    assert text.startswith("word0 word1 ")
    assert text.endswith("\u2026")
    assert len(text) <= ASM.MentionExcerpt.LENGTH
    assert set(text.rstrip("\u2026").split(" ")) <= set(post.split(" "))
    assert ASM.MentionExcerpt.of(post, "").text == text


@pytest.mark.parametrize("named_at", ["opening", "end"])
def test_a_mention_excerpt_marks_only_the_end_it_cut(named_at):
    term = "example.com"
    post = f"{term} named first {_words('word', 200)}" if named_at == "opening" else f"{_words('word', 200)} and {term}"
    text = ASM.MentionExcerpt.of(post, term).text
    assert term in text
    assert text.startswith("\u2026") is (named_at == "end")
    assert text.endswith("\u2026") is (named_at == "opening")


def test_a_mention_excerpt_of_one_long_token_is_cut_inside_it():
    text = ASM.MentionExcerpt.of("x" * 5000, "example.com").text
    assert text.endswith("\u2026")
    assert set(text[:-1]) == {"x"}
    assert len(text) <= ASM.MentionExcerpt.LENGTH


def test_a_mention_excerpt_cut_at_both_ends_keeps_to_its_length():
    text = ASM.MentionExcerpt.of("a " * 150 + "example.com" + " b" * 150, "example.com").text
    assert (text[0], text[-1]) == ("\u2026", "\u2026")
    assert len(text) <= ASM.MentionExcerpt.LENGTH


def test_a_mention_that_names_the_asset_at_the_end_of_a_long_post_still_fills_the_line():
    text = ASM.MentionExcerpt.of(f"{_words('word', 200)} and example.com", "example.com").text
    assert text.startswith("\u2026")
    assert text.endswith("and example.com")
    assert len(text) > ASM.MentionExcerpt.LENGTH - 10


_DUMP = ",".join(f"user{index}@mail.example:hash{index}" for index in range(40))


@pytest.mark.parametrize(
    "post",
    [
        f"{_words('intro', 50)} {_DUMP},admin@example.com {_words('outro', 50)}",
        f"{_words('intro', 50)} admin@example.com,{_DUMP} {_words('outro', 50)}",
    ],
    ids=["run-before-the-asset", "run-after-the-asset"],
)
def test_a_mention_excerpt_keeps_an_asset_that_sits_in_a_run_without_spaces(post):
    """A quoted dump runs for hundreds of characters without a space; a cut then falls inside it, never across the asset."""
    text = ASM.MentionExcerpt.of(post, "example.com").text
    assert "admin@example.com" in text
    assert len(text) <= ASM.MentionExcerpt.LENGTH


def test_a_mention_of_exactly_the_excerpt_length_is_shown_whole():
    post = ("x" * 9 + " ") * 29 + "x" * 10
    assert len(post) == ASM.MentionExcerpt.LENGTH
    assert ASM.MentionExcerpt.of(post, "example.com").text == post


@pytest.mark.parametrize("message", [None, "", "\u2014", "   "])
def test_a_mention_without_a_message_has_an_empty_excerpt(message):
    assert ASM.MentionExcerpt.of(message, "example.com").text == ""


def test_issue_parser_keeps_the_attribution_graph(options):
    """A row is the node and its type; `degree` is opaque."""
    parsed = ASM.IssueParser.parse(_issue_record(), options)
    assert parsed["graph_path"] == [{"name": "example.com", "type": "Domain"}, {"name": "203.0.113.10", "type": "IP"}]


def test_issue_parser_carries_the_credential_rows_of_a_leaked_credentials_issue(options):
    """The feed serves credential leaks as ordinary issues with the rows inside `body`."""
    parsed = ASM.IssueParser.parse(_leak_issue_record(), options)
    assert parsed["category"] == "Leaked Credentials"
    assert parsed["leak_type"] == "Combolist, Stealer logs cloud"
    assert parsed["leak_name"] == "Combolist"
    assert parsed["count"] == 2
    assert [row["login"] for row in parsed["leaks"]] == ["user1@example.com", "user2"]
    assert parsed["leak_logins"] == ["user1@example.com", "user2"]
    assert parsed["leak_domains"] == ["smtp.example.net", "portal.example.com"]
    assert parsed["asset_discovered"] == "manual"
    assert parsed["asset_status"] == "confirmed"


def test_asset_parser_on_the_collection_shape(options):
    parsed = ASM.AssetParser.parse(_asset_record(), options)
    assert parsed["asset"] == "smtp.example-anon1.test"
    assert parsed["has_issues"] is False
    # The health label stands in for a severity assets do not have.
    assert parsed["severity_label"] == ASM.AssetHealth.CLEAN
    assert parsed["severity_xsoar"] == ASM.IncidentSeverity.INFO
    assert parsed["has_issues_label"] == "clean"
    assert parsed["score"] == 79
    assert parsed["registrar"] == "Example Registrar"
    assert parsed["gibType"] == ASM.Collection.ASSETS


def test_asset_parser_reads_em_dash_dates_as_null(options):
    """Null, not "": an empty string in a date field makes XSOAR drop the whole fetch."""
    assert ASM.AssetParser.parse(_asset_record("ssl"), options)["last_seen"] is None


def test_asset_parser_reads_the_address_attributes(options):
    parsed = ASM.AssetParser.parse(_flat_asset_record("ip"), options)
    assert parsed["asn"] == "AS64496"
    assert parsed["netname"] == "EXAMPLE-NET"
    assert parsed["location"] == "United States of America"
    assert parsed["ports"] == ["22", "25", "443"]
    assert parsed["shared_hosting"] is False
    assert parsed["is_cloud"] is False
    # An asset incident is dated by the detection date.
    assert parsed["occurred"] == "2025-02-05T01:51:51+00:00"


def test_asset_parser_folds_a_range_into_the_address_fields(options):
    parsed = ASM.AssetParser.parse(_flat_asset_record("ip_range"), options)
    assert parsed["asn"] == "AS64497"
    assert parsed["netname"] == "EXAMPLE-RANGE"
    assert parsed["location"] == "United States of America, Example City"
    assert parsed["ports"] == ["22", "53"]
    assert parsed["ioc_ips"] == ["198.51.100.0/24"]


def test_an_asset_with_findings_takes_the_severity_of_the_worst_one(options):
    """The range in the fixture is labeled `High severity`."""
    parsed = ASM.AssetParser.parse(_flat_asset_record("ip_range"), options)
    assert (parsed["has_issues"], parsed["severity_label"], parsed["severity_xsoar"]) == (True, "high", ASM.IncidentSeverity.HIGH)
    remapped = ASM.AssetParser.parse(_flat_asset_record("ip_range"), _options(severity_map=ASM.SeverityMap.parse("high=low")))
    assert remapped["severity_xsoar"] == ASM.IncidentSeverity.LOW


def test_asset_parser_reads_the_look_alike_domain_attributes(options):
    parsed = ASM.AssetParser.parse(_flat_asset_record("typosq"), options)
    assert parsed["type"] == "typosq"
    assert parsed["typosquat_root_domain"] == "example-anon1.test"
    assert parsed["typosquat_http_status"] == 302
    assert parsed["typosquat_redirect"] == "example.org"
    assert parsed["typosquat_mx"] == ""
    # The fixture's registrant is the placeholder, which says there is none.
    assert parsed["typosquat_owner"] == ""
    assert parsed["score"] is None
    assert parsed["title"] == "Look-alike domain: example-anon1.example - example-anon1.test [typosq-i]"


def _look_alike_with(**fields):
    """The fixture's look-alike domain, parked unless `fields` say otherwise: no answer, no redirect, no mail, no threat."""
    parked = {"typosqDomainStatus": 0, "typosqRedirect": "\u2014", "typosqMX": "\u2014", "typosqThreats": "\u2014"}
    return {**_flat_asset_record("typosq"), **parked, **fields}


# A look-alike domain is active when ASM attributes a threat to it, it has a mail exchanger, or it answers HTTP 2xx or 3xx.
LOOK_ALIKE_STATES = {
    "parked": {},
    "not-found": {"typosqDomainStatus": 404},
    "server-error": {"typosqDomainStatus": 502},
    "answers": {"typosqDomainStatus": 200},
    "redirects": {"typosqDomainStatus": 302, "typosqRedirect": "example.org"},
    "mail": {"typosqMX": "mx.example.net"},
    "threat": {"typosqThreats": "Phishing"},
}
ACTIVE_LOOK_ALIKE_STATES = frozenset({"answers", "redirects", "mail", "threat"})


def _look_alike_severities(params):
    """The severity each look-alike state takes, and an inventory domain's, under the instance parameters `params`."""
    options = ASM.ParseOptions.from_params(params, BASE_URL)
    severities = {
        state: ASM.AssetParser.parse(_look_alike_with(**fields), options)["severity_xsoar"]
        for state, fields in LOOK_ALIKE_STATES.items()
    }
    return severities, ASM.AssetParser.parse(_flat_asset_record("domain"), options)["severity_xsoar"]


@pytest.mark.parametrize("setting", [None, "As other assets"], ids=["absent", "as-other-assets"])
@pytest.mark.parametrize(
    "asset_severity,override,expected",
    [
        ("by findings", "", ASM.IncidentSeverity.INFO),
        ("by findings", "clean=low", ASM.IncidentSeverity.LOW),
        ("by findings", "clean=4, has issues=high", ASM.IncidentSeverity.CRITICAL),
        ("informational", "clean=high", ASM.IncidentSeverity.INFO),
        ("low", "", ASM.IncidentSeverity.LOW),
        ("medium", "", ASM.IncidentSeverity.MEDIUM),
        ("high", "clean=low", ASM.IncidentSeverity.HIGH),
    ],
)
def test_by_default_a_look_alike_domain_takes_the_severity_the_asset_settings_give_every_asset(
    setting, asset_severity, override, expected
):
    """By default a look-alike domain's severity is its health, the override or the pin; nothing the domain shows raises it."""
    params = {"asset_incident_severity": asset_severity, "severity_mapping": override, "lookalike_severity": setting}
    severities, inventory = _look_alike_severities(params)
    assert severities == dict.fromkeys(LOOK_ALIKE_STATES, expected)
    assert inventory == expected
    with_finding = ASM.AssetParser.parse(
        _look_alike_with(hasIssues="High severity"), ASM.ParseOptions.from_params(params, BASE_URL)
    )
    assert with_finding["severity_xsoar"] == (
        ASM.IncidentSeverity.HIGH if asset_severity == "by findings" else ASM.SeverityMap.NAMES[asset_severity]
    )


@pytest.mark.parametrize(
    "level,severity",
    [
        ("Informational", ASM.IncidentSeverity.INFO),
        ("Low", ASM.IncidentSeverity.LOW),
        ("Medium", ASM.IncidentSeverity.MEDIUM),
        ("High", ASM.IncidentSeverity.HIGH),
        ("Critical", ASM.IncidentSeverity.CRITICAL),
    ],
)
def test_a_fixed_look_alike_severity_applies_to_every_look_alike_domain_and_to_no_other_asset(level, severity):
    params = {"lookalike_severity": level, "asset_incident_severity": "medium", "severity_mapping": "clean=critical"}
    severities, inventory = _look_alike_severities(params)
    assert severities == dict.fromkeys(LOOK_ALIKE_STATES, severity)
    assert inventory == ASM.IncidentSeverity.MEDIUM


@pytest.mark.parametrize(
    "params,parked,active",
    [
        ({"lookalike_severity": "Active: High"}, ASM.IncidentSeverity.INFO, ASM.IncidentSeverity.HIGH),
        ({"lookalike_severity": "As other assets,Active: Critical"}, ASM.IncidentSeverity.INFO, ASM.IncidentSeverity.CRITICAL),
        (
            {"lookalike_severity": "Active: High", "severity_mapping": "clean=medium"},
            ASM.IncidentSeverity.MEDIUM,
            ASM.IncidentSeverity.HIGH,
        ),
        ({"lookalike_severity": "Low,Active: Medium"}, ASM.IncidentSeverity.LOW, ASM.IncidentSeverity.MEDIUM),
        ({"lookalike_severity": ["Informational", "Active: Low"]}, ASM.IncidentSeverity.INFO, ASM.IncidentSeverity.LOW),
    ],
    ids=["active-only", "as-other-assets-and-active", "active-over-the-override", "both-levels", "multi-select-list"],
)
def test_an_active_look_alike_domain_takes_the_level_set_for_it_and_the_others_the_level_beside_it(params, parked, active):
    severities, inventory = _look_alike_severities(params)
    assert severities == {state: active if state in ACTIVE_LOOK_ALIKE_STATES else parked for state in LOOK_ALIKE_STATES}
    assert inventory == _look_alike_severities({key: value for key, value in params.items() if key != "lookalike_severity"})[1]


@pytest.mark.parametrize(
    "status,active",
    [
        (0, False),
        (199, False),
        (200, True),
        (399, True),
        (400, False),
        (404, False),
        ("301", True),
        ("\u2014", False),
        ("\u00b2", False),
        (None, False),
    ],
)
def test_a_look_alike_domain_is_active_by_its_http_answer_only_for_a_2xx_or_3xx_status(status, active):
    options = ASM.ParseOptions.from_params({"lookalike_severity": "Active: High"}, BASE_URL)
    parsed = ASM.AssetParser.parse(_look_alike_with(typosqDomainStatus=status), options)
    assert parsed["severity_xsoar"] == (ASM.IncidentSeverity.HIGH if active else ASM.IncidentSeverity.INFO)


@pytest.mark.parametrize(
    "value,message",
    [
        ("Urgent", "Unknown `Look-alike domain severity` value(s): urgent."),
        ("Low,High", "`Look-alike domain severity` takes one level for every look-alike domain; got Low, High."),
        (
            "As other assets,Medium",
            "`Look-alike domain severity` takes one level for every look-alike domain; got As other assets, Medium.",
        ),
        (
            "Active: High,Active: Critical",
            "`Look-alike domain severity` takes one level for an active look-alike domain; got Active: High, Active: Critical.",
        ),
    ],
    ids=["unknown", "two-levels", "default-and-a-level", "two-active-levels"],
)
def test_an_unusable_look_alike_severity_is_refused_in_the_terms_of_the_setting(value, message):
    with pytest.raises(ASM.ConfigurationError, match=f"^{re.escape(message)}"):
        ASM.ParseOptions.from_params({"lookalike_severity": value}, BASE_URL)


def test_the_connection_test_refuses_an_unusable_look_alike_severity_before_any_request(client, mocker):
    request = mocker.patch.object(client, "request", return_value=COMPANIES_RESPONSE)
    with pytest.raises(ASM.ConfigurationError, match="Look-alike domain severity"):
        ASM.ConnectionTest(client, {"lookalike_severity": "Low,High"}).run()
    request.assert_not_called()


def test_the_look_alike_severity_reads_any_case_and_an_absent_or_empty_setting_as_the_default():
    assert ASM.LookalikeSeverity.from_setting(None) == ASM.LookalikeSeverity()
    assert ASM.LookalikeSeverity.from_setting("") == ASM.LookalikeSeverity()
    assert ASM.LookalikeSeverity.from_setting("as other assets") == ASM.LookalikeSeverity()
    assert ASM.LookalikeSeverity.from_setting("low, ACTIVE: HIGH") == ASM.LookalikeSeverity(
        level=ASM.IncidentSeverity.LOW, active=ASM.IncidentSeverity.HIGH
    )


def test_asset_parser_reads_cloud_info_under_its_wire_name(options):
    cloud = dict(_flat_asset_record("ip"), cloudInfo={"provider": "example-cloud"})
    assert ASM.AssetParser.parse(cloud, options)["is_cloud"] is True


def test_leak_parser_on_the_documented_alert_shape(options):
    parsed = ASM.LeakParser.parse(_leak_record(), options)
    # No `id` in the payload: identity falls back to the alert hash.
    assert parsed["id"] == "hash-placeholder-1"
    assert parsed["company_id"] == "company-id-1"
    assert parsed["severity_label"] == "low"
    assert parsed["leak_type"] == "TG Bot (Stealer logs)"
    assert parsed["count"] == 427
    assert len(parsed["leaks"]) == 2
    assert parsed["leaks"][0]["login"] == "user1@example.com"
    assert parsed["gibType"] == ASM.Collection.LEAKS


def test_leak_parser_on_the_issue_shape_the_feed_serves(options):
    """`leaks/updated` returns the leaked-credential issue records themselves."""
    parsed = ASM.LeakParser.parse(_leak_issue_record(), options)
    assert parsed["id"] == "issue-id-3"
    assert parsed["status"] == "Detected"
    assert parsed["severity_label"] == "medium"
    assert parsed["asset"] == "example.com"
    assert parsed["leak_type"] == "Combolist, Stealer logs cloud"
    assert parsed["count"] == 2
    assert parsed["leak_logins"] == ["user1@example.com", "user2"]
    assert parsed["first_seen"] == "2025-04-16T02:30:11+00:00"
    assert parsed["mitre"] == ["T1078 - Valid Accounts", "T1110 - Brute Force"]
    assert parsed["company_id"] == "company-id-1"


def test_under_full_the_leak_parser_forwards_source_masked_passwords_unchanged():
    options = _options(disclosure=ASM.LeakDisclosure(ASM.LeakRecordsMode.FULL))
    assert ASM.LeakParser.parse(_leak_record(), options)["leaks"][0]["password"] == "a********5"


@pytest.mark.parametrize(
    "parser,record,expected",
    [
        (ASM.IssueParser, _issue_record(), datetime(2025, 4, 16, 4, 13, 30, tzinfo=UTC)),
        (ASM.AssetParser, _flat_asset_record("ip"), datetime(2025, 4, 16, 4, 13, 12, tzinfo=UTC)),
        (ASM.AssetParser, _flat_asset_record("typosq"), datetime(2025, 4, 16, 2, 29, 12, tzinfo=UTC)),
        (
            ASM.AssetParser,
            dict(_flat_asset_record("domain"), lastSeen="2025-04-16T05:00:00+00:00"),
            datetime(2025, 4, 16, 5, 0, tzinfo=UTC),
        ),
        (ASM.LeakParser, _leak_issue_record(), datetime(2025, 4, 16, 2, 30, 11, tzinfo=UTC)),
        (ASM.LeakParser, _leak_record(), ASM.FeedDate.parse(_leak_record()["alertLastSeen"])),
        (ASM.IssueParser, {"id": "x", "lastSeen": "—"}, None),
    ],
)
def test_watermark_is_the_top_level_feed_instant(parser, record, expected):
    """Issues and leaks are placed by `lastSeen` (`alertLastSeen` on the leak alert), assets by the later of it and `lastScan`."""
    assert parser.watermark(record) == expected


def test_a_vocabulary_selection_is_sorted():
    assert ASM.ApiVocabulary.ISSUE_SEVERITIES.select("high,crit", "severity") == ["crit", "high"]


def test_a_vocabulary_refuses_the_display_label():
    with pytest.raises(ASM.ConfigurationError, match="critical"):
        ASM.ApiVocabulary.ISSUE_SEVERITIES.select("critical", "severity")


def test_a_vocabulary_accepts_the_integration_discovery_source():
    assert ASM.ApiVocabulary.ASSET_DISCOVERY.select(["integration", "auto"], "asset_discovered") == [
        "auto",
        "integration",
    ]


def test_the_assets_feed_health_filter_takes_clean_and_the_severities():
    assert ASM.ApiVocabulary.ASSET_HAS_ISSUES.select("clean,crit", "has_issues") == ["clean", "crit"]


def test_an_empty_selection_is_no_filter():
    assert ASM.ApiVocabulary.ISSUE_STATUSES.select(None, "status") == []
    assert ASM.ApiVocabulary.ISSUE_STATUSES.select([], "status") == []


def test_look_alike_domains_are_an_accepted_asset_type():
    assert ASM.ApiVocabulary.ASSET_TYPES.select("typosq,domain", "type") == ["domain", "typosq"]
    assert ASM.ApiVocabulary.ASSET_TYPE_TYPOSQUAT not in ASM.ApiVocabulary.INVENTORY_ASSET_TYPES


def test_categories_are_canonicalized_and_unknown_ones_refused():
    """The server answers an unknown category with an empty page, not an error."""
    assert ASM.IssueCategory.select("ssl/tls security, Leaked Credentials", "category") == [
        "SSL/TLS Security",
        "Leaked Credentials",
    ]
    assert ASM.IssueCategory.select("", "category") == []
    with pytest.raises(ASM.ConfigurationError, match="All"):
        ASM.IssueCategory.select("All", "category")


def test_a_feed_query_becomes_the_sdk_request_model():
    params = ASM.FeedQuery(
        company_id="company-id-1",
        date_from="2025-01-01",
        count=100,
        severity=["crit"],
        status=["detected"],
        exceeded_asset=True,
        discover=["auto"],
        has_issues=["clean"],
    ).to_params()
    assert params.company_id == "company-id-1"
    assert params.severity == ["crit"]
    assert params.exceeded_asset is True
    assert params.discover == ["auto"]
    assert params.has_issues == ["clean"]


def test_a_feed_query_refuses_a_value_the_sdk_refuses():
    with pytest.raises(ValueError):
        ASM.FeedQuery(company_id="company-id-1", severity=["critical"]).to_params()


def test_fetch_settings_reject_an_out_of_range_page_size():
    with pytest.raises(ASM.DemistoException, match="API page size"):
        _settings(api_page_size=ASM.RequestLimits.MAX_PAGE_SIZE + 1).validate()


def test_the_page_size_ceiling_is_the_api_cap_the_sdk_enforces():
    from ciaops.const import ASMRequestConsts

    assert ASM.RequestLimits.MAX_PAGE_SIZE == ASMRequestConsts.MAX_COUNT == 5000
    assert ASM.RequestLimits.DEFAULT_PAGE_SIZE == ASMRequestConsts.DEFAULT_COUNT


@pytest.mark.parametrize("delay", ["-1", "61", "nan"])
def test_request_limits_refuse_a_delay_outside_the_range(delay):
    """Every command reads the limits, so a delay outside 0..60 seconds fails before any request."""
    with pytest.raises(ASM.ConfigurationError, match=r"^`Delay between API requests \(seconds\)` must be 0\.\.60; got "):
        ASM.RequestLimits.from_params({"rate_limit_delay": delay})


def test_fetch_settings_reject_a_negative_rewalk_interval():
    with pytest.raises(ASM.DemistoException, match="Full re-walk interval"):
        _settings(full_rewalk_hours=-1).validate()


def test_page_size_ceiling_can_be_lowered():
    settings = _settings(api_page_size=1000, limits=ASM.RequestLimits(page_size_limit=500, request_delay=0.0))
    with pytest.raises(ASM.DemistoException, match="1..500"):
        settings.validate()


def test_api_payload_items_read_every_response_shape():
    assert ASM.ApiPayload.items({"items": [{"id": "a"}]}) == [{"id": "a"}]
    assert ASM.ApiPayload.items([{"id": "a"}]) == [{"id": "a"}]
    assert ASM.ApiPayload.items({"id": "a"}) == [{"id": "a"}]
    assert ASM.ApiPayload.items(None) == []
    assert ASM.ApiPayload.items({}) == []


def test_request_body_carries_the_wire_names():
    body = ASM.FeedQuery(
        company_id="company-id-1",
        date_from="2025-01-01",
        date_to="2025-01-31",
        count=100,
        severity=["crit"],
        manual_review=True,
        exceeded_asset=False,
        test_name=["TLS"],
        filter_string="tls",
        discover=["manual"],
        has_issues=["high"],
    ).to_body()
    assert body["companyId"] == "company-id-1"
    assert body["dateFrom"] == "2025-01-01"
    assert body["count"] == 100
    assert body["severity"] == ["crit"]
    assert body["manualReview"] is True
    # The API reads `false` as not set, so a false boolean is left out of the body.
    assert "exceededAsset" not in body
    assert body["testName"] == ["TLS"]
    assert body["filterString"] == "tls"
    assert body["discover"] == ["manual"]
    assert body["hasIssues"] == ["high"]


def test_request_body_omits_unset_filters():
    body = ASM.FeedQuery(company_id="c", count=10).to_body()
    assert set(body) == {"companyId", "count"}


def test_the_status_write_form_covers_the_filter_vocabulary():
    from ciaops import ASMCollections

    assert set(ASM.ApiVocabulary.ISSUE_STATUS_WRITE_FORM) == ASM.ApiVocabulary.ISSUE_STATUSES.members
    assert set(ASM.ApiVocabulary.ISSUE_STATUS_WRITE_FORM.values()) == set(ASMCollections.ISSUE_STATUS_OPTIONS)


def test_the_parser_registry_and_the_fetchers_cover_the_three_collections():
    assert frozenset(parser.COLLECTION for parser in ASM.PARSERS) == frozenset(ASM.Collection)
    assert set(ASM.FetchCycle.FETCHERS) == set(ASM.Collection)


def test_every_parser_declares_its_collection_identity():
    for parser in ASM.PARSERS:
        for attribute in (
            "COLLECTION",
            "PORTAL",
            "NAME_TEMPLATE",
            "NAME_PARAM",
            "SEEN_CACHE_KEY",
            "OUTPUTS_PREFIX",
            "TABLE_TITLE",
            "WATERMARK_FIELDS",
        ):
            assert getattr(parser, attribute), f"{parser.__name__} is missing {attribute}"
        assert parser.PORTAL.path
        assert parser.PORTAL.id_param
        assert parser.TABLE_HEADERS
    cache_keys = [parser.SEEN_CACHE_KEY for parser in ASM.PARSERS]
    assert len(set(cache_keys)) == len(cache_keys)


def test_request_limits_read_the_page_size_ceiling():
    assert ASM.RequestLimits.page_size_limit_from({}) == ASM.RequestLimits.MAX_PAGE_SIZE
    assert ASM.RequestLimits.page_size_limit_from({"api_page_size_limit": "500"}) == 500


@pytest.mark.parametrize("ceiling", ["0", "-5"])
def test_request_limits_refuse_a_ceiling_below_one(ceiling):
    with pytest.raises(ASM.ConfigurationError, match="`API page size ceiling` must be 1..5000"):
        ASM.RequestLimits.from_params({"api_page_size_limit": ceiling})


def test_request_limits_read_the_delay():
    assert ASM.RequestLimits.request_delay_from({}) == ASM.RequestLimits.DEFAULT_REQUEST_DELAY == 1.1
    assert ASM.RequestLimits.request_delay_from({"rate_limit_delay": "1.5"}) == 1.5
    with pytest.raises(ASM.DemistoException, match=r"^`Delay between API requests \(seconds\)` must be a number; got 'soon'\.$"):
        ASM.RequestLimits.request_delay_from({"rate_limit_delay": "soon"})


def test_seen_cache_retention_is_in_seconds():
    assert ASM.SeenCache.retention_seconds(1) == ASM.SECONDS_IN_DAY
    assert ASM.SeenCache.retention_seconds(0) == 0
    assert ASM.SeenCache.retention_seconds(-7) == 0


def test_fetch_settings_read_the_lookback():
    assert ASM.FetchSettings.from_params({}).dedup_lookback_days == ASM.FetchSettings.DEFAULT_DEDUP_LOOKBACK_DAYS == 90
    assert (
        ASM.FetchSettings.from_params({"dedup_lookback_days": ""}).dedup_lookback_days
        == ASM.FetchSettings.DEFAULT_DEDUP_LOOKBACK_DAYS
    )
    assert ASM.FetchSettings.from_params({"dedup_lookback_days": "30"}).dedup_lookback_days == 30
    assert ASM.FetchSettings.from_params({"dedup_lookback_days": 90}).dedup_lookback_days == 90


@pytest.mark.parametrize(
    "parameter,display_name",
    [
        ("dedup_lookback_days", "Deduplication lookback (days)"),
        ("full_rewalk_hours", "Full re-walk interval (hours)"),
        ("max_incidents_per_fetch", "Maximum incidents per fetch"),
        ("api_page_size", "API page size (count)"),
        ("max_fetch", "Number of API requests per fetch"),
        ("window_overlap_minutes", "Window overlap (minutes)"),
    ],
)
@pytest.mark.parametrize("value", ["1.5", "abc"])
def test_an_integer_setting_refuses_a_fraction_or_a_word_by_its_name(parameter, display_name, value):
    with pytest.raises(ASM.ConfigurationError, match=re.escape(f"`{display_name}` must be a whole number; got '{value}'.")):
        ASM.FetchSettings.from_params({parameter: value})


@pytest.mark.parametrize(
    "parameter,value,message",
    [
        ("max_incidents_per_fetch", "-5", "`Maximum incidents per fetch` must be 0 or greater; got -5."),
        ("api_page_size", "0", "`API page size (count)` must be 1..5000; got 0."),
        ("max_fetch", "0", "`Number of API requests per fetch` must be 1..6; got 0."),
    ],
)
def test_a_count_setting_below_its_range_is_refused(parameter, value, message):
    """A value below the range is not replaced by the default or read as no cap."""
    with pytest.raises(ASM.ConfigurationError, match=re.escape(message)):
        ASM.FetchSettings.from_params({parameter: value})


def test_budget_of_zero_never_exhausts():
    budget = ASM.FetchBudget(0)
    for _ in range(1000):
        budget.consume()
    assert not budget.exhausted


def test_deduplication_needs_the_switch_and_a_lookback():
    assert _settings(skip_updated_incidents=True, dedup_lookback_days=365).dedup_enabled is True
    assert _settings(skip_updated_incidents=True, dedup_lookback_days=0).dedup_enabled is False
    assert _settings(skip_updated_incidents=False, dedup_lookback_days=365).dedup_enabled is False


@pytest.mark.parametrize("delivery", [ASM.IncidentDelivery.UPDATES, ASM.IncidentDelivery.ONCE], ids=["xsoar", "xsiam"])
@pytest.mark.parametrize(
    "lookback,hours,needed",
    [(1, 24, 3), (2, 24, 3), (3, 48, 4), (7, 168, 9), (30, 720, 32), (90, 2113, 91)],
)
def test_a_lookback_that_ends_before_the_next_full_rewalk_reads_a_record_again_is_refused(delivery, lookback, hours, needed):
    """A record that is not seen again is read only by the full re-walk; its entry has to outlast the interval and the re-walk."""
    message = (
        f"`Deduplication lookback (days)` must be at least {needed} with a `Full re-walk interval (hours)` of {hours}: "
        f"a record that is not seen again is read only by the full re-walk, and the cache must still hold it then; "
        f"got {lookback}."
    )
    with pytest.raises(ASM.ConfigurationError, match=f"^{re.escape(message)}$"):
        _settings(delivery=delivery, dedup_lookback_days=lookback, full_rewalk_hours=hours).validate()


@pytest.mark.parametrize(
    "overrides",
    [
        {},
        {"dedup_lookback_days": 3, "full_rewalk_hours": 24},
        {"dedup_lookback_days": 90, "full_rewalk_hours": 2112},
        {"dedup_lookback_days": 1, "full_rewalk_hours": 0},
        {"dedup_lookback_days": 0, "full_rewalk_hours": 168},
        {"skip_updated_incidents": False, "dedup_lookback_days": 1, "full_rewalk_hours": 168},
        {"delivery": ASM.IncidentDelivery.ONCE, "dedup_lookback_days": 3, "full_rewalk_hours": 24},
    ],
    ids=["defaults", "three-days-daily", "ninety-days-longest", "no-rewalk", "no-cache", "duplicates-not-skipped", "xsiam"],
)
def test_a_lookback_that_outlasts_the_full_rewalk_or_a_fetch_without_one_of_the_two_is_accepted(overrides):
    settings = _settings(**overrides)
    settings.validate()
    without_a_cache = overrides.get("dedup_lookback_days") == 0 or overrides.get("skip_updated_incidents") is False
    assert settings.dedup_enabled is (not without_a_cache)
    assert settings.full_rewalk_hours == overrides.get("full_rewalk_hours", 24)


def test_the_connection_test_and_the_fetch_refuse_a_lookback_that_ends_before_the_full_rewalk_reads_a_record_again(mocker):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    mocker.patch.object(ASM.ASMPoller, "send_request", return_value=COMPANIES_RESPONSE)
    mocker.patch.object(ASM.demisto, "error")
    params = {"companyId": "company-id-1", "dedup_lookback_days": "2"}
    refusal = "`Deduplication lookback (days)` must be at least 3 with a `Full re-walk interval (hours)` of 24:"
    _, errors = _run_main(mocker, "test-module", params={**params, "isFetch": True})
    assert refusal in errors.call_args.args[0]

    generator = mocker.patch.object(ASM.ASMPoller, "create_update_generator")
    _, errors = _run_main(mocker, "fetch-incidents", params=params)
    assert refusal in errors.call_args.args[0]
    generator.assert_not_called()


def test_content_hash_ignores_the_raw_dumps():
    """The raw evidence and the attribution graph change while the finding does not."""
    assert ASM.ContentHash.of({"id": "1", "status": "Detected", "evidence": "{}", "graph_path": []}) == (
        ASM.ContentHash.of(
            {"id": "1", "status": "Detected", "evidence": '{"noise": 1}', "graph_path": [{"name": "203.0.113.10"}]}
        )
    )


def test_a_record_whose_text_holds_a_lone_surrogate_is_hashed_and_emitted(client, mocker):
    """JSON decoding turns an unpaired `\\ud83d` escape into a lone surrogate, which strict UTF-8 cannot encode."""
    record = dict(_leak_issue_record())
    record["body"] = dict(record["body"], leakName="combo list \ud83d")
    page = {"count": "1 of 1", "items": [record], "seqUpdate": 7}
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    _, incidents = _fetcher(ASM.IssueFetcher, client).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == [record["id"]]


def test_content_hash_of_a_text_without_a_lone_surrogate_is_its_utf8_hash():
    """`surrogatepass` changes the encoding of a lone surrogate only."""
    record = {"id": "1", "leak_name": "combo list é \U0001f600"}
    serialized = json.dumps(record, sort_keys=True, default=str, ensure_ascii=False)
    assert ASM.ContentHash.of(record) == hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def test_content_hash_reads_a_lone_surrogate_as_itself():
    """A text that changes only in a lone surrogate is a changed record, not one that hashes as before."""
    assert ASM.ContentHash.of({"id": "1", "leak_name": "combo list \ud83d"}) != ASM.ContentHash.of(
        {"id": "1", "leak_name": "combo list ?"}
    )


def test_content_hash_ignores_a_pure_re_observation():
    """ "Seen again" is not a change; watching it would make deduplication suppress nothing."""
    assert ASM.ContentHash.of({"id": "1", "status": "Detected", "last_seen": "2025-01-01"}) == (
        ASM.ContentHash.of({"id": "1", "status": "Detected", "last_seen": "2025-06-01"})
    )


def test_an_issue_without_a_first_seen_date_hashes_alike_on_every_scan(options):
    """`detected` falls back to the last-seen date, which every scan moves; hashing it would re-emit the issue on every read."""
    record = json.loads(json.dumps(_issue_record()))
    record.pop("firstSeen", None)
    record["body"].pop("firstSeen", None)
    record["lastSeen"] = "2025-04-01T10:00:00+00:00"
    seen_again = dict(record, lastSeen="2025-04-02T10:00:00+00:00")
    parsed, parsed_again = (ASM.IssueParser.parse(item, options) for item in (record, seen_again))
    assert parsed["first_seen"] is None
    assert parsed["detected"] != parsed_again["detected"]
    assert ASM.ContentHash.of(parsed) == ASM.ContentHash.of(parsed_again)
    # A first-seen date the record reports is a change: `first_seen` carries it and is hashed.
    assert ASM.ContentHash.of(parsed) != ASM.ContentHash.of(
        ASM.IssueParser.parse(dict(record, firstSeen=record["lastSeen"]), options)
    )


def _mutated(value):
    """A value that differs from `value`, of the same type for a boolean, number, text, list or object."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, int | float):
        return value + 1
    if isinstance(value, str):
        return value + "-changed"
    if isinstance(value, list):
        return value + ["extra"]
    if isinstance(value, dict):
        return {**value, "extra": "x"}
    return "changed"


@pytest.mark.parametrize("incident_type", ["GIB ASM Issue", "GIB ASM Asset", "GIB ASM Leak"])
def test_the_hash_honors_its_excluded_fields(incident_type):
    parsed = _parsed_by_incident_type()[incident_type]
    baseline = ASM.ContentHash.of(parsed)

    for key, value in parsed.items():
        moved = ASM.ContentHash.of(dict(parsed, **{key: _mutated(value)})) != baseline
        if key in ASM.ContentHash.EXCLUDED_FIELDS:
            assert not moved, f"{key} is excluded from the hash but still moves it"
        else:
            assert moved, f"{key} is watched in principle but changing it does not move the hash"


@pytest.mark.parametrize("incident_type", ["GIB ASM Issue", "GIB ASM Asset", "GIB ASM Leak"])
def test_no_emitted_list_makes_the_hash_order_sensitive(incident_type):
    parsed = _parsed_by_incident_type()[incident_type]
    baseline = ASM.ContentHash.of(parsed)
    for key, value in parsed.items():
        if isinstance(value, list) and len(value) > 1:
            reordered = ASM.ContentHash.of(dict(parsed, **{key: list(reversed(value))}))
            assert reordered == baseline, f"reordering {key} moves the hash"


@pytest.mark.parametrize("field_name", ["ports", "mitre"])
def test_content_hash_ignores_a_reordered_list(field_name, options):
    """The vendor sample lists `Port` in both orders."""
    parsed = ASM.IssueParser.parse(_issue_record(), options)
    reordered = dict(parsed, **{field_name: list(reversed(parsed[field_name]))})
    assert ASM.ContentHash.of(parsed) == ASM.ContentHash.of(reordered)


def test_content_hash_ignores_a_port_list_the_api_reorders_inside_the_details(options):
    """The finding details render a list as text in the order served; the hash reads `addition_info`, not the rows."""
    record = dict(_issue_record(), additionInfo={"Port": [80, 443]})
    reordered = dict(record, additionInfo={"Port": [443, 80]})
    parsed, parsed_again = (ASM.IssueParser.parse(item, options) for item in (record, reordered))
    assert parsed["details"] != parsed_again["details"]
    assert ASM.ContentHash.of(parsed) == ASM.ContentHash.of(parsed_again)


def test_content_hash_ignores_reordered_leak_rows(options):
    parsed = ASM.LeakParser.parse(_leak_record(), options)
    reordered = dict(parsed, leaks=list(reversed(parsed["leaks"])))
    assert ASM.ContentHash.of(parsed) == ASM.ContentHash.of(reordered)


def test_content_hash_still_sees_a_changed_list(options):
    parsed = ASM.IssueParser.parse(_issue_record(), options)
    assert ASM.ContentHash.of(parsed) != ASM.ContentHash.of(dict(parsed, ports=["80"]))


def test_content_hash_changes_when_the_status_moves():
    assert ASM.ContentHash.of({"id": "1", "status": "Detected"}) != ASM.ContentHash.of({"id": "1", "status": "Solved"})


@pytest.mark.parametrize(
    "parser,record,changed_field,new_value",
    [
        (ASM.AssetParser, "ssl", "certificate_valid_till", "2099-01-01T00:00:00+00:00"),
        (ASM.AssetParser, "software", "software_version", "1.99"),
        (ASM.AssetParser, "login_form", "login_form_software", "something-else"),
    ],
)
def test_asset_attribute_fields_are_watched(parser, record, changed_field, new_value, options):
    """A change to any one of these fields alone re-emits the asset."""
    parsed = parser.parse(_asset_record(record), options)
    moved = dict(parsed, **{changed_field: new_value})
    assert ASM.ContentHash.of(parsed) != ASM.ContentHash.of(moved)


def test_the_seen_cache_load_drops_corrupt_and_stale_entries():
    cache = ASM.SeenCache.load(
        {
            "company-a": {
                "fresh": f"abc:{TODAY}",
                "edge": f"abc:{TODAY - 30}",
                "stale": f"abc:{TODAY - 31}",
                "no-day": "abc",
                "no-hash": f":{TODAY}",
                "not-a-string": {"h": "abc", "ts": NOW},
            },
            "company-b": {"stale": f"abc:{TODAY - 400}"},
            "not-a-company": "x",
        },
        retention_seconds=30 * ASM.SECONDS_IN_DAY,
        now=NOW,
    )
    # A company whose every entry is dropped is dropped too.
    assert cache.entries == {"company-a": {"fresh": f"abc:{TODAY}", "edge": f"abc:{TODAY - 30}"}}


def test_the_seen_cache_load_is_empty_when_retention_is_disabled():
    assert ASM.SeenCache.load({"company-a": {"any": f"a:{TODAY}"}}, retention_seconds=0).entries == {}


def test_an_entry_that_is_not_hash_and_day_is_dropped():
    flat = {"company-id-1:issue-id-1": {"h": "a" * 64, "ts": NOW}}
    assert ASM.SeenCache.load(flat, retention_seconds=ASM.SECONDS_IN_DAY, now=NOW).entries == {}


def test_a_cache_entry_costs_about_seventy_seven_bytes_of_last_run():
    """The cache is rewritten into `lastRun` on every fetch, so its size per record is a budget."""

    def size_of(count):
        records = {f"{index:032x}": ASM.SeenCache.entry("f" * 64, "e" * 64, TODAY) for index in range(count)}
        return len(json.dumps({"11111111-2222-3333-4444-555555555555": records}, separators=(",", ":")))

    assert size_of(1001) - size_of(1000) == 77
    cache = {"company-a": {"record-1": ASM.SeenCache.entry("f" * 64, "e" * 64, TODAY)}, "company-b": {}}
    size = len(json.dumps(cache, separators=(",", ":")))
    assert ASM.SeenCache(cache).describe() == f"1 record(s) of 2 company(ies), {size} bytes"


def test_a_cache_entry_keeps_the_heads_of_the_content_and_the_source_hash_and_the_day():
    entry = ASM.SeenCache.entry("0123456789abcdef" + "f" * 48, "fedcba9876543210" + "e" * 48, TODAY)
    assert entry == f"0123456789abcdef:fedcba9876543210:{TODAY}"
    assert ASM.SeenCache.hash_of(entry) == "0123456789abcdef"
    assert ASM.SeenCache.day_of(NOW) == TODAY == int(NOW // 86400)


@pytest.mark.parametrize(
    "params,kept",
    [
        ({}, {ASM.AssetParser.SEEN_CACHE_KEY: {"company-id-1": {"asset-fresh": f"{'1' * 16}:{TODAY}"}}}),
        ({"dedup_lookback_days": "0"}, {}),
    ],
    ids=["lookback", "no-cache"],
)
def test_the_cache_of_a_collection_the_instance_no_longer_fetches_ages_by_the_lookback(client, mocker, params, kept):
    """A collection selected again within the lookback finds its records cached, so on Cortex XSIAM they raise no second alert."""
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    mocker.patch.object(ASM.demisto, "incidents")
    expired = TODAY - ASM.FetchSettings.DEFAULT_DEDUP_LOOKBACK_DAYS - 1
    asset_state = {"watermark": "2025-01-01T00:00:00Z", "floor": "2024-12-01T00:00:00Z"}
    last_run = {
        ASM.AssetParser.SEEN_CACHE_KEY: {
            "company-id-1": {"asset-fresh": f"{'1' * 16}:{TODAY}", "asset-expired": f"{'0' * 16}:{expired}"}
        },
        ASM.LeakParser.SEEN_CACHE_KEY: {"company-id-1": {"leak-expired": f"{'2' * 16}:{expired}"}},
        ASM.LastRunKey.FEEDS: {"company-id-1": {ASM.Collection.ASSETS: asset_state}},
    }
    _cycle(client, {"companyId": "company-id-1", **params}, last_run).run()

    stored = set_last_run.call_args.args[0]
    unselected = (ASM.AssetParser.SEEN_CACHE_KEY, ASM.LeakParser.SEEN_CACHE_KEY)
    assert {key: stored[key] for key in unselected if key in stored} == kept
    # The feed state of an unselected collection is a few hundred bytes and stays.
    assert stored[ASM.LastRunKey.FEEDS]["company-id-1"][ASM.Collection.ASSETS] == asset_state


def _failing_after(*pages):
    """A walk that hands over `pages`, then fails with an error that is not the SDK's."""
    yield from _portions(*pages)
    raise RuntimeError("a defect while reading the walk")


def test_a_failed_fetch_does_not_leave_cache_writes_behind(client, mocker):
    """The cache is shared by every company on a collection: writes a failed fetcher left would be published by the next
    company and suppress records whose walk never advanced."""
    shared_cache = ASM.SeenCache()
    mocker.patch.object(client, "create_collection_generator", return_value=_failing_after(ISSUES_RESPONSE))
    fetcher = _fetcher(ASM.IssueFetcher, client, settings=_settings(max_requests=3), seen_cache=shared_cache)

    with pytest.raises(RuntimeError):
        fetcher.fetch()

    assert shared_cache.entries == {}
    assert fetcher.staged.entries, "the records were staged, just never published"


def test_a_successful_fetch_publishes_its_cache_writes(client, mocker):
    shared_cache = ASM.SeenCache()
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    _fetcher(ASM.IssueFetcher, client, seen_cache=shared_cache).fetch()
    assert set(shared_cache.entries) == {"company-id-1"}
    assert set(shared_cache.entries["company-id-1"]) == {"issue-id-1", "issue-id-2"}


def test_settings_reject_a_negative_lookback():
    """A negative lookback is refused when the instance is read, not taken as deduplication switched off."""
    with pytest.raises(ASM.DemistoException, match="Deduplication lookback"):
        _settings(dedup_lookback_days=-1).validate()


def test_the_first_walk_starts_at_the_first_fetch_window_and_sets_the_floor(client, mocker):
    generator = mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    settings = _settings(first_fetch_time="2025-01-01", max_requests=3)
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, settings=settings).fetch()

    assert len(incidents) == 2
    assert incidents[0]["severity"] == 2
    assert incidents[0]["dbotMirrorId"] == "issue-id-1"
    assert json.loads(incidents[0]["rawJSON"])["gibType"] == ASM.Collection.ISSUES
    request_params = generator.call_args.kwargs["request_params"]
    assert request_params.date_from == "2025-01-01T00:00:00Z"
    assert generator.call_args.kwargs["sequpdate"] is None

    state = _feed_state(next_run)
    assert state["floor"] == "2025-01-01T00:00:00Z"
    # The walk finished: its newest record instant is the watermark, and the first walk counts as the full one.
    assert state["watermark"] == "2025-04-16T04:13:30Z"
    assert state["walk"] is None
    assert state["last_full_walk"] == NOW


def _settled_state(last_full_walk=NOW):
    """A `lastRun` whose issues walk for company-id-1 completed."""
    state = {"watermark": "2025-04-16T04:13:30Z", "floor": "2025-01-01T00:00:00Z"}
    if last_full_walk is not None:
        state["last_full_walk"] = last_full_walk
    return {ASM.LastRunKey.FEEDS: {"company-id-1": {ASM.Collection.ISSUES: state}}}


@pytest.mark.parametrize(
    "overlap,date_from",
    [(0, "2025-04-16T04:13:31Z"), (10, "2025-04-16T04:03:30Z"), (1440, "2025-04-15T04:13:30Z")],
    ids=["after-the-watermark", "ten-minutes-before", "a-day-before"],
)
def test_an_incremental_walk_starts_after_the_watermark_or_the_overlap_before_it(client, mocker, overlap, date_from):
    """The feeds filter a window by whole seconds: without an overlap the walk starts at the second after the watermark."""
    generator = mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    settings = _settings(window_overlap_minutes=overlap, max_requests=3)
    next_run, _ = _fetcher(ASM.IssueFetcher, client, last_run=_settled_state(), settings=settings).fetch()

    request_params = generator.call_args.kwargs["request_params"]
    assert request_params.date_from == date_from
    assert generator.call_args.kwargs["sequpdate"] is None
    state = _feed_state(next_run)
    assert (state["walk"], state["watermark"]) == (None, "2025-04-16T04:13:30Z")


def test_the_window_overlap_is_a_whole_number_of_minutes_up_to_a_day():
    assert ASM.FetchSettings.from_params({}).window_overlap_minutes == 0
    assert ASM.FetchSettings.from_params({"window_overlap_minutes": "1440"}).window_overlap_minutes == 1440
    for value in ("-1", "1441"):
        with pytest.raises(ASM.ConfigurationError, match=re.escape(f"`Window overlap (minutes)` must be 0..1440; got {value}.")):
            ASM.FetchSettings.from_params({"window_overlap_minutes": value})


def test_the_watermark_never_moves_backwards(client, mocker):
    """The walk completes with three requests allowed, and its newest record is older than the watermark."""
    older = {"count": "1 of 1", "items": [dict(_issue_record(), lastSeen="2025-04-16T04:05:00+00:00")], "seqUpdate": 7}
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(older))
    next_run, incidents = _fetcher(
        ASM.IssueFetcher, client, last_run=_settled_state(), settings=_settings(max_requests=3)
    ).fetch()
    assert len(incidents) == 1
    state = _feed_state(next_run)
    assert (state["walk"], state["watermark"]) == (None, "2025-04-16T04:13:30Z")


def test_a_pending_walk_continues_from_its_cursor_inside_its_window(client, mocker):
    """The cursor is a position in one window: the window is re-sent beside it."""
    generator = mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    pending = _pending_walk("2025-03-01T00:00:00Z", "CURSOR-1")
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, last_run=pending, settings=_settings(max_requests=3)).fetch()

    assert generator.call_args.kwargs["request_params"].date_from == "2025-03-01T00:00:00Z"
    assert generator.call_args.kwargs["sequpdate"] == "CURSOR-1"
    assert len(incidents) == 2
    assert _feed_state(next_run)["walk"] is None


def test_a_walk_cut_by_the_request_limit_is_kept_for_the_next_fetch(client, mocker):
    second_page = dict(ISSUES_RESPONSE, seqUpdate="SECOND")
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE, second_page))
    next_run, incidents = _fetcher(ASM.IssueFetcher, client).fetch()

    assert len(incidents) == 2
    state = _feed_state(next_run)
    assert state["walk"]["cursor"] == ISSUES_RESPONSE["seqUpdate"]
    assert state["walk"]["pages"] == 1
    assert state["walk"]["full"] is True
    assert state["walk"]["high"] == "2025-04-16T04:13:30Z"
    assert "watermark" not in state


@pytest.mark.parametrize(
    "last_full_walk,hours,date_from,stamped",
    [
        # The interval elapsed: the walk starts from the floor, and its end is stamped.
        (NOW - 25 * ASM.SECONDS_IN_HOUR, 24, "2025-01-01T00:00:00Z", NOW),
        # The interval has not elapsed: an incremental walk, the stamp unchanged.
        (NOW - 2 * ASM.SECONDS_IN_HOUR, 24, "2025-04-16T04:13:31Z", NOW - 2 * ASM.SECONDS_IN_HOUR),
        # Zero turns the full re-walk off.
        (None, 0, "2025-04-16T04:13:31Z", None),
    ],
    ids=["elapsed", "waiting", "disabled"],
)
def test_a_full_rewalk_starts_from_the_floor_once_its_interval_elapsed(client, mocker, last_full_walk, hours, date_from, stamped):
    generator = mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    last_run = _settled_state(last_full_walk)
    settings = _settings(full_rewalk_hours=hours, max_requests=3)
    next_run, _ = _fetcher(ASM.IssueFetcher, client, last_run=last_run, settings=settings).fetch()
    assert generator.call_args.kwargs["request_params"].date_from == date_from
    assert _feed_state(next_run).get("last_full_walk") == stamped


def test_a_full_rewalk_is_due_once_exactly_its_interval_has_passed(client, mocker):
    generator = mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    last_run = _settled_state(NOW - 24 * ASM.SECONDS_IN_HOUR)
    _fetcher(ASM.IssueFetcher, client, last_run=last_run, settings=_settings(full_rewalk_hours=24, max_requests=3)).fetch()
    assert generator.call_args.kwargs["request_params"].date_from == "2025-01-01T00:00:00Z"


def test_a_full_rewalk_re_emits_only_the_records_that_changed(client, mocker, options):
    """A solved issue keeps its feed position; only the periodic re-read notices it."""
    solved = json.loads(json.dumps(ISSUES_FLAT_RESPONSE))
    solved["items"][0]["status"] = "Solved"
    cache = _seen("company-id-1", *(_fetched(ASM.IssueParser, record) for record in ISSUES_FLAT_RESPONSE["items"]))
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(solved))
    last_run = {ASM.IssueParser.SEEN_CACHE_KEY: cache, **_settled_state(last_full_walk=0)}
    fetcher = _fetcher(ASM.IssueFetcher, client, last_run=last_run)
    _, incidents = fetcher.fetch()

    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-1"]
    assert json.loads(incidents[0]["rawJSON"])["status"] == "Solved"
    assert fetcher.builder.skipped_dedup == 2


def test_the_feed_envelope_the_api_answers_with_is_fetched(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    fetcher = _fetcher(ASM.IssueFetcher, client, settings=_settings(max_requests=3))
    next_run, incidents = fetcher.fetch()

    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-1", "issue-id-3", "issue-id-2"]
    state = _feed_state(next_run)
    assert state["watermark"] == "2025-04-16T04:13:30Z"


def test_the_server_total_is_read_from_the_count_string(client, mocker):
    mocker.patch.object(
        client,
        "create_collection_generator",
        return_value=_portions(ISSUES_FLAT_RESPONSE, dict(ISSUES_FLAT_RESPONSE, seqUpdate=1)),
    )
    next_run, _ = _fetcher(ASM.IssueFetcher, client, settings=_settings(max_requests=1)).fetch()
    assert _feed_state(next_run)["walk"]["total"] == 3


def test_the_asset_watermark_is_the_later_of_last_seen_and_last_scan(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ASSETS_FLAT_RESPONSE))
    next_run, incidents = _fetcher(ASM.AssetFetcher, client, settings=_settings(max_requests=3)).fetch()
    assert len(incidents) == 4
    assert _feed_state(next_run, ASM.Collection.ASSETS)["watermark"] == "2025-04-16T04:13:13Z"


@pytest.mark.parametrize(
    "record,expected",
    [
        (_flat_asset_record("domain"), datetime(2025, 2, 6, 11, 44, 42, tzinfo=UTC)),
        (dict(_flat_asset_record("domain"), lastSeen="2025-02-07T00:00:00+00:00"), datetime(2025, 2, 7, tzinfo=UTC)),
    ],
    ids=["scanned-later", "seen-later"],
)
def test_an_asset_with_both_dates_is_placed_by_the_later_one(record, expected):
    assert ASM.AssetParser.watermark(record) == expected


def test_asset_fetch_marks_clean_assets_informational(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ASSETS_RESPONSE))
    _, incidents = _fetcher(ASM.AssetFetcher, client).fetch()
    assert incidents
    assert {incident["severity"] for incident in incidents} == {ASM.IncidentSeverity.INFO}


def test_asset_severity_can_be_pinned(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ASSETS_RESPONSE))
    options = _options(asset_severity=ASM.IncidentSeverity.MEDIUM)
    _, incidents = _fetcher(ASM.AssetFetcher, client, options=options).fetch()
    assert {incident["severity"] for incident in incidents} == {ASM.IncidentSeverity.MEDIUM}


def test_the_asset_fetch_sends_the_inventory_types_unless_told_otherwise(client, mocker):
    generator = mocker.patch.object(client, "create_collection_generator", return_value=_portions(ASSETS_FLAT_RESPONSE))
    settings = ASM.FetchSettings.from_params({"rate_limit_delay": "0"})
    _fetcher(ASM.AssetFetcher, client, settings=settings).fetch()
    assert generator.call_args.kwargs["request_params"].type == list(ASM.ApiVocabulary.INVENTORY_ASSET_TYPES)

    settings = ASM.FetchSettings.from_params(
        {"rate_limit_delay": "0", "asset_types": ["typosq"], "asset_discover": ["auto"], "asset_has_issues": ["clean"]}
    )
    _fetcher(ASM.AssetFetcher, client, settings=settings).fetch()
    params = generator.call_args.kwargs["request_params"]
    assert params.type == ["typosq"]
    assert params.discover == ["auto"]
    assert params.has_issues == ["clean"]


def test_leak_fetch_uses_the_alert_hash_as_identity_on_the_documented_shape(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(LEAKS_RESPONSE))
    _, incidents = _fetcher(ASM.LeakFetcher, client).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == ["hash-placeholder-1"]


def test_leak_fetch_uses_the_issue_id_on_the_shape_the_feed_serves(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(LEAKS_FLAT_RESPONSE))
    next_run, incidents = _fetcher(ASM.LeakFetcher, client, settings=_settings(max_requests=3)).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-3"]
    assert _feed_state(next_run, ASM.Collection.LEAKS)["watermark"] == "2025-04-16T02:30:11Z"


def test_incident_name_template_is_applied(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    options = _options(name_templates={ASM.Collection.ISSUES: "{severity_label}: {asset}"})
    _, incidents = _fetcher(ASM.IssueFetcher, client, options=options).fetch()
    assert incidents[0]["name"] == "medium: 203.0.113.10"


def test_every_collection_renders_a_title(options):
    """The mapper maps `title` for all three types, so all three must emit it."""
    assert ASM.IssueParser.parse(_issue_record(), options)["title"]
    assert ASM.AssetParser.parse(_asset_record(), options)["title"].startswith("Domain asset:")
    assert ASM.LeakParser.parse(_leak_record(), options)["title"].startswith("Leaked credentials:")


def test_every_collection_resolves_occurred(options):
    for parser, record in (
        (ASM.IssueParser, _issue_record()),
        (ASM.AssetParser, _asset_record()),
        (ASM.LeakParser, _leak_record()),
    ):
        assert parser.parse(record, options)["occurred"]


def _issue_page(served, total, cursor, *last_seen):
    """An issues page as the API serves it: the records with these last-seen times, the cumulative count, the cursor."""
    records = [dict(_issue_record(), id=f"issue-{moment[:13]}", lastSeen=moment, firstSeen=moment) for moment in last_seen]
    page = {"count": f"{served} of {total}", "items": records}
    if cursor is not None:
        page["seqUpdate"] = cursor
    return page


NEWEST_PAGE = _issue_page(2, 6, 1744800000000000, "2025-04-17T11:00:00+00:00", "2025-04-16T10:00:00+00:00")
OLDER_PAGE = _issue_page(6, 6, 1744500000000000, "2025-04-15T09:00:00+00:00", "2025-04-14T09:00:00+00:00")
LAST_PAGE = {"count": "6 of 6", "items": []}
SETTLED_AT_APRIL_10 = {
    ASM.LastRunKey.FEEDS: {
        "company-id-1": {
            ASM.Collection.ISSUES: {"watermark": "2025-04-10T00:00:00Z", "floor": "2025-04-01T00:00:00Z", "last_full_walk": NOW}
        }
    }
}


def test_a_walk_the_sdk_completes_on_the_empty_last_page_promotes_its_newest_record(client, mocker):
    send = _send_pages(client, mocker, NEWEST_PAGE, OLDER_PAGE, LAST_PAGE)
    next_run, incidents = _fetcher(
        ASM.IssueFetcher, client, last_run=SETTLED_AT_APRIL_10, settings=_settings(max_requests=6)
    ).fetch()
    assert len(incidents) == 4
    assert send.call_count == 3
    # Every page carries the window beside the cursor.
    assert all(call.kwargs["json"]["dateFrom"] == "2025-04-10T00:00:01Z" for call in send.call_args_list)
    state = _feed_state(next_run)
    assert (state["walk"], state["watermark"]) == (None, "2025-04-17T11:00:00Z")


@pytest.mark.parametrize(
    "stopping_page",
    [
        # A page whose entries the SDK cannot read as records.
        {"count": "4 of 6", "items": ["\u2014", None], "seqUpdate": 1744700000000000},
        # An empty page while the count says more records are left.
        {"count": "2 of 6", "items": []},
    ],
    ids=["unreadable", "empty-before-the-total"],
)
def test_a_walk_the_sdk_ends_before_the_count_reached_its_total_stays_at_its_cursor(client, mocker, caplog, stopping_page):
    """The SDK ends the walk alike on such a page and on the empty last one; the count tells them apart."""
    mocker.patch.object(ASM.demisto, "info")
    logged = mocker.patch.object(ASM.demisto, "error")
    _send_pages(client, mocker, NEWEST_PAGE, stopping_page)
    next_run, incidents = _fetcher(
        ASM.IssueFetcher, client, last_run=SETTLED_AT_APRIL_10, settings=_settings(max_requests=6)
    ).fetch()

    assert len(incidents) == 2
    state = _feed_state(next_run)
    assert state["walk"]["cursor"] == NEWEST_PAGE["seqUpdate"]
    assert (state["walk"]["served"], state["walk"]["total"]) == (2, 6)
    # The records older than the stop were not read, so nothing is promoted past them.
    assert state["watermark"] == "2025-04-10T00:00:00Z"
    assert "the walk ended after 2 of 6 records; it stays at cursor 1744800000000000" in str(logged.call_args)
    # The SDK says why it ended the walk on an unreadable page; the expected warning is cleared.
    caplog.clear()


def test_the_next_fetch_reads_on_from_where_the_walk_stopped(client, mocker):
    mocker.patch.object(ASM.demisto, "error")
    stopped = json.loads(json.dumps(SETTLED_AT_APRIL_10))
    stopped[ASM.LastRunKey.FEEDS]["company-id-1"][ASM.Collection.ISSUES]["walk"] = {
        "date_from": "2025-04-10T00:00:01Z",
        "full": False,
        "cursor": NEWEST_PAGE["seqUpdate"],
        "high": "2025-04-17T11:00:00Z",
        "pages": 1,
        "total": 6,
        "served": 2,
    }
    # The head of the feed is read first; nothing has appeared there since.
    send = _send_pages(client, mocker, {"count": "0 of 0", "items": []}, OLDER_PAGE, LAST_PAGE)
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, last_run=stopped, settings=_settings(max_requests=6)).fetch()

    assert [call.kwargs["json"].get("seqUpdate") for call in send.call_args_list] == [
        None,
        NEWEST_PAGE["seqUpdate"],
        OLDER_PAGE["seqUpdate"],
    ]
    assert len(incidents) == 2
    state = _feed_state(next_run)
    assert (state["walk"], state["watermark"]) == (None, "2025-04-17T11:00:00Z")


STALE_COUNT_LINE = (
    "[GIBASM][fetch-incidents][company-id-1/issues/updated] the walk resumed at cursor {cursor!r} ended before its "
    "first page; the count it kept, {served} of {total}, is from an earlier fetch, so the walk is closed as complete"
)


@pytest.mark.parametrize(
    "first_page,sdk_warns",
    [
        # Entries the SDK cannot read as records.
        ({"count": 1, "items": {"company-id-1": {"count": 1, "items": {"detected": {"issue-x": {"id": "issue-x"}}}}}}, True),
        # The empty page: every record behind the cursor has moved to a newer feed instant.
        ({"count": "0 of 0", "items": []}, False),
    ],
    ids=["unreadable", "empty"],
)
def test_a_resumed_walk_whose_generator_hands_over_no_page_is_closed_and_promotes_its_newest_instant(
    client, mocker, caplog, first_page, sdk_warns
):
    """The count a pending walk kept is from an earlier fetch; only a page of this fetch can say that the walk ended early."""
    info = mocker.patch.object(ASM.demisto, "info")
    _send_pages(client, mocker, first_page)
    pending = _pending_walk("2025-03-01T00:00:00Z", "OLD", high="2025-04-16T10:00:00Z", served=100, total=300)
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, last_run=pending).fetch()

    assert incidents == []
    state = _feed_state(next_run)
    assert (state["walk"], state["watermark"]) == (None, "2025-04-16T10:00:00Z")
    assert STALE_COUNT_LINE.format(cursor="OLD", served=100, total=300) in [call.args[0] for call in info.call_args_list]
    sdk_warnings = [
        record for record in caplog.records if record.name == "ciaops.generators.asm" and record.levelno == logging.WARNING
    ]
    assert bool(sdk_warnings) is sdk_warns
    caplog.clear()


def test_a_resumed_walk_whose_count_reached_its_total_closes_without_a_line(client, mocker):
    info = mocker.patch.object(ASM.demisto, "info")
    _send_pages(client, mocker, LAST_PAGE)
    pending = _pending_walk("2025-03-01T00:00:00Z", "OLD", high="2025-04-16T10:00:00Z", served=6, total=6)
    next_run, _ = _fetcher(ASM.IssueFetcher, client, last_run=pending).fetch()
    assert _feed_state(next_run)["walk"] is None
    info.assert_not_called()


# A scan stamps every look-alike domain, and every issue it detects again, with the second it ran at. The records
# behind a pending walk's cursor then sit above it, and a request from the cursor answers the empty page.
FIRST_SCAN = "2025-04-17T03:00:00+00:00"
SECOND_SCAN = "2025-04-17T09:00:00+00:00"


def _page(served, total, cursor, records):
    """A feed page as the API serves it: `records`, the cumulative count and the cursor."""
    return {"count": f"{served} of {total}", "items": records, "seqUpdate": cursor}


def _look_alike(number, last_seen):
    return dict(_flat_asset_record("typosq"), id=f"typosq-{number}", asset=f"look-alike-{number}.example", lastSeen=last_seen)


def _cluster_issue(name, last_seen):
    return dict(_issue_record(), id=f"issue-{name}", firstSeen="2025-04-10T03:00:00+00:00", lastSeen=last_seen)


def _fetch_in_a_row(fetcher_cls, client, last_run, settings, nows):
    """Fetch once at each instant of `nows`; return the last `lastRun`, each fetch's emitted IDs and each watermark."""
    emitted, watermarks = [], []
    for now in nows:
        last_run, incidents = _fetcher(fetcher_cls, client, last_run=last_run, settings=settings, now=now).fetch()
        emitted.append([incident["dbotMirrorId"] for incident in incidents])
        watermarks.append(_feed_state(last_run, fetcher_cls.parser.COLLECTION).get("watermark"))
    return last_run, emitted, watermarks


def test_a_scan_that_moves_every_look_alike_domain_behind_a_pending_walk_closes_the_walk(client, mocker):
    """The walk the scan left without records closes; the walk from the watermark reads the domain the first never reached."""
    mocker.patch.object(ASM.demisto, "info")
    first = [_look_alike(number, FIRST_SCAN) for number in (1, 2, 3)]
    second = [_look_alike(number, SECOND_SCAN) for number in (1, 2, 3)]
    send = _send_pages(
        client,
        mocker,
        _page(2, 3, 1744858800000002, first[:2]),
        {"count": "0 of 0", "items": []},
        _page(2, 3, 1744880400000002, second[:2]),
        _page(3, 3, 1744880400000003, second[2:]),
        {"count": "0 of 0", "items": []},
        {"count": "3 of 3", "items": []},
    )
    settings = _settings(filters=ASM.FetchFilters(asset_types=["typosq"]), api_page_size=2)
    last_run, emitted, watermarks = _fetch_in_a_row(ASM.AssetFetcher, client, {}, settings, [NOW] * 6)

    assert [(call.kwargs["json"]["dateFrom"], call.kwargs["json"].get("seqUpdate")) for call in send.call_args_list] == [
        ("2025-04-14T12:00:00Z", None),
        ("2025-04-14T12:00:00Z", 1744858800000002),
        ("2025-04-17T03:00:01Z", None),
        ("2025-04-17T03:00:01Z", 1744880400000002),
        ("2025-04-17T09:00:01Z", None),
        ("2025-04-17T03:00:01Z", 1744880400000003),
    ]
    assert emitted == [["typosq-1", "typosq-2"], [], [], ["typosq-3"], [], []]
    assert watermarks == [None, *["2025-04-17T03:00:00Z"] * 4, "2025-04-17T09:00:00Z"]
    assert _feed_state(last_run, ASM.Collection.ASSETS)["walk"] is None


def test_a_scan_that_detects_an_issue_cluster_again_behind_a_pending_walk_lets_the_full_rewalk_start(client, mocker):
    """The walk closes, the issue it never reached is read from the watermark, and the next full re-walk starts when due."""
    mocker.patch.object(ASM.demisto, "info")
    first = [_cluster_issue(name, FIRST_SCAN) for name in "ab"]
    second = [_cluster_issue(name, SECOND_SCAN) for name in "abc"]
    last_run = {
        ASM.LastRunKey.FEEDS: {
            "company-id-1": {
                ASM.Collection.ISSUES: {
                    "watermark": "2025-04-16T03:00:00Z",
                    "floor": "2025-04-01T00:00:00Z",
                    "last_full_walk": NOW - 23 * ASM.SECONDS_IN_HOUR,
                    "walk": {
                        "date_from": "2025-04-16T03:00:01Z",
                        "full": False,
                        "cursor": 1744858800000002,
                        "high": "2025-04-17T03:00:00Z",
                        "pages": 1,
                        "total": 3,
                        "served": 2,
                    },
                }
            }
        },
        ASM.IssueParser.SEEN_CACHE_KEY: _seen("company-id-1", *(_fetched(ASM.IssueParser, record) for record in first)),
    }
    send = _send_pages(
        client,
        mocker,
        {"count": "0 of 0", "items": []},
        _page(2, 3, 1744880400000002, second[:2]),
        _page(3, 3, 1744880400000003, second[2:]),
        {"count": "0 of 0", "items": []},
        {"count": "3 of 3", "items": []},
        _page(2, 3, 1744880400000002, second[:2]),
    )
    settings = _settings(api_page_size=2)
    last_run, emitted, watermarks = _fetch_in_a_row(
        ASM.IssueFetcher, client, last_run, settings, [NOW] * 5 + [NOW + ASM.SECONDS_IN_HOUR]
    )

    assert emitted == [[], [], ["issue-c"], [], [], []]
    assert watermarks == [*["2025-04-17T03:00:00Z"] * 4, *["2025-04-17T09:00:00Z"] * 2]
    # The sixth fetch comes 24 hours after the last full re-walk ended: it starts from the floor.
    assert [(call.kwargs["json"]["dateFrom"], call.kwargs["json"].get("seqUpdate")) for call in send.call_args_list] == [
        ("2025-04-16T03:00:01Z", 1744858800000002),
        ("2025-04-17T03:00:01Z", None),
        ("2025-04-17T03:00:01Z", 1744880400000002),
        ("2025-04-17T09:00:01Z", None),
        ("2025-04-17T03:00:01Z", 1744880400000003),
        ("2025-04-01T00:00:00Z", None),
    ]
    assert _feed_state(last_run)["walk"]["full"] is True


def _feed_of(*records):
    """A feed that answers a window with its records by last-seen time, on one page, then with the empty last page."""

    def answer(**request):
        body = request["json"]
        start = ASM.FeedDate.parse(body["dateFrom"])
        inside = [record for record in records if ASM.FeedDate.parse(record["lastSeen"]) >= start]
        count = f"{len(inside)} of {len(inside)}"
        if body.get("seqUpdate") or not inside:
            return {"count": count, "items": []}
        return {"count": count, "items": inside, "seqUpdate": 1744858800000000}

    return answer


@pytest.mark.parametrize(
    "overlap,date_from,read_again",
    [(0, "2025-04-17T03:00:01Z", 0), (10, "2025-04-17T02:50:00Z", 3)],
    ids=["no-overlap", "ten-minutes"],
)
def test_a_cluster_on_the_second_of_the_watermark_is_read_again_only_within_an_overlap(
    client, mocker, overlap, date_from, read_again
):
    """A scan stamps the records it observes with the second it ran at, so the watermark is the second of the whole cluster."""
    mocker.patch("ciaops.generators.asm.time.sleep")
    send = mocker.patch.object(
        client.poller, "send_request", side_effect=_feed_of(*(_cluster_issue(name, FIRST_SCAN) for name in "abc"))
    )
    settings = _settings(window_overlap_minutes=overlap, max_requests=3)
    last_run, first = _fetcher(ASM.IssueFetcher, client, settings=settings).fetch()
    fetcher = _fetcher(ASM.IssueFetcher, client, last_run=last_run, settings=settings)
    next_run, again = fetcher.fetch()

    assert [incident["dbotMirrorId"] for incident in first] == ["issue-a", "issue-b", "issue-c"]
    assert send.call_args_list[2].kwargs["json"]["dateFrom"] == date_from
    assert (again, fetcher.builder.skipped_dedup) == ([], read_again)
    assert _feed_state(next_run)["watermark"] == "2025-04-17T03:00:00Z"


# A full re-walk from the floor read NEWEST_PAGE at an earlier fetch; MIDDLE_PAGE and OLDER_PAGE are left.
MIDDLE_PAGE = _issue_page(4, 6, 1744700000000000, "2025-04-16T08:00:00+00:00", "2025-04-15T20:00:00+00:00")
# The head of the feed meanwhile: a record new since the re-walk started, then the newest record it read, seen again.
FRESH_RECORD = dict(
    _issue_record(), id="issue-fresh", lastSeen="2025-04-17T11:45:00+00:00", firstSeen="2025-04-17T11:45:00+00:00"
)
SEEN_AGAIN = dict(NEWEST_PAGE["items"][0], lastSeen="2025-04-17T11:30:00+00:00")
HEAD_PAGE = {"count": "2 of 2", "items": [FRESH_RECORD, SEEN_AGAIN], "seqUpdate": 1744887600000000}


def _pending_rewalk(**walk):
    """A `lastRun` whose full re-walk of company-id-1's issues read NEWEST_PAGE at an earlier fetch, which cached its records."""
    last_run = json.loads(json.dumps(SETTLED_AT_APRIL_10))
    state = last_run[ASM.LastRunKey.FEEDS]["company-id-1"][ASM.Collection.ISSUES]
    state["last_full_walk"] = NOW - 25 * ASM.SECONDS_IN_HOUR
    state["walk"] = {
        "date_from": "2025-04-01T00:00:00Z",
        "full": True,
        "cursor": NEWEST_PAGE["seqUpdate"],
        "high": "2025-04-17T11:00:00Z",
        "pages": 1,
        "total": 6,
        "served": 2,
        **walk,
    }
    last_run[ASM.IssueParser.SEEN_CACHE_KEY] = _seen(
        "company-id-1", *(_fetched(ASM.IssueParser, record) for record in NEWEST_PAGE["items"])
    )
    return last_run


def test_a_record_that_appears_while_a_full_rewalk_is_pending_is_emitted_by_the_next_fetch(client, mocker):
    """The head of the feed is read first, from the second after the newest instant the pair knows; the re-walk takes the rest."""
    send = _send_pages(client, mocker, HEAD_PAGE, MIDDLE_PAGE, OLDER_PAGE)
    next_run, incidents = _fetcher(
        ASM.IssueFetcher, client, last_run=_pending_rewalk(), settings=_settings(max_requests=3)
    ).fetch()

    assert [incident["dbotMirrorId"] for incident in incidents] == [
        "issue-fresh",
        "issue-2025-04-16T08",
        "issue-2025-04-15T20",
        "issue-2025-04-15T09",
        "issue-2025-04-14T09",
    ]
    assert [(call.kwargs["json"]["dateFrom"], call.kwargs["json"].get("seqUpdate")) for call in send.call_args_list] == [
        ("2025-04-17T11:00:01Z", None),
        ("2025-04-01T00:00:00Z", NEWEST_PAGE["seqUpdate"]),
        ("2025-04-01T00:00:00Z", MIDDLE_PAGE["seqUpdate"]),
    ]
    walk = _feed_state(next_run)["walk"]
    # The record on the head page is not the walk's: its instant does not become the walk's newest.
    assert (walk["cursor"], walk["pages"], walk["high"]) == (OLDER_PAGE["seqUpdate"], 3, "2025-04-17T11:00:00Z")


def test_with_one_request_per_fetch_the_fetches_alternate_between_the_walk_and_the_head(client, mocker):
    send = _send_pages(client, mocker, MIDDLE_PAGE, HEAD_PAGE, OLDER_PAGE, HEAD_PAGE, LAST_PAGE)
    last_run, emitted = _pending_rewalk(), []
    for _ in range(5):
        last_run, incidents = _fetcher(ASM.IssueFetcher, client, last_run=last_run, settings=_settings(max_requests=1)).fetch()
        emitted.append([incident["dbotMirrorId"] for incident in incidents])

    assert [call.kwargs["json"].get("seqUpdate") for call in send.call_args_list] == [
        NEWEST_PAGE["seqUpdate"],
        None,
        MIDDLE_PAGE["seqUpdate"],
        None,
        OLDER_PAGE["seqUpdate"],
    ]
    assert emitted == [
        ["issue-2025-04-16T08", "issue-2025-04-15T20"],
        ["issue-fresh"],
        ["issue-2025-04-15T09", "issue-2025-04-14T09"],
        [],
        [],
    ]
    state = _feed_state(last_run)
    assert (state["walk"], state["watermark"], state["last_full_walk"]) == (None, "2025-04-17T11:00:00Z", NOW)


@pytest.mark.parametrize(
    "max_requests,budget,deadline,stored",
    [(1, 200, None, {"head_due": True}), (2, 1, None, {}), (2, 200, 0.0, {})],
    ids=["one-request-per-fetch", "budget-reached", "time-spent"],
)
def test_reading_the_head_of_the_feed_moves_nothing_the_pair_keeps(client, mocker, max_requests, budget, deadline, stored):
    """A fetch that reads the head page and no page of the walk leaves the walk at its cursor."""
    mocker.patch.object(ASM.time, "monotonic", return_value=1.0)
    send = _send_pages(client, mocker, HEAD_PAGE)
    last_run = _pending_rewalk(**stored)
    next_run, incidents = _fetcher(
        ASM.IssueFetcher,
        client,
        last_run=last_run,
        settings=_settings(max_requests=max_requests),
        budget=ASM.FetchBudget(budget),
        deadline=deadline,
    ).fetch()

    assert send.call_count == 1
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-fresh"]
    pair = _feed_state(last_run)
    assert _feed_state(next_run) == {**pair, "walk": {**pair["walk"], "head_due": False, "widened": False}}


@pytest.mark.parametrize(
    "last_run,settings,date_from,cursor",
    [
        (
            _pending_rewalk(),
            _settings(skip_updated_incidents=False, max_requests=3),
            "2025-04-01T00:00:00Z",
            NEWEST_PAGE["seqUpdate"],
        ),
        (SETTLED_AT_APRIL_10, _settings(max_requests=3), "2025-04-10T00:00:01Z", None),
        (_pending_walk("2025-03-01T00:00:00Z", "CURSOR-1"), _settings(max_requests=3), "2025-03-01T00:00:00Z", "CURSOR-1"),
        (
            _pending_rewalk(),
            _settings(read_feed_head=False, max_requests=3),
            "2025-04-01T00:00:00Z",
            NEWEST_PAGE["seqUpdate"],
        ),
    ],
    ids=["deduplication-off", "incremental-walk", "no-head-instant", "head-reading-off"],
)
def test_the_head_of_the_feed_is_read_only_before_a_pending_walk_with_deduplication_and_a_known_instant(
    client, mocker, last_run, settings, date_from, cursor
):
    """Without deduplication the head page would be emitted again on every fetch; a new walk reads the head itself."""
    generator = mocker.patch.object(client, "create_collection_generator", side_effect=lambda **_: _portions(OLDER_PAGE))
    _fetcher(ASM.IssueFetcher, client, last_run=last_run, settings=settings).fetch()
    assert [(call.kwargs["request_params"].date_from, call.kwargs["sequpdate"]) for call in generator.call_args_list] == [
        (date_from, cursor)
    ]


def test_with_the_head_of_the_feed_off_a_pending_walk_takes_every_request_of_every_fetch(client, mocker):
    send = _send_pages(client, mocker, MIDDLE_PAGE, OLDER_PAGE, LAST_PAGE)
    settings = _settings(max_requests=1, read_feed_head=False)
    last_run = _pending_rewalk()
    walks = []
    for _ in range(3):
        last_run, _ = _fetcher(ASM.IssueFetcher, client, last_run=last_run, settings=settings).fetch()
        walks.append(_feed_state(last_run)["walk"])

    assert [call.kwargs["json"].get("seqUpdate") for call in send.call_args_list] == [
        NEWEST_PAGE["seqUpdate"],
        MIDDLE_PAGE["seqUpdate"],
        OLDER_PAGE["seqUpdate"],
    ]
    assert [walk["head_due"] for walk in walks[:2]] == [False, False]
    assert (walks[2], _feed_state(last_run)["watermark"]) == (None, "2025-04-17T11:00:00Z")


def test_the_head_of_the_feed_is_read_unless_the_instance_turns_it_off():
    assert ASM.FetchSettings.from_params({}).read_feed_head is True
    assert ASM.FetchSettings.from_params({"read_feed_head": "false"}).read_feed_head is False
    with pytest.raises(
        ASM.ConfigurationError, match=re.escape("`Read the head of the feed` must be `true` or `false`; got 'sometimes'.")
    ):
        ASM.FetchSettings.from_params({"read_feed_head": "sometimes"})


def test_a_failed_head_read_is_logged_and_the_pending_walk_goes_on(client, mocker):
    """The fetch does not fail: the walk reads its pages with the requests left."""
    logged = mocker.patch.object(ASM.demisto, "error")
    _send_pages(client, mocker, ASM.ConnectionException("HTTP 500: busy"), MIDDLE_PAGE, OLDER_PAGE)
    fetcher = _fetcher(ASM.IssueFetcher, client, last_run=_pending_rewalk(), settings=_settings(max_requests=3))
    next_run, incidents = fetcher.fetch()

    assert fetcher.failure is None
    assert [call.args[0] for call in logged.call_args_list] == [
        "[GIBASM][fetch-incidents][company-id-1/issues/updated] the head of the feed could not be read; "
        "the pending walk goes on: HTTP 500: busy"
    ]
    assert len(incidents) == 4
    assert _feed_state(next_run)["walk"]["cursor"] == OLDER_PAGE["seqUpdate"]


def test_a_head_page_the_sdk_cannot_read_is_logged_and_the_pending_walk_goes_on(client, mocker):
    """The SDK raises ParserException on an answer that is not a JSON object; the head page is optional, the walk is not."""
    logged = mocker.patch.object(ASM.demisto, "error")
    _send_pages(client, mocker, ["not", "an", "object"], MIDDLE_PAGE, OLDER_PAGE)
    fetcher = _fetcher(ASM.IssueFetcher, client, last_run=_pending_rewalk(), settings=_settings(max_requests=3))
    next_run, incidents = fetcher.fetch()
    assert fetcher.failure is None
    assert len(incidents) == 4
    assert (
        logged.call_args_list[0]
        .args[0]
        .startswith("[GIBASM][fetch-incidents][company-id-1/issues/updated] the head of the feed could not be read; ")
    )
    assert _feed_state(next_run)["walk"]["cursor"] == OLDER_PAGE["seqUpdate"]


@pytest.mark.parametrize(
    "overlap,head_from", [(0, "2025-04-17T11:00:01Z"), (30, "2025-04-17T10:30:00Z")], ids=["no-overlap", "half-an-hour"]
)
def test_the_head_of_the_feed_starts_where_the_window_overlap_puts_it(client, mocker, overlap, head_from):
    """The head page's window starts from the later of the watermark and the pending walk's newest instant, as a walk's does."""
    generator = mocker.patch.object(client, "create_collection_generator", side_effect=lambda **_: _portions())
    settings = _settings(window_overlap_minutes=overlap, max_requests=3)
    _fetcher(ASM.IssueFetcher, client, last_run=_pending_rewalk(), settings=settings).fetch()
    assert generator.call_args_list[0].kwargs["request_params"].date_from == head_from


def test_the_head_of_the_feed_starts_from_the_watermark_when_the_pending_walk_has_no_newest_instant(client, mocker):
    generator = mocker.patch.object(client, "create_collection_generator", side_effect=lambda **_: _portions())
    last_run = _pending_walk("2025-03-01T00:00:00Z", "CURSOR-1")
    last_run[ASM.LastRunKey.FEEDS]["company-id-1"][ASM.Collection.ISSUES]["watermark"] = "2025-04-10T00:00:00Z"
    _fetcher(ASM.IssueFetcher, client, last_run=last_run, settings=_settings(max_requests=3)).fetch()
    assert [(call.kwargs["request_params"].date_from, call.kwargs["sequpdate"]) for call in generator.call_args_list] == [
        ("2025-04-10T00:00:01Z", None),
        ("2025-03-01T00:00:00Z", "CURSOR-1"),
    ]


def test_the_head_page_never_gives_the_watermark_of_a_walk_whose_own_pages_carried_no_record(client, mocker):
    """The clock stands in for a completed walk's newest instant only when the walk itself emitted records without one."""
    last_run = _pending_walk("2025-03-01T00:00:00Z", NEWEST_PAGE["seqUpdate"])
    last_run[ASM.LastRunKey.FEEDS]["company-id-1"][ASM.Collection.ISSUES]["watermark"] = "2025-04-10T00:00:00Z"
    _send_pages(client, mocker, HEAD_PAGE, LAST_PAGE)
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, last_run=last_run, settings=_settings(max_requests=3)).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-fresh", "issue-2025-04-17T11"]
    state = _feed_state(next_run)
    assert (state["walk"], state["watermark"]) == (None, "2025-04-10T00:00:00Z")


def test_a_walk_request_that_fails_after_the_head_page_keeps_what_the_head_page_gave(client, mocker):
    """The head page is a page the fetch has read, so a failed request keeps it as it keeps any page read before."""
    send = _send_pages(client, mocker, HEAD_PAGE, ASM.ConnectionException("HTTP 500: busy"))
    fetcher = _fetcher(ASM.IssueFetcher, client, last_run=_pending_rewalk(), settings=_settings(max_requests=3))
    next_run, incidents = fetcher.fetch()

    assert send.call_count == 2
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-fresh"]
    assert _feed_state(next_run)["walk"]["cursor"] == NEWEST_PAGE["seqUpdate"]
    assert fetcher.failure == "ASM fetch (company-id-1/issues/updated) failed: HTTP 500: busy"


@pytest.mark.parametrize("delivery", [ASM.IncidentDelivery.UPDATES, ASM.IncidentDelivery.ONCE], ids=["updates", "once"])
def test_a_record_the_head_of_the_feed_emitted_is_not_emitted_again_by_later_walks(client, mocker, delivery):
    """The completed re-walk promotes only its own newest instant, so the walk after it reads the record again."""
    end_of_the_head = {"count": "2 of 2", "items": []}
    _send_pages(client, mocker, HEAD_PAGE, MIDDLE_PAGE, OLDER_PAGE, HEAD_PAGE, LAST_PAGE, HEAD_PAGE, end_of_the_head)
    settings = _settings(delivery=delivery, max_requests=3)
    last_run, emitted, watermarks = _pending_rewalk(), [], []
    for _ in range(3):
        last_run, incidents = _fetcher(ASM.IssueFetcher, client, last_run=last_run, settings=settings).fetch()
        emitted.append([incident["dbotMirrorId"] for incident in incidents])
        watermarks.append(_feed_state(last_run)["watermark"])

    assert emitted == [
        ["issue-fresh", "issue-2025-04-16T08", "issue-2025-04-15T20", "issue-2025-04-15T09", "issue-2025-04-14T09"],
        [],
        [],
    ]
    # The re-walk completes at the second fetch; the incremental walk at the third reads the head page again.
    assert watermarks == ["2025-04-10T00:00:00Z", "2025-04-17T11:00:00Z", "2025-04-17T11:45:00Z"]


def test_the_summary_line_counts_the_head_of_the_feed_and_a_debug_line_says_what_it_gave(client, mocker):
    debug = mocker.patch.object(ASM.demisto, "debug")
    _send_pages(client, mocker, HEAD_PAGE, MIDDLE_PAGE)
    _fetcher(ASM.IssueFetcher, client, last_run=_pending_rewalk(), settings=_settings(max_requests=2)).fetch()
    tag = "[GIBASM][fetch-incidents][company-id-1/issues/updated]"
    assert [call.args[0] for call in debug.call_args_list] == [
        f"{tag} head of the feed from 2025-04-17T11:00:01Z: read=2 emitted=1",
        f"{tag} emitted=3 deduplicated=1 missing_id=0 filtered=0 budget_reached=False requests=2 full_walk=True "
        "completed=False stalled=False date_from=2025-04-01T00:00:00Z watermark=2025-04-10T00:00:00Z",
    ]


@pytest.mark.parametrize(
    "max_requests,stored,pauses", [(3, {}, 2), (1, {"head_due": True}, 0)], ids=["walk-follows", "head-only"]
)
def test_the_head_page_is_paced_like_any_page(client, mocker, max_requests, stored, pauses):
    """The delay follows the head page when the walk requests a page after it."""
    sleep = mocker.patch.object(ASM.time, "sleep")
    mocker.patch.object(
        client, "create_collection_generator", side_effect=[_portions(HEAD_PAGE), _portions(MIDDLE_PAGE, OLDER_PAGE)]
    )
    settings = _settings(limits=ASM.RequestLimits(request_delay=1.5), max_requests=max_requests)
    _fetcher(ASM.IssueFetcher, client, last_run=_pending_rewalk(**stored), settings=settings).fetch()
    assert sleep.call_args_list == [mocker.call(1.5)] * pauses


def test_fetch_dedup_skips_only_unchanged_records(client, mocker, options):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    _, incidents = _fetcher(
        ASM.IssueFetcher,
        client,
        last_run={ASM.IssueParser.SEEN_CACHE_KEY: _seen("company-id-1", _fetched(ASM.IssueParser, _issue_record()))},
    ).fetch()

    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-2"]


def test_fetch_dedup_re_emits_a_record_whose_content_moved(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    _, incidents = _fetcher(
        ASM.IssueFetcher,
        client,
        last_run={ASM.IssueParser.SEEN_CACHE_KEY: {"company-id-1": {"issue-id-1": f"0000000000000000:{TODAY}"}}},
    ).fetch()

    assert "issue-id-1" in [incident["dbotMirrorId"] for incident in incidents]


def test_dedup_cache_is_scoped_per_company(client, mocker, options):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    _, incidents = _fetcher(
        ASM.IssueFetcher,
        client,
        company_id="company-id-2",
        last_run={ASM.IssueParser.SEEN_CACHE_KEY: _seen("company-id-1", _fetched(ASM.IssueParser, _issue_record()))},
    ).fetch()

    assert "issue-id-1" in [incident["dbotMirrorId"] for incident in incidents]


def test_budget_stops_between_pages_not_inside_one(client, mocker):
    """Stopping mid-page would move the walk past records never emitted."""
    second_page = dict(ISSUES_RESPONSE, seqUpdate="SECOND")
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE, second_page))
    budget = ASM.FetchBudget(1)
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, budget=budget, settings=_settings(max_requests=3)).fetch()

    # The first page is drained in full, and only then does the budget stop the loop.
    assert len(incidents) == 2
    assert budget.exhausted
    assert _feed_state(next_run)["walk"]["cursor"] == ISSUES_RESPONSE["seqUpdate"]


@pytest.mark.parametrize("max_requests,pauses", [(3, 2), (1, 0)])
def test_the_delay_follows_every_page_the_walk_continues_after(client, mocker, max_requests, pauses):
    """The generator requests the next page when it is advanced; a walk stopped by its request limit asks for none."""
    sleep = mocker.patch.object(ASM.time, "sleep")
    second_page = dict(ISSUES_RESPONSE, seqUpdate="SECOND")
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE, second_page))
    limits = ASM.RequestLimits(request_delay=1.5)
    _fetcher(ASM.IssueFetcher, client, settings=_settings(limits=limits, max_requests=max_requests)).fetch()
    assert sleep.call_args_list == [mocker.call(1.5)] * pauses


def test_fetch_requires_a_company(client):
    with pytest.raises(ASM.DemistoException, match="Company IDs"):
        _fetcher(ASM.IssueFetcher, client, company_id="")


def test_fetch_reports_an_sdk_failure_in_the_integration_s_terms(client, mocker):
    """The SDK's generator sends its first request when it is first advanced, inside the walk."""
    _send_pages(client, mocker, ASM.ConnectionException("HTTP 403: Something is wrong with your account."))
    with pytest.raises(ASM.ApiError, match=r"^ASM fetch \(company-id-1/issues/updated\) failed: HTTP 403: .* company ID"):
        _fetcher(ASM.IssueFetcher, client).fetch()


def test_fetch_reports_a_failure_inside_the_walk_in_the_integration_s_terms(client, mocker):
    def failing():
        raise ASM.ParserException("bad page")
        yield  # unreachable; makes failing() a generator

    mocker.patch.object(client, "create_collection_generator", return_value=failing())
    with pytest.raises(ASM.DemistoException, match="issues/updated\\) failed: bad page"):
        _fetcher(ASM.IssueFetcher, client).fetch()


def test_fetch_incidents_covers_every_company(client, mocker):
    set_last_run, emitted = _run_fetch_incidents(client, mocker, {"companyId": "company-a,company-b"})
    assert len(emitted.call_args.args[0]) == 4
    assert set(set_last_run.call_args.args[0][ASM.LastRunKey.FEEDS]) == {"company-a", "company-b"}


def test_budget_stops_the_next_target_in_fetch_incidents(client, mocker):
    _, emitted = _run_fetch_incidents(client, mocker, {"companyId": "company-a,company-b", "max_incidents_per_fetch": "1"})
    # company-a drains one page; company-b is not started.
    assert len(emitted.call_args.args[0]) == 2


def test_the_budget_adds_up_across_targets(client, mocker):
    """Two incidents each against a budget of three: the third company is not started."""
    calls = []

    def generator(collection_name, request_params, sequpdate):
        calls.append(request_params.company_id)
        return _portions(ISSUES_RESPONSE)

    _run_fetch_incidents(client, mocker, {"companyId": "a,b,c", "max_incidents_per_fetch": "3"}, generator=generator)
    assert calls == ["a", "b"]


def test_a_request_that_fails_after_a_page_keeps_what_was_read(client, mocker):
    """The pages read before the failure are emitted, and the walk stays on the page that failed."""
    send = _send_pages(client, mocker, NEWEST_PAGE, ASM.ConnectionException("HTTP 500: busy"))
    fetcher = _fetcher(ASM.IssueFetcher, client, last_run=SETTLED_AT_APRIL_10, settings=_settings(max_requests=6))
    next_run, incidents = fetcher.fetch()

    assert send.call_count == 2
    assert len(incidents) == 2
    assert _feed_state(next_run)["walk"]["cursor"] == NEWEST_PAGE["seqUpdate"]
    assert fetcher.failure == "ASM fetch (company-id-1/issues/updated) failed: HTTP 500: busy"


def test_a_target_whose_request_failed_after_a_page_counts_as_failed_and_keeps_its_incidents(client, mocker):
    """An error entry could cost the incidents just handed over, which the cache already holds; the failure is logged instead."""
    logged = mocker.patch.object(ASM.demisto, "error")
    _send_pages(client, mocker, NEWEST_PAGE, ASM.ConnectionException("HTTP 500: busy"))
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    _run_fetch_cycle(client, {"companyId": "company-id-1", "rate_limit_delay": "0", "max_fetch": "3"})
    assert len(emitted.call_args.args[0]) == 2
    assert _feed_state(set_last_run.call_args.args[0])["walk"]["cursor"] == NEWEST_PAGE["seqUpdate"]
    lines = [call.args[0] for call in logged.call_args_list]
    assert (
        "[GIBASM][fetch-incidents] company-id-1/issues/updated failed, continuing: "
        "ASM fetch (company-id-1/issues/updated) failed: HTTP 500: busy"
    ) in lines
    assert lines[-1] == (
        "[GIBASM][fetch-incidents] Every ASM fetch target failed in this iteration: company-id-1/issues/updated: "
        "ASM fetch (company-id-1/issues/updated) failed: HTTP 500: busy; the 2 incident(s) read before are delivered"
    )


def test_a_fetch_fails_only_when_every_target_failed_and_none_delivered_an_incident(client, mocker):
    """Two targets: one delivers its first page and then fails, the other fails outright; the incidents are delivered."""
    mocker.patch.object(ASM.demisto, "error")

    def a_page_then_a_failure():
        yield _Portion(ISSUES_RESPONSE)
        raise ASM.ConnectionException("HTTP 500: busy")

    def generator(collection_name, request_params, sequpdate):
        if collection_name == ASM.Collection.ASSETS:
            raise ASM.DemistoException("assets are down")
        return a_page_then_a_failure()

    set_last_run, emitted = _run_fetch_incidents(
        client,
        mocker,
        {"companyId": "company-id-1", "collections_to_fetch": ["issues/updated", "assets/updated"], "max_fetch": "3"},
        generator=generator,
    )
    assert len(emitted.call_args.args[0]) == 2
    set_last_run.assert_called_once()


def test_fetch_incidents_continues_past_one_failing_target(client, mocker):
    logged = mocker.patch.object(ASM.demisto, "error")

    def generator(collection_name, request_params, sequpdate):
        if collection_name == ASM.Collection.LEAKS:
            raise ASM.DemistoException("leaks are down")
        return _portions(ISSUES_RESPONSE)

    set_last_run, emitted = _run_fetch_incidents(
        client,
        mocker,
        {
            "companyId": "company-id-1",
            "collections_to_fetch": ["issues/updated", "leaks/updated"],
            # `leaks/updated` beside `issues/updated` is accepted only when the issue categories leave Leaked Credentials out
            "issue_categories": "SSL/TLS Security, Network Security, Vulnerabilities",
        },
        generator=generator,
    )
    assert len(emitted.call_args.args[0]) == 2
    assert ASM.Collection.ISSUES in set_last_run.call_args.args[0][ASM.LastRunKey.FEEDS]["company-id-1"]
    assert logged.call_args.args[0] == ("[GIBASM][fetch-incidents] company-id-1/leaks/updated failed, continuing: leaks are down")


def test_a_defect_in_one_target_does_not_cost_the_others_their_incidents(client, mocker):
    """An error that is not the integration's own is isolated too, and logged with its traceback."""
    logged = mocker.patch.object(ASM.demisto, "error")

    def generator(collection_name, request_params, sequpdate):
        if request_params.company_id == "company-b":
            return _failing_after()
        return _portions(ISSUES_RESPONSE)

    set_last_run, emitted = _run_fetch_incidents(client, mocker, {"companyId": "company-a,company-b"}, generator=generator)
    assert len(emitted.call_args.args[0]) == 2
    assert set(set_last_run.call_args.args[0][ASM.LastRunKey.FEEDS]) == {"company-a"}
    lines = [call.args[0] for call in logged.call_args_list]
    assert (
        "[GIBASM][fetch-incidents] company-b/issues/updated failed, continuing: RuntimeError: a defect while reading the walk"
    ) in lines
    assert any(line.startswith("[GIBASM][fetch-incidents] company-b/issues/updated: Traceback") for line in lines)


def test_the_seen_cache_is_loaded_once_per_collection(client, mocker):
    loads = mocker.patch.object(ASM.SeenCache, "load", return_value=ASM.SeenCache())
    _run_fetch_incidents(client, mocker, {"companyId": "company-a,company-b,company-c", "skip_updated_incidents": "true"})
    assert loads.call_count == 1


def test_a_fetch_checks_its_settings_once_whatever_the_number_of_targets(client, mocker):
    """`Incidents first fetch` goes through dateparser on every check."""
    checks = mocker.patch.object(ASM.FetchSettings, "validate", autospec=True, side_effect=ASM.FetchSettings.validate)
    _run_fetch_incidents(client, mocker, {"companyId": "company-a,company-b,company-c"})
    assert checks.call_count == 1


def test_an_unusable_first_fetch_value_is_reported(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    with pytest.raises(ASM.ConfigurationError, match="^Invalid `Incidents first fetch` value: 'whenever'"):
        _fetcher(ASM.IssueFetcher, client, settings=_settings(first_fetch_time="whenever")).fetch()


def test_a_relative_first_fetch_counts_back_from_the_fetch_clock(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions())
    next_run, _ = _fetcher(ASM.IssueFetcher, client, settings=_settings(first_fetch_time="3 days")).fetch()
    assert _feed_state(next_run)["floor"] == "2025-04-14T12:00:00Z"


def _stamped_issue(seconds_after_now):
    """A page of one issue whose feed instant is `seconds_after_now` past `NOW`."""
    stamped = ASM.FeedDate.format(datetime.fromtimestamp(NOW + seconds_after_now, tz=UTC))
    return {"count": "1 of 1", "items": [{**ISSUES_FLAT_RESPONSE["items"][0], "lastSeen": stamped}], "seqUpdate": 1}, stamped


@pytest.mark.parametrize("first_fetch", ["now", "0 minutes", "today", "5 minutes"])
def test_a_record_stamped_between_two_fetches_that_read_nothing_is_requested_by_the_second(client, mocker, first_fetch):
    """Counted again at each fetch, `now` would start the walks at 12:00 and then 12:10, missing a record stamped at 12:05."""
    generator = mocker.patch.object(client, "create_collection_generator", return_value=_portions())
    settings = _settings(first_fetch_time=first_fetch, max_requests=3)
    first_run, _ = _fetcher(ASM.IssueFetcher, client, settings=settings).fetch()
    floor = _feed_state(first_run)["floor"]
    assert generator.call_args.kwargs["request_params"].date_from == floor
    assert _feed_state(first_run).get("watermark") is None

    page, stamped = _stamped_issue(300)
    generator.return_value = _portions(page)
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, last_run=first_run, settings=settings, now=NOW + 600).fetch()

    assert generator.call_args.kwargs["request_params"].date_from == floor
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-1"]
    assert (_feed_state(next_run)["floor"], _feed_state(next_run)["watermark"]) == (floor, stamped)


def test_a_pair_that_read_no_record_keeps_its_floor_over_many_empty_fetches(client, mocker):
    generator = mocker.patch.object(client, "create_collection_generator", side_effect=lambda **_: _portions())
    settings = _settings(first_fetch_time="now", max_requests=3)
    last_run: dict = {}
    for minutes in (0, 10, 20):
        last_run, _ = _fetcher(ASM.IssueFetcher, client, last_run=last_run, settings=settings, now=NOW + minutes * 60).fetch()
    assert [call.kwargs["request_params"].date_from for call in generator.call_args_list] == ["2025-04-17T12:00:00Z"] * 3
    assert _feed_state(last_run)["floor"] == "2025-04-17T12:00:00Z"


@pytest.mark.parametrize(
    "changed_to,date_from",
    [("3 days", "2025-04-14T12:10:00Z"), ("2025-04-17T12:05:00Z", "2025-04-17T12:00:00Z")],
    ids=["further-back-is-taken", "later-keeps-the-floor"],
)
def test_until_a_pair_reads_a_record_a_first_fetch_that_reaches_further_back_takes_effect(client, mocker, changed_to, date_from):
    """A relative setting only moves later with the clock, so a start before the floor can only be a changed setting."""
    generator = mocker.patch.object(client, "create_collection_generator", side_effect=lambda **_: _portions())
    first_run, _ = _fetcher(ASM.IssueFetcher, client, settings=_settings(first_fetch_time="now")).fetch()
    settings = _settings(first_fetch_time=changed_to)
    next_run, _ = _fetcher(ASM.IssueFetcher, client, last_run=first_run, settings=settings, now=NOW + 600).fetch()
    assert generator.call_args.kwargs["request_params"].date_from == date_from
    assert _feed_state(next_run)["floor"] == date_from


def test_once_a_pair_read_a_record_its_floor_no_longer_follows_the_setting(client, mocker):
    generator = mocker.patch.object(client, "create_collection_generator", return_value=_portions(_stamped_issue(0)[0]))
    first_run, _ = _fetcher(ASM.IssueFetcher, client, settings=_settings(first_fetch_time="now", max_requests=3)).fetch()
    generator.return_value = _portions()
    settings = _settings(first_fetch_time="30 days", max_requests=3, full_rewalk_hours=1)
    later = NOW + 2 * SECONDS_IN_AN_HOUR
    next_run, _ = _fetcher(ASM.IssueFetcher, client, last_run=first_run, settings=settings, now=later).fetch()
    assert generator.call_args.kwargs["request_params"].date_from == "2025-04-17T12:00:00Z"
    assert _feed_state(next_run)["floor"] == "2025-04-17T12:00:00Z"


def test_a_walk_that_emitted_records_without_a_feed_instant_falls_back_to_the_clock(client, mocker):
    debug = mocker.patch.object(ASM.demisto, "debug")
    page = {"count": "1 of 1", "items": [{"id": "issue-x", "status": "Detected", "body": {"asset": "x"}}], "seqUpdate": 1}
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, settings=_settings(max_requests=3)).fetch()
    assert len(incidents) == 1
    assert _feed_state(next_run)["watermark"] == ASM.FeedDate.format(datetime.fromtimestamp(NOW, tz=UTC))
    assert any("watermark set from the clock" in str(call) for call in debug.call_args_list)


def test_a_moving_server_total_is_logged_not_fatal(client, mocker):
    debug = mocker.patch.object(ASM.demisto, "debug")
    first = dict(ISSUES_FLAT_RESPONSE, count="3 of 3")
    second = dict(ISSUES_FLAT_RESPONSE, count="4 of 4", seqUpdate=1)
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(first, second))
    _fetcher(ASM.IssueFetcher, client, settings=_settings(max_requests=3)).fetch()
    assert any("moved from 3 to 4" in str(call) for call in debug.call_args_list)


def test_explicit_company_ids_win(client, mocker):
    discover = mocker.patch.object(client, "list_companies")
    assert _cycle(client, {"companyId": "a, b"}).companies() == ["a", "b"]
    discover.assert_not_called()


def test_company_ids_may_stand_one_per_line(client):
    assert _cycle(client, {"companyId": "company-a\ncompany-b"}).companies() == ["company-a", "company-b"]


def test_a_company_id_typed_twice_is_fetched_once(client, mocker):
    """A second target of the same pair would continue from the first one's state and, without deduplication, re-emit."""
    calls = []

    def generator(collection_name, request_params, sequpdate):
        calls.append(request_params.company_id)
        return _portions(ISSUES_RESPONSE)

    _, emitted = _run_fetch_incidents(
        client, mocker, {"companyId": "company-b, company-a\ncompany-b", "skip_updated_incidents": "false"}, generator=generator
    )
    assert calls == ["company-b", "company-a"]
    assert len(emitted.call_args.args[0]) == 4


def test_a_command_given_a_company_id_twice_reads_the_company_once():
    assert ASM.CommandArgs({"company_id": "company-b, company-a, company-b"}).company_ids() == ["company-b", "company-a"]


def test_company_discovery_requires_the_opt_in(client):
    with pytest.raises(ASM.DemistoException, match="Fetch every available company"):
        _cycle(client, {}).companies()


def test_company_discovery_reads_the_api_and_caches(client, mocker):
    discover = mocker.patch.object(client, "list_companies", return_value=[{"id": "company-a"}, {"id": "company-b"}])
    last_run = {}
    assert _cycle(client, {"fetch_all_companies": "true"}, last_run).companies() == ["company-a", "company-b"]
    assert last_run[ASM.LastRunKey.COMPANIES] == {"ids": ["company-a", "company-b"], "ts": NOW}

    # A second fetch inside the TTL does not call the API again.
    assert _cycle(client, {"fetch_all_companies": "true"}, last_run).companies() == ["company-a", "company-b"]
    discover.assert_called_once()


def test_company_discovery_asks_for_active_companies_only(client, mocker):
    send = mocker.patch.object(client.poller, "send_request", return_value={"items": [{"id": "company-a"}]})
    assert _cycle(client, {"fetch_all_companies": "true"}).companies() == ["company-a"]
    assert send.call_args.kwargs["params"] == {"status": "active"}


@pytest.mark.parametrize("age,calls", [(ASM.FetchCycle.DISCOVERY_TTL_SECONDS - 60, 0), (ASM.FetchCycle.DISCOVERY_TTL_SECONDS, 1)])
def test_company_discovery_refreshes_after_the_ttl_on_the_fetch_clock(client, mocker, age, calls):
    discover = mocker.patch.object(client, "list_companies", return_value=[{"id": "company-a"}])
    last_run = {ASM.LastRunKey.COMPANIES: {"ids": ["cached"], "ts": NOW - age}}
    companies = _cycle(client, {"fetch_all_companies": "true"}, last_run).companies()
    assert discover.call_count == calls
    assert companies == (["company-a"] if calls else ["cached"])


def test_company_discovery_reports_an_empty_grant(client, mocker):
    mocker.patch.object(client, "list_companies", return_value=[])
    with pytest.raises(ASM.DemistoException, match="no active company"):
        _cycle(client, {"fetch_all_companies": "true"}).companies()


def test_collection_selection_defaults_to_issues():
    assert ASM.Collection.selected({}) == [ASM.Collection.ISSUES]
    assert ASM.Collection.selected({"collections_to_fetch": ""}) == [ASM.Collection.ISSUES]


def test_collection_selection_refuses_an_unknown_value():
    with pytest.raises(ASM.ConfigurationError, match="Unknown `Collections to fetch` value"):
        ASM.Collection.selected({"collections_to_fetch": ["issues/updated", "nope"]})


def test_parse_options_read_the_instance_settings():
    options = ASM.ParseOptions.from_params(
        {
            "portal_url": "https://portal.example.com/",
            "portal_link_template": "{base}/x/{id}",
            "severity_mapping": "medium=low",
            "include_raw_evidence": "false",
            "leak_records_mode": "redacted",
            "asset_incident_severity": "medium",
            "asset_name_template": "{asset}",
        },
        BASE_URL,
    )
    assert options.portal.base_url == "https://portal.example.com"
    assert options.severity("medium") == ASM.IncidentSeverity.LOW
    assert options.include_evidence is False
    assert options.disclosure.mode == ASM.LeakRecordsMode.REDACTED
    assert options.asset_severity == ASM.IncidentSeverity.MEDIUM
    assert options.name_template(ASM.Collection.ASSETS) == "{asset}"


def test_parse_options_refuse_an_unknown_disclosure_mode():
    with pytest.raises(ASM.DemistoException, match="Leaked credential rows"):
        ASM.ParseOptions.from_params({"leak_records_mode": "everything"}, BASE_URL)


def test_parse_options_refuse_an_unknown_asset_severity():
    with pytest.raises(ASM.DemistoException, match="Asset incident severity"):
        ASM.ParseOptions.from_params({"asset_incident_severity": "urgent"}, BASE_URL)


def test_asset_severity_defaults_to_following_the_health_label():
    assert ASM.ParseOptions.from_params({}, BASE_URL).asset_severity is None


def test_fetch_settings_read_the_defaults_the_api_needs():
    settings = ASM.FetchSettings.from_params({})
    assert settings.limits == ASM.RequestLimits(page_size_limit=5000, request_delay=1.1)
    assert settings.max_requests == 1
    assert settings.skip_updated_incidents is True
    assert settings.full_rewalk_hours == 24
    assert settings.filters.asset_types == list(ASM.ApiVocabulary.INVENTORY_ASSET_TYPES)
    assert settings.filters.issue_categories == []


def test_fetch_settings_canonicalize_categories():
    settings = ASM.FetchSettings.from_params({"issue_categories": "leaked credentials"})
    assert settings.filters.issue_categories == ["Leaked Credentials"]


def test_test_module_uses_the_companies_endpoint(client, mocker):
    request = mocker.patch.object(client, "request", return_value=COMPANIES_RESPONSE)
    assert ASM.ConnectionTest(client, {}).run() == "ok"
    assert request.call_args.args[0] == ASM.Client.PATH_COMPANIES


def test_test_module_rejects_a_fetch_without_a_company(client, mocker):
    mocker.patch.object(client, "request", return_value=COMPANIES_RESPONSE)
    with pytest.raises(ASM.DemistoException, match="no company is selected"):
        ASM.ConnectionTest(client, {"isFetch": "true"}).run()


@pytest.mark.parametrize("fetches", [True, False], ids=["fetching", "commands-only"])
def test_the_companies_are_checked_only_on_an_instance_that_fetches(client, mocker, fetches):
    mocker.patch.object(client, "request", return_value=COMPANIES_RESPONSE)
    test = ASM.ConnectionTest(client, {"isFetch": str(fetches).lower(), "companyId": "no-such-company"})
    if fetches:
        with pytest.raises(ASM.DemistoException, match="not active for this API key"):
            test.run()
    else:
        assert test.run() == "ok"


def test_test_module_accepts_a_reachable_company(client, mocker):
    mocker.patch.object(client, "request", return_value=COMPANIES_RESPONSE)
    reachable = COMPANIES_RESPONSE["items"][0]["id"]
    params = {"isFetch": "true", "companyId": reachable, "rate_limit_delay": "0", "preprocess_rule_script": "Off"}
    assert ASM.ConnectionTest(client, params).run() == "ok"


@pytest.mark.parametrize("fetches", [True, False], ids=["fetching", "commands-only"])
def test_the_fetch_settings_are_checked_whether_or_not_the_instance_fetches(client, mocker, fetches):
    request = mocker.patch.object(client, "request", return_value=COMPANIES_RESPONSE)
    params = {"isFetch": str(fetches).lower(), "companyId": "any", "max_incidents_per_fetch": "-1"}
    with pytest.raises(ASM.DemistoException, match="`Maximum incidents per fetch` must be 0 or greater"):
        ASM.ConnectionTest(client, params).run()
    request.assert_not_called()


def test_test_module_refuses_an_unreadable_first_fetch(client, mocker):
    """Every fetch would refuse this value when it reads its settings."""
    mocker.patch.object(client, "request", return_value=COMPANIES_RESPONSE)
    reachable = COMPANIES_RESPONSE["items"][0]["id"]
    with pytest.raises(ASM.ConfigurationError, match="Invalid `Incidents first fetch` value: 'whenever you like'"):
        ASM.ConnectionTest(client, {"isFetch": "true", "companyId": reachable, "first_fetch": "whenever you like"}).run()


def test_test_module_refuses_to_double_count_credential_leaks(client, mocker):
    """`leaks/updated` is a view over the Leaked Credentials issues."""
    mocker.patch.object(client, "request", return_value=COMPANIES_RESPONSE)
    reachable = COMPANIES_RESPONSE["items"][0]["id"]
    both = {
        "isFetch": "true",
        "companyId": reachable,
        "collections_to_fetch": ["issues/updated", "leaks/updated"],
        "rate_limit_delay": "0",
        "preprocess_rule_script": "Off",
    }
    with pytest.raises(ASM.DemistoException, match="two incidents per credential leak"):
        ASM.ConnectionTest(client, both).run()
    with pytest.raises(ASM.DemistoException, match="two incidents per credential leak"):
        ASM.ConnectionTest(client, {**both, "issue_categories": "Leaked Credentials, Vulnerabilities"}).run()
    assert ASM.ConnectionTest(client, {**both, "issue_categories": "Vulnerabilities"}).run() == "ok"


def test_list_companies_keeps_the_full_record(tenancy_commands, mocker):
    """`ASMPoller.get_companies` keeps only the id and name of a company; the command reads the list itself."""
    mocker.patch.object(tenancy_commands.client, "request", return_value=COMPANIES_RESPONSE)
    result = tenancy_commands.list_companies(ASM.CommandArgs({}))
    assert {"status", "clientId", "branch", "score", "footprint"} <= set(result.outputs[0])


def test_list_companies_takes_several_statuses_and_a_client(tenancy_commands, mocker):
    send = mocker.patch.object(tenancy_commands.client.poller, "send_request", return_value=COMPANIES_RESPONSE)
    tenancy_commands.list_companies(ASM.CommandArgs({"status": "deleted,Active", "client_id": "client-1"}))
    assert send.call_args.kwargs["params"] == {"status": ["active", "deleted"], "clientId": "client-1"}


def test_several_company_statuses_travel_as_one_query_parameter_each(tenancy_commands, mocker):
    """The API reads a repeated `status`; a comma-joined value is one status it does not know."""
    answer = mocker.Mock(status_code=200, headers={}, encoding="utf-8")
    answer.json.return_value = COMPANIES_RESPONSE
    get = mocker.patch.object(tenancy_commands.client.poller._session, "get", return_value=answer)
    tenancy_commands.list_companies(ASM.CommandArgs({"status": "deleted,Active", "client_id": "client-1"}))
    assert get.call_args.kwargs["params"] == "status=active&status=deleted&clientId=client-1"


def test_get_company_goes_through_the_sdk_and_keeps_the_id(tenancy_commands, mocker):
    mocker.patch.object(
        tenancy_commands.client.poller,
        "get_company",
        return_value={"name": "Company X", "licenseType": "Attack Surface Management"},
    )
    result = tenancy_commands.get_company(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert result.outputs["id"] == "company-id-1"
    assert result.outputs["name"] == "Company X"


def test_get_client_keeps_the_id_the_endpoint_may_omit(tenancy_commands, mocker):
    """`id` is the key every other command joins on; the list carries it, and the single-client record may not."""
    mocker.patch.object(tenancy_commands.client.poller, "get_client", return_value={"name": "Client X"})
    result = tenancy_commands.get_client(ASM.CommandArgs({"client_id": "client-x"}))
    assert result.outputs == {"id": "client-x", "name": "Client X"}
    mocker.patch.object(tenancy_commands.client.poller, "get_client", return_value={"id": "c-1", "name": "Client X"})
    assert tenancy_commands.get_client(ASM.CommandArgs({"client_id": "client-x"})).outputs["id"] == "c-1"


def test_company_logs_are_returned_row_by_row(tenancy_commands, mocker):
    logs = mocker.patch.object(tenancy_commands.client.poller, "get_company_logs", return_value=COMPANY_LOGS_RESPONSE)
    result = tenancy_commands.get_company_logs(
        ASM.CommandArgs({"company_id": "company-id-1", "date_from": "2025-04-01", "date_to": "2025-04-30"})
    )
    assert logs.call_args.args == ("company-id-1", "2025-04-01", "2025-04-30")
    assert result.outputs[0]["action"] == "change status"
    assert result.outputs[0]["companyId"] == "company-id-1"
    # Two actions in the same second, in two companies, are two context entries.
    assert result.outputs_key_field == ["companyId", "timestamp", "action"]


def test_the_log_commands_take_an_incident_timestamp_as_its_day(tenancy_commands, mocker):
    """The log endpoints take a day only; an incident field carries an instant."""
    company = mocker.patch.object(tenancy_commands.client.poller, "get_company_logs", return_value=COMPANY_LOGS_RESPONSE)
    user = mocker.patch.object(tenancy_commands.client.poller, "get_user_logs", return_value=USER_LOGS_RESPONSE)
    window = {"date_from": "2025-04-01T23:30:00-02:00", "date_to": "2025-04-30T10:00:00Z"}
    tenancy_commands.get_company_logs(ASM.CommandArgs({"company_id": "company-id-1", **window}))
    tenancy_commands.get_user_logs(ASM.CommandArgs(window))
    assert company.call_args.args == ("company-id-1", "2025-04-02", "2025-04-30")
    assert user.call_args.args == ("2025-04-02", "2025-04-30")
    with pytest.raises(ASM.ConfigurationError, match="date_from"):
        tenancy_commands.get_user_logs(ASM.CommandArgs({"date_from": "last week"}))
    # An unset incident date field renders as the year 1.
    with pytest.raises(ASM.ConfigurationError, match="^Invalid date_from '0001-01-01T00:00:00Z': use YYYY-MM-DD.$"):
        tenancy_commands.get_user_logs(ASM.CommandArgs({"date_from": "0001-01-01T00:00:00Z"}))


def test_user_logs_need_only_a_start_date(tenancy_commands, mocker):
    logs = mocker.patch.object(tenancy_commands.client.poller, "get_user_logs", return_value=USER_LOGS_RESPONSE)
    result = tenancy_commands.get_user_logs(ASM.CommandArgs({"date_from": "2025-04-01"}))
    assert logs.call_args.args == ("2025-04-01", None)
    assert result.outputs[0]["value"]["x_real_ip"] == "[masked]"
    assert result.outputs_key_field == ["timestamp", "action"]


def test_partners_and_clients_go_through_the_sdk(tenancy_commands, mocker):
    mocker.patch.object(
        tenancy_commands.client.poller, "get_partners", return_value={"count": 1, "items": [{"id": "p1", "name": "Partner"}]}
    )
    mocker.patch.object(
        tenancy_commands.client.poller, "get_clients", return_value={"count": 1, "items": [{"id": "c1", "name": "Client"}]}
    )
    mocker.patch.object(
        tenancy_commands.client.poller, "get_client", return_value={"id": "c1", "name": "Client", "status": "paid"}
    )
    assert tenancy_commands.list_partners(ASM.CommandArgs({})).outputs == [{"id": "p1", "name": "Partner"}]
    assert tenancy_commands.list_clients(ASM.CommandArgs({})).outputs == [{"id": "c1", "name": "Client"}]
    assert tenancy_commands.get_client(ASM.CommandArgs({"client_id": "c1"})).outputs["status"] == "paid"


def test_list_issues_returns_parsed_records_and_the_cursor(issue_commands, mocker):
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_FLAT_RESPONSE)
    main, paging = issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert [item["id"] for item in main.outputs] == ["issue-id-1", "issue-id-3", "issue-id-2"]
    assert paging.outputs["seqUpdate"] == ISSUES_FLAT_RESPONSE["seqUpdate"]
    assert paging.outputs["company_id"] == "company-id-1"
    assert paging.outputs["returned"] == 3
    assert paging.outputs["total"] == 3


def test_list_issues_sends_the_server_side_filters(issue_commands, mocker):
    page = mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    issue_commands.list_issues(
        ASM.CommandArgs(
            {
                "company_id": "company-id-1",
                "severity": "crit,high",
                "status": "detected",
                "test_name": "TLS check",
                "category": "ssl/tls security",
                "exceeded_asset": "true",
                "manual_review": "false",
            }
        )
    )
    payload = page.call_args.args[1]
    assert payload["severity"] == ["crit", "high"]
    assert payload["status"] == ["detected"]
    assert payload["testName"] == ["TLS check"]
    assert payload["category"] == ["SSL/TLS Security"]
    assert payload["exceededAsset"] is True
    assert "manualReview" not in payload


def test_list_issues_marks_the_flags_it_filtered_on(issue_commands, mocker):
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_FLAT_RESPONSE)
    main, _ = issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-id-1", "manual_review": "true"}))
    assert {(item["manual_review"], item["active_scan"]) for item in main.outputs} == {(True, None)}
    # The instance's options are left as they were for the next call.
    assert issue_commands.options.request_flags == frozenset()


def test_list_commands_fan_out_one_request_per_company(issue_commands, mocker):
    """The API answers a list of companies with an error, never with a merge."""
    page = mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    results = issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-a,company-b"}))
    assert [call.args[1]["companyId"] for call in page.call_args_list] == ["company-a", "company-b"]
    assert len(results[0].outputs) == 4
    assert [paging.outputs["company_id"] for paging in results[1:]] == ["company-a", "company-b"]


def test_list_commands_pace_the_requests_they_make(client, options, mocker):
    sleep = mocker.patch.object(ASM.time, "sleep")
    commands = ASM.IssueCommands(client, options, ASM.RequestLimits(page_size_limit=5000, request_delay=1.0))
    mocker.patch.object(commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    commands.list_issues(ASM.CommandArgs({"company_id": "company-a,company-b"}))
    assert sleep.call_args_list == [mocker.call(1.0)]


def test_list_commands_keep_the_window_beside_the_cursor(issue_commands, mocker):
    page = mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    issue_commands.list_issues(
        ASM.CommandArgs({"company_id": "company-id-1", "date_from": "2025-04-01", "date_to": "2025-04-30", "seq_update": "1712"})
    )
    payload = page.call_args.args[1]
    assert payload["seqUpdate"] == 1712
    assert payload["dateFrom"] == "2025-04-01"
    assert payload["dateTo"] == "2025-04-30"


def test_list_commands_accept_an_incident_field_timestamp_as_a_date(issue_commands, mocker):
    page = mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-id-1", "date_from": "2023-12-05T23:38:32+00:00"}))
    assert page.call_args.args[1]["dateFrom"] == "2023-12-05T23:38:32Z"


def test_list_issues_rejects_the_display_severity_label(issue_commands):
    with pytest.raises(ASM.ConfigurationError, match="critical"):
        issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-id-1", "severity": "critical"}))


def test_list_issues_rejects_an_unknown_category(issue_commands):
    with pytest.raises(ASM.ConfigurationError, match="Supported values"):
        issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-id-1", "category": "Everything"}))


def test_get_issue_returns_the_record(issue_commands, mocker):
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    results = issue_commands.get_issue(ASM.CommandArgs({"company_id": "company-id-1", "issue_id": "issue-id-1"}))
    assert results[0].outputs["id"] == "issue-id-1"
    # The War Room table shows the columns of the listing; the record itself goes to context.
    header = results[0].readable_output.splitlines()[1]
    assert [cell.strip() for cell in header.strip("|").split("|")] == list(ASM.IssueParser.TABLE_HEADERS)


@pytest.mark.parametrize("command", ["get_issue", "extract_issue_iocs"])
def test_an_issue_search_asks_for_the_page_size_its_yaml_default_names(issue_commands, mocker, command):
    """A call made outside XSOAR gets the page size XSOAR fills in."""
    page = mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    getattr(issue_commands, command)(ASM.CommandArgs({"company_id": "company-id-1", "issue_id": "issue-id-1"}))
    declared = _yaml_argument(f"gibasm-{command.replace('_', '-')}", "count")["defaultValue"]
    assert page.call_args.args[1]["count"] == int(declared) == 500


@pytest.mark.parametrize("command", ["get_issue", "extract_issue_iocs"])
def test_an_issue_search_takes_a_cursor_for_one_company_only(issue_commands, mocker, command):
    page = mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    args = ASM.CommandArgs({"company_id": "company-a,company-b", "issue_id": "issue-id-1", "seq_update": "1712"})
    with pytest.raises(ASM.ConfigurationError, match="single `company_id`"):
        getattr(issue_commands, command)(args)
    page.assert_not_called()


def test_an_issue_search_from_a_typed_cursor_stops_on_a_page_that_hands_the_cursor_back(issue_commands, mocker):
    """The API serves the cursor as a number, a typed one arrives as text, and the two must match for the stall to show."""
    stuck = {"count": "2 of 3", "items": ISSUES_FLAT_RESPONSE["items"][:2], "seqUpdate": 1712}
    page = mocker.patch.object(issue_commands.client, "list_collection_page", return_value=stuck)
    args = ASM.CommandArgs({"company_id": "company-id-1", "issue_id": "absent", "seq_update": "1712", "max_pages": "3"})
    results = issue_commands.get_issue(args)
    assert page.call_count == 1
    assert page.call_args.args[1]["seqUpdate"] == 1712
    assert "was not found" in results[0].readable_output


def test_a_feed_page_without_items_holds_no_record(issue_commands, mocker):
    """An envelope without `items` is an empty page, not a page of its own envelope keys."""
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value={"count": "0 of 0", "seqUpdate": 5})
    main, paging = issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert main.outputs == []
    assert paging.outputs["returned"] == 0
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_FLAT_RESPONSE["items"])
    main, _ = issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert [item["id"] for item in main.outputs] == [item["id"] for item in ISSUES_FLAT_RESPONSE["items"]]


@pytest.mark.parametrize("typed,sent", [("  ", None), (" asset:example.com ", "asset:example.com"), (None, None)])
def test_a_filter_string_is_sent_stripped_or_not_at_all(issue_commands, mocker, typed, sent):
    page = mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-id-1", "filter_string": typed}))
    assert page.call_args.args[1].get("filterString") == sent


def test_get_issue_pages_backwards_until_it_finds_the_record(issue_commands, mocker):
    first_page = {"count": "2 of 3", "items": ISSUES_FLAT_RESPONSE["items"][:2], "seqUpdate": 1712}
    second_page = {"count": "3 of 3", "items": ISSUES_FLAT_RESPONSE["items"][2:], "seqUpdate": 1700}
    page = mocker.patch.object(issue_commands.client, "list_collection_page", side_effect=[first_page, second_page])
    results = issue_commands.get_issue(ASM.CommandArgs({"company_id": "company-id-1", "issue_id": "issue-id-2"}))
    assert results[0].outputs["id"] == "issue-id-2"
    assert page.call_count == 2
    assert page.call_args_list[1].args[1]["seqUpdate"] == 1712


def test_get_issue_reports_a_miss_without_failing(issue_commands, mocker):
    page = mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    results = issue_commands.get_issue(ASM.CommandArgs({"company_id": "company-id-1", "issue_id": "absent", "max_pages": "3"}))
    assert results[0].readable_output == (
        "Issue absent was not found in the requested window. Without `date_from` the API searches the last 30 days. "
        "Widen `date_from`/`date_to`, or raise `count` or `max_pages`."
    )
    # The second page hands back the first page's cursor, so the search stops there and never asks for a third.
    assert page.call_count == 2
    windowed = issue_commands.get_issue(
        ASM.CommandArgs({"company_id": "company-id-1", "issue_id": "absent", "date_from": "2025-04-01"})
    )
    assert windowed[0].readable_output == (
        "Issue absent was not found in the requested window. Widen `date_from`/`date_to`, or raise `count` or `max_pages`."
    )


@pytest.mark.parametrize("command", ["get_issue", "extract_issue_iocs"])
def test_an_issue_search_that_misses_answers_with_where_it_stopped_and_no_record(issue_commands, mocker, command):
    """The last page searched holds up to `count` other issues; none of them is the one asked for."""
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_FLAT_RESPONSE)
    result = getattr(issue_commands, command)(
        ASM.CommandArgs({"company_id": "company-id-1", "issue_id": "absent", "max_pages": "1"})
    )
    raw_response = (result[0] if isinstance(result, list) else result).raw_response
    assert raw_response == {"seqUpdate": ISSUES_FLAT_RESPONSE["seqUpdate"], "total": 3}


DARKWEB_POST = _words("credentials", 400)
DOSSIER_TEXT = "x" * (ASM.RecordParser.EVIDENCE_TEXT_LIMIT + 10)
DARKWEB_EVIDENCE = {
    "category": "Darkweb mentions",
    "testName": "Hackers mention the host",
    "items": [
        {"datetime": "2025-04-14T09:30:00+00:00", "forum": "forum.example", "id": 1, "message": DARKWEB_POST, "topic": "Access"},
        {"info": {"banner": DOSSIER_TEXT}, "name": "example.com", "type": "domain"},
    ],
}


def _assert_shown_whole_only_in_the_raw_response(rows, readable_output):
    mention, dossier = rows
    assert mention["message"] == ASM.MentionExcerpt.of(DARKWEB_POST).text
    assert len(mention["message"]) <= ASM.MentionExcerpt.LENGTH
    limit = ASM.RecordParser.EVIDENCE_TEXT_LIMIT
    assert dossier["info"]["banner"] == f"{DOSSIER_TEXT[:limit]} [cut at {limit} of {len(DOSSIER_TEXT)} characters]"
    assert DARKWEB_POST not in readable_output


def test_issue_evidence_shows_a_darkweb_post_as_its_excerpt_and_cuts_a_long_text(issue_commands, mocker):
    """A mention row carries the whole post, untrusted text that may quote leaked data; the raw response keeps the rows whole."""
    mocker.patch.object(issue_commands.client.poller, "get_issue_evidence", return_value=DARKWEB_EVIDENCE)
    result = issue_commands.get_issue_evidence(ASM.CommandArgs({"issue_id": "issue-1"}))
    _assert_shown_whole_only_in_the_raw_response(result.outputs["items"], result.readable_output)
    assert result.raw_response == DARKWEB_EVIDENCE


def test_bulk_issue_evidence_shows_a_darkweb_post_as_its_excerpt_and_cuts_a_long_text(issue_commands, mocker):
    answer = {"items": [{"issueId": "issue-1", **DARKWEB_EVIDENCE}]}
    mocker.patch.object(issue_commands.client.poller, "get_issues_evidence_bulk", return_value=answer)
    result = issue_commands.get_issue_evidence_bulk(ASM.CommandArgs({"issue_ids": "issue-1"}))
    _assert_shown_whole_only_in_the_raw_response(result.outputs[0]["items"], result.readable_output)
    assert result.raw_response == answer


def test_the_war_room_evidence_table_shows_third_party_markdown_and_a_masked_password_as_written(client, mocker):
    row = {"login": "user_1", "password": "1******8", "leak_name": "see [here](https://phish.example/login) **now** ~y~ <b>"}
    mocker.patch.object(client.poller, "get_issue_evidence", return_value={"category": "Leaked Credentials", "items": [row]})
    commands = _issue_commands_with_mode(client, ASM.LeakRecordsMode.FULL)
    result = commands.get_issue_evidence(ASM.CommandArgs({"issue_id": "issue-1"}))
    assert result.outputs["items"] == [row]
    [line] = [line for line in result.readable_output.splitlines() if "user" in line]
    assert line == (
        "| see \\[here\\](https://phish.example/login) \\*\\*now\\*\\* \\~y\\~ \\<b\\> | user\\_1 | 1\\*\\*\\*\\*\\*\\*8 |"
    )


def test_the_war_room_evidence_table_escapes_once_what_the_table_itself_does_not(client, mocker):
    row = {"path": "C:\\x*", "note": "a|b`c"}
    mocker.patch.object(client.poller, "get_issue_evidence", return_value={"category": "Vulnerabilities", "items": [row]})
    result = _issue_commands_with_mode(client, ASM.LeakRecordsMode.FULL).get_issue_evidence(ASM.CommandArgs({"issue_id": "i"}))
    assert "| a\\|b\\`c | C:\\\\x\\* |" in result.readable_output


def test_the_war_room_evidence_table_keeps_a_bare_link_whole_and_escapes_the_text_around_it(client, mocker):
    """The War Room ends a link it recognizes at the first backslash, so `reset\\_password` would link to `reset`."""
    row = {"url": "https://reset.example.com/reset_password?id=a_b", "note": "see www.example.com/a_b, then *act* [now]"}
    mocker.patch.object(client.poller, "get_issue_evidence", return_value={"category": "Network Security", "items": [row]})
    result = _issue_commands_with_mode(client, ASM.LeakRecordsMode.FULL).get_issue_evidence(ASM.CommandArgs({"issue_id": "i"}))
    assert "| see www.example.com/a_b, then \\*act\\* \\[now\\] |" in result.readable_output
    assert "| https://reset.example.com/reset_password?id=a_b |" in result.readable_output
    assert result.outputs["items"] == [row]


def test_the_war_room_evidence_table_escapes_the_text_a_row_nests(client, mocker):
    """A banner of a service, a WHOIS record or a credential row sits inside a row of another type."""
    row = {
        "host": "host.example",
        "services": [{"port": 80, "banner": "<b>Welcome</b> *admin*"}],
        "account": {"login": "user_1", "password": "ab**"},
    }
    mocker.patch.object(client.poller, "get_issue_evidence", return_value={"category": "Vulnerabilities", "items": [row]})
    result = _issue_commands_with_mode(client, ASM.LeakRecordsMode.SIGNATURE).get_issue_evidence(
        ASM.CommandArgs({"issue_id": "i"})
    )
    table = result.readable_output
    assert "\\<pwd:len=4,stars=2\\>" in table
    assert "\\<b\\>Welcome\\</b\\> \\*admin\\*" in table
    assert "<pwd" not in table.replace("\\<pwd", "")
    assert result.outputs["items"][0]["account"] == {"login": "user_1", "password": "<pwd:len=4,stars=2>"}


def test_get_issue_evidence_reports_the_rows_with_their_category_and_caps_them(issue_commands, mocker):
    mocker.patch.object(issue_commands.client.poller, "get_issue_evidence", return_value=EVIDENCE_RESPONSE)
    result = issue_commands.get_issue_evidence(ASM.CommandArgs({"issue_id": "issue-id-3"}))
    assert result.outputs["items"] == [{**EVIDENCE_RESPONSE["items"][0], "password": "<pwd:len=3,stars=3>"}]
    # The War Room renders `<pwd:...>` unescaped as a link named `pwd:...`; escaped, it shows the brackets.
    assert "| \\<pwd:len=3,stars=3\\> |" in result.readable_output
    assert result.outputs["truncated"] is False
    assert (result.outputs["category"], result.outputs["test_name"]) == (
        "Leaked Credentials",
        "Credentials from phishing or malware attack",
    )
    with pytest.raises(ASM.ConfigurationError, match="`limit` must be 1 or greater; got 0."):
        issue_commands.get_issue_evidence(ASM.CommandArgs({"issue_id": "issue-id-3", "limit": "0"}))
    many = dict(EVIDENCE_RESPONSE, items=EVIDENCE_RESPONSE["items"] * 3, count=3)
    mocker.patch.object(issue_commands.client.poller, "get_issue_evidence", return_value=many)
    capped = issue_commands.get_issue_evidence(ASM.CommandArgs({"issue_id": "issue-id-1", "limit": "2"}))
    assert len(capped.outputs["items"]) == 2
    assert capped.outputs["truncated"] is True
    assert capped.outputs["count"] == 3
    assert "1 more row(s) not shown; raise `limit` to include them." in capped.readable_output
    assert "more row(s) not shown" not in result.readable_output


def _issue_commands_with_mode(client, mode):
    return ASM.IssueCommands(client, _options(disclosure=ASM.LeakDisclosure(mode)), UNPACED)


def test_evidence_of_a_leak_follows_the_disclosure_mode(client, mocker):
    """The evidence rows of a leaked-credential issue are the credentials themselves."""
    mocker.patch.object(client.poller, "get_issue_evidence", return_value=EVIDENCE_RESPONSE)

    redacted = _issue_commands_with_mode(client, ASM.LeakRecordsMode.REDACTED).get_issue_evidence(
        ASM.CommandArgs({"issue_id": "issue-id-1"})
    )
    assert redacted.outputs["count"] == 1
    assert redacted.outputs["items"] == [{"date": "11 Jan 2023", "leak_name": "Example leak", "domain": "example.com"}]
    assert "login" not in json.dumps(redacted.raw_response)
    assert "user3@example.com" not in redacted.readable_output

    omitted = _issue_commands_with_mode(client, ASM.LeakRecordsMode.OMIT).get_issue_evidence(
        ASM.CommandArgs({"issue_id": "issue-id-1"})
    )
    assert omitted.outputs["items"] == []
    assert omitted.outputs["count"] == 1
    assert "1 credential row(s) withheld" in omitted.readable_output
    assert omitted.raw_response["items"] == []

    full = _issue_commands_with_mode(client, ASM.LeakRecordsMode.FULL).get_issue_evidence(
        ASM.CommandArgs({"issue_id": "issue-id-1"})
    )
    assert full.outputs["items"] == EVIDENCE_RESPONSE["items"]
    assert full.raw_response == EVIDENCE_RESPONSE


def test_evidence_without_credentials_is_untouched_by_the_disclosure_mode(client, mocker):
    rows = {"items": [{"ip": "203.0.113.10", "port": 443, "tag": "TLS1.0"}]}
    mocker.patch.object(client.poller, "get_issue_evidence", return_value=rows)
    result = _issue_commands_with_mode(client, ASM.LeakRecordsMode.OMIT).get_issue_evidence(
        ASM.CommandArgs({"issue_id": "issue-id-1"})
    )
    assert result.outputs["items"] == rows["items"]
    assert "withheld" not in result.readable_output


@pytest.mark.parametrize(
    "mode,note",
    [
        (
            ASM.LeakRecordsMode.OMIT,
            "\n3 credential row(s) withheld, 2 of issue leak-1 and 1 of issue leak-2: "
            "`Leaked credential rows` is set to `omit`.",
        ),
        (ASM.LeakRecordsMode.REDACTED, ""),
        (ASM.LeakRecordsMode.SIGNATURE, ""),
    ],
    ids=["omit", "redacted", "signature"],
)
def test_bulk_evidence_says_how_many_credential_rows_of_which_issue_the_mode_withheld(client, mocker, mode, note):
    """Without the note, a count beside an empty row list reads as rows the API did not serve."""
    row = EVIDENCE_RESPONSE["items"][0]
    bulk = {
        "items": [
            {"issueId": "leak-1", "category": "Leaked Credentials", "items": [row, row]},
            {"issueId": "ssl-1", "category": "SSL/TLS Security", "items": [{"ip": "203.0.113.10", "port": 443}]},
            {"issueId": "leak-2", "category": "Leaked Credentials", "items": [row]},
        ]
    }
    mocker.patch.object(client.poller, "get_issues_evidence_bulk", return_value=bulk)
    result = _issue_commands_with_mode(client, mode).get_issue_evidence_bulk(
        ASM.CommandArgs({"issue_ids": "leak-1,ssl-1,leak-2"})
    )
    assert [entry["count"] for entry in result.outputs] == [2, 1, 1]
    table_end = result.readable_output.index("| leak-2 |")
    assert result.readable_output[result.readable_output.index("\n", table_end) + 1 :] == note


def test_bulk_evidence_names_the_one_issue_whose_credential_rows_the_mode_withheld(client, mocker):
    row = EVIDENCE_RESPONSE["items"][0]
    bulk = {
        "items": [
            {"issueId": "leak-1", "category": "Leaked Credentials", "items": [row, row]},
            {"issueId": "ssl-1", "category": "SSL/TLS Security", "items": [{"ip": "203.0.113.10", "port": 443}]},
        ]
    }
    mocker.patch.object(client.poller, "get_issues_evidence_bulk", return_value=bulk)
    result = _issue_commands_with_mode(client, ASM.LeakRecordsMode.OMIT).get_issue_evidence_bulk(
        ASM.CommandArgs({"issue_ids": "leak-1,ssl-1"})
    )
    assert result.readable_output.endswith(
        "\n2 credential row(s) withheld, 2 of issue leak-1: `Leaked credential rows` is set to `omit`."
    )


def test_the_bulk_evidence_help_sends_a_malware_security_issue_to_the_single_command_for_its_dates():
    """The bulk route serves a Malware Security row with its two dates empty, where the single route gives them."""
    description = YML_COMMANDS["gibasm-get-issue-evidence-bulk"]["description"]
    assert "Malware Security issue come without their first-seen and last-seen dates" in description
    assert "dates on this route; `gibasm-get-issue-evidence` returns them." in description


def test_bulk_evidence_follows_the_disclosure_mode(client, mocker):
    bulk = {"items": [{"issueId": "leak-1", "category": "Leaked Credentials", "items": EVIDENCE_RESPONSE["items"]}]}
    mocker.patch.object(client.poller, "get_issues_evidence_bulk", return_value=bulk)
    result = _issue_commands_with_mode(client, ASM.LeakRecordsMode.REDACTED).get_issue_evidence_bulk(
        ASM.CommandArgs({"issue_ids": "leak-1"})
    )
    assert result.outputs[0]["count"] == 1
    assert result.outputs[0]["items"] == [{"date": "11 Jan 2023", "leak_name": "Example leak", "domain": "example.com"}]
    assert "login" not in json.dumps(result.raw_response)


@pytest.mark.parametrize("mode", [ASM.LeakRecordsMode.REDACTED, ASM.LeakRecordsMode.OMIT])
@pytest.mark.parametrize(
    "group,command,args",
    [
        (ASM.IssueCommands, "list_issues", {}),
        (ASM.IssueCommands, "get_issue", {"issue_id": "issue-id-3"}),
        (ASM.IssueCommands, "get_issue", {"issue_id": "absent", "max_pages": "1"}),
        (ASM.IssueCommands, "extract_issue_iocs", {"issue_id": "issue-id-3"}),
        (ASM.IssueCommands, "extract_issue_iocs", {"issue_id": "absent", "max_pages": "1"}),
        (ASM.LeakCommands, "list_leaks", {}),
    ],
    ids=["list-issues", "get-issue", "get-issue-miss", "extract-iocs", "extract-iocs-miss", "list-leaks"],
)
def test_the_raw_response_of_a_record_command_follows_the_disclosure_mode(client, mocker, mode, group, command, args):
    """The raw page travels into the War Room beside the parsed output; it carries nothing the disclosure mode dropped."""
    mocker.patch.object(client.poller, "send_request", return_value=ISSUES_FLAT_RESPONSE)
    served_logins = [
        row["login"]
        for record in ISSUES_FLAT_RESPONSE["items"]
        for row in (record.get("body") or {}).get("leaks") or []
        if row.get("login")
    ]
    assert served_logins, "the fixture must carry credential rows for this test to mean anything"

    commands = group(client, _options(disclosure=ASM.LeakDisclosure(mode)), UNPACED)
    results = getattr(commands, command)(ASM.CommandArgs({"company_id": "company-id-1", **args}))
    for result in results if isinstance(results, list) else [results]:
        assert all(login not in json.dumps(result.raw_response) for login in served_logins)
        assert all(login not in json.dumps(result.outputs) for login in served_logins)
        assert all(login not in (result.readable_output or "") for login in served_logins)
    assert any(login in json.dumps(ISSUES_FLAT_RESPONSE) for login in served_logins)


REGISTRANT = "Jane Example"


def _pages_naming_a_registrant():
    """The asset page with its look-alike domain registered to `REGISTRANT`, and an issue page whose records carry the key too."""
    assets = json.loads(json.dumps(ASSETS_FLAT_RESPONSE))
    next(record for record in assets["items"] if record["type"] == "typosq")["typosqOwner"] = REGISTRANT
    issues = json.loads(json.dumps(ISSUES_FLAT_RESPONSE))
    for record in issues["items"]:
        record["typosqOwner"] = REGISTRANT
    return assets, issues


@pytest.mark.parametrize(
    "group,command,args,carries_records",
    [
        (ASM.AssetCommands, "list_assets", {}, True),
        (ASM.IssueCommands, "list_issues", {}, True),
        (ASM.IssueCommands, "get_issue", {"issue_id": "issue-id-3"}, True),
        (ASM.IssueCommands, "get_issue", {"issue_id": "absent", "max_pages": "1"}, False),
        (ASM.IssueCommands, "extract_issue_iocs", {"issue_id": "issue-id-3"}, True),
        (ASM.IssueCommands, "extract_issue_iocs", {"issue_id": "absent", "max_pages": "1"}, False),
        (ASM.LeakCommands, "list_leaks", {}, True),
    ],
    ids=["list-assets", "list-issues", "get-issue", "get-issue-miss", "extract-iocs", "extract-iocs-miss", "list-leaks"],
)
def test_the_raw_response_of_a_record_command_masks_the_registrant_of_a_look_alike_domain(
    client, mocker, group, command, args, carries_records
):
    """The registrant is personal data, masked by its key wherever a record carries it; a missed search carries no record."""
    assets, issues = _pages_naming_a_registrant()
    mocker.patch.object(client.poller, "send_request", return_value=assets if group is ASM.AssetCommands else issues)
    results = getattr(group(client, _options(), UNPACED), command)(ASM.CommandArgs({"company_id": "company-id-1", **args}))
    for result in results if isinstance(results, list) else [results]:
        assert REGISTRANT not in json.dumps(result.raw_response)
        assert REGISTRANT not in json.dumps(result.outputs)
        assert REGISTRANT not in (result.readable_output or "")
    first = results[0] if isinstance(results, list) else results
    assert ("[masked]" in json.dumps(first.raw_response)) is carries_records
    assert REGISTRANT in json.dumps(assets)
    assert REGISTRANT in json.dumps(issues)


LOOK_ALIKE_DOMAINS = ASM.RegistrantKind.LOOKALIKE_DOMAINS
OWN_DOMAINS = ASM.RegistrantKind.OWN_DOMAINS
ISSUE_EVIDENCE = ASM.RegistrantKind.ISSUE_EVIDENCE


def test_the_registrant_mask_reads_the_kinds_the_instance_selects():
    """An instance never saved with the setting keeps the look-alike registrant masked; an empty selection masks nothing."""
    assert ASM.RegistrantMask().kinds == {LOOK_ALIKE_DOMAINS}
    assert ASM.ParseOptions().registrant == ASM.RegistrantMask()
    assert ASM.ParseOptions.from_params({}, BASE_URL).registrant.kinds == {LOOK_ALIKE_DOMAINS}
    for empty in ("", []):
        assert ASM.ParseOptions.from_params({"mask_registrant": empty}, BASE_URL).registrant.kinds == frozenset()
    chosen = ASM.ParseOptions.from_params({"mask_registrant": ["own domains", "Issue evidence"]}, BASE_URL)
    assert chosen.registrant.kinds == {OWN_DOMAINS, ISSUE_EVIDENCE}
    typed = ASM.ParseOptions.from_params({"mask_registrant": "Look-alike domains,Own domains"}, BASE_URL)
    assert typed.registrant.kinds == {LOOK_ALIKE_DOMAINS, OWN_DOMAINS}


def test_an_unknown_kind_of_registrant_data_fails_every_command_and_the_connection_test_by_name(mocker):
    refusal = (
        "Unknown `Mask registrant data` value(s): everything. "
        "Supported values: None, issue evidence, look-alike domains, own domains"
    )
    with pytest.raises(ASM.ConfigurationError, match=re.escape(refusal)):
        ASM.ParseOptions.from_params({"mask_registrant": "everything"}, BASE_URL)
    send = mocker.patch.object(ASM.ASMPoller, "send_request", return_value=COMPANIES_RESPONSE)
    mocker.patch.object(ASM.demisto, "error")
    _, errors = _run_main(mocker, "test-module", params={"mask_registrant": "Look-alike domains, everything"})
    assert refusal in errors.call_args.args[0]
    send.assert_not_called()


REGISTRANT_EMAIL = "registrant@example.com"


def _masking(*kinds):
    """Parse options whose registrant mask selects `kinds` and nothing else."""
    return _options(registrant=ASM.RegistrantMask(frozenset(kinds)))


def _registered_look_alike(registrant=REGISTRANT):
    return dict(_flat_asset_record("typosq"), typosqOwner=registrant)


def _registered_own_domain(owner=REGISTRANT, email=REGISTRANT_EMAIL):
    return dict(_flat_asset_record("domain"), owner=owner, email=email)


# The asset record that carries each kind of registrant data, and the raw key each parsed key is filled from.
REGISTRANT_RECORDS = pytest.mark.parametrize(
    "kind,record,keys",
    [
        (LOOK_ALIKE_DOMAINS, _registered_look_alike(), {"typosquat_owner": "typosqOwner"}),
        (OWN_DOMAINS, _registered_own_domain(), {"owner": "owner", "email": "email"}),
    ],
    ids=["look-alike-domains", "own-domains"],
)
SELECTION = pytest.mark.parametrize("selected", [True, False], ids=["selected", "not-selected"])


@SELECTION
@REGISTRANT_RECORDS
def test_a_kind_of_registrant_data_reads_masked_in_its_field_and_the_raw_evidence_only_when_selected(
    kind, record, keys, selected
):
    parsed = ASM.AssetParser.parse(record, _masking(kind) if selected else _masking())
    evidence = json.loads(parsed["evidence"])
    for parsed_key, raw_key in keys.items():
        expected = "[masked]" if selected else record[raw_key]
        assert (parsed[parsed_key], evidence[raw_key]) == (expected, expected), parsed_key
    # The registrar is a company: it is shown whatever the selection.
    assert (parsed["registrar"], evidence.get("registrar")) == (ASM.clean_text(record.get("registrar")), record.get("registrar"))


@SELECTION
@REGISTRANT_RECORDS
def test_a_kind_of_registrant_data_reads_masked_in_the_context_and_the_raw_response_of_the_asset_listing_only_when_selected(
    client, mocker, kind, record, keys, selected
):
    page = {"count": "1 of 1", "items": [record], "seqUpdate": 7}
    mocker.patch.object(client.poller, "send_request", return_value=page)
    commands = ASM.AssetCommands(client, _masking(kind) if selected else _masking(), UNPACED)
    listing, _ = commands.list_assets(ASM.CommandArgs({"company_id": "company-id-1"}))
    [output] = listing.outputs
    [raw] = listing.raw_response["items"]
    for parsed_key, raw_key in keys.items():
        expected = "[masked]" if selected else record[raw_key]
        assert (output[parsed_key], raw[raw_key]) == (expected, expected), parsed_key
    assert REGISTRANT not in listing.readable_output
    assert page["items"] == [record]


@SELECTION
@pytest.mark.parametrize("served", ["—", "", None], ids=["placeholder", "empty", "null"])
def test_a_registrant_value_that_says_there_is_none_is_kept_whatever_the_selection(served, selected):
    options = _masking(*ASM.RegistrantKind) if selected else _masking()
    look_alike = ASM.AssetParser.parse(_registered_look_alike(served), options)
    own = ASM.AssetParser.parse(_registered_own_domain(served, served), options)
    assert (look_alike["typosquat_owner"], own["owner"], own["email"]) == ("", "", "")
    own_evidence = json.loads(own["evidence"])
    assert (json.loads(look_alike["evidence"])["typosqOwner"], own_evidence["owner"], own_evidence["email"]) == (served,) * 3


def test_an_own_domain_registrant_is_masked_in_asset_records_only():
    """`owner` and `email` name the registrant of a domain asset; in another record the keys could name something else."""
    record = {"owner": REGISTRANT, "email": REGISTRANT_EMAIL, "registrar": "Example Registrar"}
    mask = ASM.RegistrantMask(frozenset({OWN_DOMAINS}))
    assert mask.payload({"items": [record]}, ASM.Collection.ASSETS) == {
        "items": [{"owner": "[masked]", "email": "[masked]", "registrar": "Example Registrar"}]
    }
    for collection in (ASM.Collection.ISSUES, ASM.Collection.LEAKS):
        assert mask.payload({"items": [record]}, collection) == {"items": [record]}


@pytest.mark.parametrize(
    "group,command,args,assets",
    [
        (ASM.AssetCommands, "list_assets", {}, True),
        (ASM.IssueCommands, "list_issues", {}, False),
        (ASM.IssueCommands, "get_issue", {"issue_id": "issue-id-3"}, False),
        (ASM.IssueCommands, "extract_issue_iocs", {"issue_id": "issue-id-3"}, False),
        (ASM.LeakCommands, "list_leaks", {}, False),
    ],
    ids=["list-assets", "list-issues", "get-issue", "extract-iocs", "list-leaks"],
)
def test_a_look_alike_registrant_the_instance_does_not_mask_reaches_every_raw_response_as_served(
    client, mocker, group, command, args, assets
):
    pages = _pages_naming_a_registrant()
    mocker.patch.object(client.poller, "send_request", return_value=pages[0] if assets else pages[1])
    results = getattr(group(client, _masking(OWN_DOMAINS, ISSUE_EVIDENCE), UNPACED), command)(
        ASM.CommandArgs({"company_id": "company-id-1", **args})
    )
    raw = json.dumps((results[0] if isinstance(results, list) else results).raw_response)
    assert f'"typosqOwner": "{REGISTRANT}"' in raw
    assert '"typosqOwner": "[masked]"' not in raw


WHOIS = {"registrant": REGISTRANT, "email": REGISTRANT_EMAIL}
WHOIS_HISTORY = [{"registrant": REGISTRANT, "date": "2024-01-01"}]
DNS_EVIDENCE = {
    "category": "DNS & Domains",
    "count": 1,
    "issueId": "issue-id-4",
    "testName": "DNS SOA Expire Value",
    "items": [
        {"name": "example.com", "type": "domain", "dns": {"A": ["203.0.113.10"]}, "whois": WHOIS, "whoisHistory": WHOIS_HISTORY}
    ],
}
DISCLOSURE_MODES = pytest.mark.parametrize(
    "mode", [ASM.LeakRecordsMode.FULL, ASM.LeakRecordsMode.REDACTED], ids=["full-disclosure", "redacted-disclosure"]
)


def _evidence_commands(client, mode, selected):
    registrant = ASM.RegistrantMask(frozenset({ISSUE_EVIDENCE}) if selected else frozenset())
    return ASM.IssueCommands(client, _options(disclosure=ASM.LeakDisclosure(mode), registrant=registrant), UNPACED)


@DISCLOSURE_MODES
@SELECTION
def test_the_whois_data_of_issue_evidence_reads_masked_in_context_war_room_and_raw_response_only_when_selected(
    client, mocker, selected, mode
):
    mocker.patch.object(client.poller, "get_issue_evidence", return_value=DNS_EVIDENCE)
    result = _evidence_commands(client, mode, selected).get_issue_evidence(ASM.CommandArgs({"issue_id": "issue-id-4"}))
    [shown] = result.outputs["items"]
    [raw] = result.raw_response["items"]
    expected = ("[masked]", "[masked]") if selected else (WHOIS, WHOIS_HISTORY)
    assert (shown["whois"], shown["whoisHistory"]) == (raw["whois"], raw["whoisHistory"]) == expected
    assert shown["dns"] == raw["dns"] == {"A": ["203.0.113.10"]}
    assert (REGISTRANT in result.readable_output) is not selected
    assert DNS_EVIDENCE["items"][0]["whois"] is WHOIS


@DISCLOSURE_MODES
@SELECTION
def test_the_whois_data_of_bulk_issue_evidence_reads_masked_in_context_and_raw_response_only_when_selected(
    client, mocker, selected, mode
):
    answer = {"items": [{"issueId": "issue-id-4", **DNS_EVIDENCE}]}
    mocker.patch.object(client.poller, "get_issues_evidence_bulk", return_value=answer)
    result = _evidence_commands(client, mode, selected).get_issue_evidence_bulk(ASM.CommandArgs({"issue_ids": "issue-id-4"}))
    [shown] = result.outputs[0]["items"]
    [raw] = result.raw_response["items"][0]["items"]
    expected = ("[masked]", "[masked]") if selected else (WHOIS, WHOIS_HISTORY)
    assert (shown["whois"], shown["whoisHistory"]) == (raw["whois"], raw["whoisHistory"]) == expected
    assert REGISTRANT not in result.readable_output


@pytest.mark.parametrize(
    "setting,written",
    [(None, "[masked]"), ("Look-alike domains", "[masked]"), ("Own domains", REGISTRANT), ("", REGISTRANT)],
    ids=["never-saved", "look-alike-domains", "own-domains-only", "nothing"],
)
def test_the_fetch_and_the_asset_listing_write_the_look_alike_registrant_as_the_instance_selects(mocker, setting, written):
    page = {"count": "1 of 1", "items": [_registered_look_alike()], "seqUpdate": 7}
    params = {"companyId": "company-id-1", "collections_to_fetch": "assets/updated"}
    if setting is not None:
        params["mask_registrant"] = setting
    mocker.patch.object(ASM.ASMPoller, "create_update_generator", return_value=_portions(page))
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    mocker.patch.object(ASM.demisto, "setLastRun")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    _run_main(mocker, "fetch-incidents", params=params)
    [incident] = emitted.call_args.args[0]
    fetched = json.loads(incident["rawJSON"])
    mocker.patch.object(ASM.ASMPoller, "send_request", return_value=page)
    results, _ = _run_main(mocker, "gibasm-list-assets", params=params, args={"company_id": "company-id-1"})
    [listed] = results.call_args.args[0][0].outputs
    assert fetched["typosquat_owner"] == listed["typosquat_owner"] == written
    assert json.loads(fetched["evidence"])["typosqOwner"] == written


def test_whois_data_that_says_there_is_none_is_kept_in_issue_evidence():
    rows = [{"whois": "—", "whoisHistory": []}, {"whois": {}, "whoisHistory": None}, {"whois": ""}]
    assert ASM.RegistrantMask(frozenset({ISSUE_EVIDENCE})).evidence(rows) == rows


def test_the_registrant_mask_replaces_a_value_at_any_depth_and_keeps_the_placeholder():
    payload = {
        "items": [{"typosqOwner": REGISTRANT, "asset": "example.net"}, {"typosqOwner": "\u2014"}, {"typosqOwner": None}],
        "owner": "Example Registrar",
    }
    assert ASM.RegistrantMask().payload(payload, ASM.Collection.ASSETS) == {
        "items": [{"typosqOwner": "[masked]", "asset": "example.net"}, {"typosqOwner": "\u2014"}, {"typosqOwner": None}],
        "owner": "Example Registrar",
    }
    assert payload["items"][0]["typosqOwner"] == REGISTRANT
    assert ASM.RegistrantMask().payload("text", ASM.Collection.ASSETS) == "text"


def test_an_evidence_answer_without_an_items_list_has_no_rows():
    evidence = ASM.IssueEvidence.of_issue("issue-id-1", {"count": 0, "issueId": "issue-id-1"}, ASM.RawPayloadFilter())
    assert (evidence.served, evidence.output(limit=10)["count"]) == ([], 0)


def test_leak_disclosure_raw_returns_the_payload_itself_under_full_and_changes_only_the_credential_rows():
    payload = {"items": [{"body": {"leaks": [{"login": "a", "password": "*", "domain": "d"}], "path": [{"name": "x"}]}}]}
    assert ASM.LeakDisclosure(ASM.LeakRecordsMode.FULL).raw(payload) is payload
    redacted = ASM.LeakDisclosure(ASM.LeakRecordsMode.REDACTED).raw(payload)
    assert redacted["items"][0]["body"]["leaks"] == [{"domain": "d", "leak_name": "", "date": ""}]
    assert redacted["items"][0]["body"]["path"] == [{"name": "x"}]
    assert ASM.LeakDisclosure(ASM.LeakRecordsMode.OMIT).raw(payload)["items"][0]["body"]["leaks"] == []


LEAKED_ROW = {
    "domain": "smtp.example.net",
    "leak_name": "Combolist",
    "login": "jdoe",
    "password": "a******5",
    "date": "2026-09-08",
}
# The row as each mode writes it: under `redacted` without the account, under `omit` not at all.
LEAKED_ROW_UNDER = {
    ASM.LeakRecordsMode.SIGNATURE: {**LEAKED_ROW, "password": "<pwd:len=8,stars=6>"},
    ASM.LeakRecordsMode.REDACTED: {"domain": "smtp.example.net", "leak_name": "Combolist", "date": "2026-09-08"},
}


def _record_with_leaks(leaks):
    """The leaked-credential record of the flat fixture with `body.leaks` in the shape given."""
    record = json.loads(json.dumps(LEAKS_FLAT_RESPONSE["items"][0]))
    record["body"]["leaks"] = leaks
    return record


@pytest.mark.parametrize("parser", [ASM.LeakParser, ASM.IssueParser], ids=["leak", "issue"])
@pytest.mark.parametrize(
    "mode,written",
    [
        (ASM.LeakRecordsMode.SIGNATURE, {"0": LEAKED_ROW_UNDER[ASM.LeakRecordsMode.SIGNATURE]}),
        (ASM.LeakRecordsMode.REDACTED, {"0": LEAKED_ROW_UNDER[ASM.LeakRecordsMode.REDACTED]}),
        (ASM.LeakRecordsMode.OMIT, []),
    ],
    ids=["signature", "redacted", "omit"],
)
def test_credential_rows_the_record_keys_by_number_reach_the_raw_evidence_and_the_raw_response_under_the_mode(
    parser, mode, written
):
    """A `leaks` object instead of a list: the rows are found by the login and password they carry, not by their place."""
    record = _record_with_leaks({"0": LEAKED_ROW})
    options = _options(disclosure=ASM.LeakDisclosure(mode))
    assert json.loads(parser.parse(record, options)["evidence"])["body"]["leaks"] == written
    assert options.raw_payloads.apply({"items": [record]}, parser.COLLECTION)["items"][0]["body"]["leaks"] == written


@pytest.mark.parametrize("mode", [ASM.LeakRecordsMode.SIGNATURE, ASM.LeakRecordsMode.REDACTED, ASM.LeakRecordsMode.OMIT])
def test_a_credential_row_anywhere_in_a_raw_payload_carries_no_more_than_the_mode_discloses(mode):
    payload = {"items": [{"id": "issue-id-9", "body": {"evidence": {"rows": [LEAKED_ROW]}, "note": "kept"}}]}
    written = ASM.LeakDisclosure(mode).raw(payload)
    rows = [LEAKED_ROW_UNDER[mode]] if mode in LEAKED_ROW_UNDER else []
    assert written == {"items": [{"id": "issue-id-9", "body": {"evidence": {"rows": rows}, "note": "kept"}}]}
    assert payload["items"][0]["body"]["evidence"]["rows"] == [LEAKED_ROW]


@pytest.mark.parametrize(
    "mode,leaks,written",
    [
        (ASM.LeakRecordsMode.SIGNATURE, "jdoe:a******5", []),
        (ASM.LeakRecordsMode.REDACTED, "jdoe:a******5", []),
        (ASM.LeakRecordsMode.OMIT, {"count": 4}, []),
        (ASM.LeakRecordsMode.SIGNATURE, None, None),
        (ASM.LeakRecordsMode.OMIT, {}, {}),
    ],
    ids=["text-under-signature", "text-under-redacted", "object-under-omit", "null-kept", "empty-object-kept"],
)
def test_a_leaks_value_no_row_can_be_read_from_is_withheld_and_one_that_holds_nothing_is_kept(mode, leaks, written):
    assert ASM.LeakDisclosure(mode).raw({"body": {"leaks": leaks}}) == {"body": {"leaks": written}}


def test_a_raw_payload_carries_the_rows_the_mode_discloses_and_the_registrant_masked():
    payload = {"items": [{"typosqOwner": REGISTRANT, "body": {"leaks": [{"login": "a", "password": "*", "domain": "d"}]}}]}
    written = ASM.RawPayloadFilter(ASM.LeakDisclosure(ASM.LeakRecordsMode.REDACTED)).apply(payload, ASM.Collection.ISSUES)
    assert written == {"items": [{"typosqOwner": "[masked]", "body": {"leaks": [{"domain": "d", "leak_name": "", "date": ""}]}}]}
    assert payload["items"][0]["typosqOwner"] == REGISTRANT
    options = _options(
        disclosure=ASM.LeakDisclosure(ASM.LeakRecordsMode.OMIT), registrant=ASM.RegistrantMask(frozenset({OWN_DOMAINS}))
    )
    assert options.raw_payloads == ASM.RawPayloadFilter(ASM.LeakDisclosure(ASM.LeakRecordsMode.OMIT), options.registrant)


def test_bulk_evidence_flags_the_issues_the_endpoint_does_not_serve(issue_commands, mocker):
    bulk = mocker.patch.object(issue_commands.client.poller, "get_issues_evidence_bulk", return_value=EVIDENCE_BULK_RESPONSE)
    result = issue_commands.get_issue_evidence_bulk(ASM.CommandArgs({"issue_ids": "issue-id-1, issue-id-2"}))
    assert bulk.call_args.args[0] == ["issue-id-1", "issue-id-2"]
    assert [entry["supported"] for entry in result.outputs] == [True, False]
    assert result.outputs[0]["items"][0]["ip"] == "203.0.113.10"
    # An entry the endpoint does not serve names its issue and nothing else the row shows.
    unsupported = result.outputs[1]
    assert (unsupported["issue_id"], unsupported["category"], unsupported["test_name"], unsupported["count"]) == (
        "issue-id-2",
        "",
        "",
        0,
    )
    assert "gibasm-get-issue-evidence`: issue-id-2" in result.readable_output


def test_change_issue_status_validates_the_status(issue_commands):
    with pytest.raises(ASM.DemistoException, match="Unknown issue status"):
        issue_commands.change_issue_status(ASM.CommandArgs({"issue_ids": "a", "status": "closed"}))


@pytest.mark.parametrize("typed", ["under review", "Under Review", " UNDER REVIEW "])
def test_change_issue_status_writes_the_title_cased_form_the_sdk_validates(issue_commands, mocker, typed):
    """The analyst types the filter form in any case; the write takes the title-cased one, and the output says so."""
    write = mocker.patch.object(issue_commands.client.poller, "change_issue_status", return_value={"status": "Ok"})
    result = issue_commands.change_issue_status(ASM.CommandArgs({"issue_ids": "issue-id-1", "status": typed}))
    assert write.call_args.args == (["issue-id-1"], "Under review")
    assert [row["status"] for row in result.outputs] == ["Under review"]
    assert result.readable_output.startswith("### Status `Under review` written to 1 of 1 issue(s)")


@pytest.mark.parametrize(
    "command,argument,read,sent",
    [
        (
            "change_issue_status",
            "issue_ids",
            lambda commands, mocker: mocker.patch.object(commands.client.poller, "change_issue_status"),
            lambda write: [issue_id for call in write.call_args_list for issue_id in call.args[0]],
        ),
        (
            "get_issue_evidence_bulk",
            "issue_ids",
            lambda commands, mocker: mocker.patch.object(commands.client.poller, "get_issues_evidence_bulk", return_value={}),
            lambda write: write.call_args.args[0],
        ),
    ],
    ids=["change-issue-status", "evidence-bulk"],
)
def test_an_issue_id_list_drops_empty_entries(issue_commands, mocker, command, argument, read, sent):
    """`a,,b,` names two issues; an empty ID would be refused by the SDK or written to the ledger as a record."""
    write = read(issue_commands, mocker)
    getattr(issue_commands, command)(ASM.CommandArgs({argument: "issue-1,, issue-2,\n", "status": "solved"}))
    assert sent(write) == ["issue-1", "issue-2"]


def test_extract_issue_iocs_reads_the_attribution_path_of_the_issue(issue_commands, mocker):
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    result = issue_commands.extract_issue_iocs(ASM.CommandArgs({"company_id": "company-id-1", "issue_id": "issue-id-1"}))
    assert result.outputs["found"] is True
    assert result.outputs["ips"] == ["203.0.113.10"]
    assert result.outputs["domains"] == ["example.com"]
    assert set(result.outputs) == {"issue_id", "found", "ips", "domains", "certificates"}


def test_extract_issue_iocs_reports_a_miss(issue_commands, mocker):
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    result = issue_commands.extract_issue_iocs(ASM.CommandArgs({"company_id": "company-id-1", "issue_id": "absent"}))
    assert result.outputs["found"] is False
    assert result.outputs["ips"] == []
    assert set(result.outputs) == {"issue_id", "found", "ips", "domains", "certificates"}
    assert "not found" in result.readable_output


def test_extract_issue_iocs_says_when_the_attribution_path_names_no_identifier(issue_commands, mocker):
    """`tableToMarkdown` renders an empty table as a title over "No entries"; the War Room line says what that means."""
    record = json.loads(json.dumps(_issue_record()))
    record["body"]["path"] = []
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value={"items": [record], "seqUpdate": 1})
    result = issue_commands.extract_issue_iocs(ASM.CommandArgs({"company_id": "company-id-1", "issue_id": record["id"]}))
    assert result.outputs == {"issue_id": record["id"], "found": True, "ips": [], "domains": [], "certificates": []}
    assert result.readable_output == f"Issue {record['id']} names no identifiers on its attribution path."


def test_list_assets_parses_the_nested_response(asset_commands, mocker):
    mocker.patch.object(asset_commands.client, "list_collection_page", return_value=ASSETS_RESPONSE)
    main, _ = asset_commands.list_assets(ASM.CommandArgs({"company_id": "company-uuid-001"}))
    assert {item["type"] for item in main.outputs} == {"domain", "ssl", "software", "login_form"}


@pytest.mark.parametrize(
    "command,group,collection",
    [
        ("gibasm-list-issues", ASM.IssueCommands, ASM.Collection.ISSUES),
        ("gibasm-list-assets", ASM.AssetCommands, ASM.Collection.ASSETS),
        ("gibasm-list-leaks", ASM.LeakCommands, ASM.Collection.LEAKS),
    ],
)
def test_a_listing_hands_on_the_cursor_as_the_number_the_api_serves(client, mocker, command, group, collection):
    mocker.patch.object(client, "list_collection_page", return_value=ISSUES_FLAT_RESPONSE)
    *_, paging = group(client, DEFAULT_OPTIONS, UNPACED).routes()[command](ASM.CommandArgs({"company_id": "company-id-1"}))
    assert paging.outputs["seqUpdate"] == ISSUES_FLAT_RESPONSE["seqUpdate"]
    assert isinstance(paging.outputs["seqUpdate"], int)
    [declared] = [output for output in YML_COMMANDS[command]["outputs"] if output["contextPath"] == "GIBASM.Paging.seqUpdate"]
    assert declared["type"] == "number"


def _war_room_rows(markdown):
    """The cells of a War Room table by column, one dictionary per row."""
    lines = [line for line in markdown.splitlines() if line.startswith("|")]
    header = [cell.strip() for cell in lines[0].strip("|").split("|")]
    return [dict(zip(header, (cell.strip() for cell in line.strip("|").split("|")))) for line in lines[2:]]


def test_the_asset_table_dates_every_asset_by_its_detection_and_its_last_scan_never_by_last_seen(asset_commands, mocker):
    """`lastSeen` is a placeholder on addresses, ranges, software and certificates, and a daily re-stamp on a look-alike."""
    mocker.patch.object(asset_commands.client, "list_collection_page", return_value=ASSETS_FLAT_RESPONSE)
    main, _ = asset_commands.list_assets(ASM.CommandArgs({"company_id": "company-uuid-001", "type": "ip,ip_range,domain,typosq"}))
    rows = {row["type"]: row for row in _war_room_rows(main.readable_output)}
    assert "last_seen" not in rows["ip"]
    served = {record["type"]: record for record in ASSETS_FLAT_RESPONSE["items"]}
    for asset_type, row in rows.items():
        assert row["detection_date"] == served[asset_type]["detectionDate"]
        assert row["last_scan"] == served[asset_type].get("lastScan", ""), asset_type


def test_list_assets_without_a_type_lists_the_inventory_types_as_the_fetch_does(asset_commands, mocker):
    """An unfiltered page would mix in the look-alike domains, which can outnumber the inventory."""
    page = mocker.patch.object(asset_commands.client, "list_collection_page", return_value=ASSETS_FLAT_RESPONSE)
    asset_commands.list_assets(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert page.call_args.args[1]["type"] == list(ASM.ApiVocabulary.INVENTORY_ASSET_TYPES)
    assert ASM.FetchSettings.from_params({}).filters.asset_types == list(ASM.ApiVocabulary.INVENTORY_ASSET_TYPES)


def test_list_assets_sends_the_discover_and_has_issues_filters(asset_commands, mocker):
    page = mocker.patch.object(asset_commands.client, "list_collection_page", return_value=ASSETS_FLAT_RESPONSE)
    main, _ = asset_commands.list_assets(
        ASM.CommandArgs({"company_id": "company-uuid-001", "type": "typosq", "discover": "auto", "has_issues": "clean"})
    )
    payload = page.call_args.args[1]
    assert payload["type"] == ["typosq"]
    assert payload["discover"] == ["auto"]
    assert payload["hasIssues"] == ["clean"]
    assert {item["type"] for item in main.outputs} == {"typosq", "ip", "ip_range", "domain"}


def test_list_leaks_exposes_the_credential_rows(leak_commands, mocker):
    mocker.patch.object(leak_commands.client, "list_collection_page", return_value=LEAKS_RESPONSE)
    main, _ = leak_commands.list_leaks(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert main.outputs[0]["leaks"]


def test_list_leaks_can_omit_the_rows_per_call(leak_commands, mocker):
    mocker.patch.object(leak_commands.client, "list_collection_page", return_value=LEAKS_RESPONSE)
    main, _ = leak_commands.list_leaks(ASM.CommandArgs({"company_id": "company-id-1", "leak_records": "omit"}))
    assert main.outputs[0]["leaks"] == []
    # The instance-level option must be left untouched for the next call.
    assert leak_commands.options.disclosure.mode == ASM.LeakRecordsMode.SIGNATURE


@pytest.mark.parametrize(
    "instance,argument,effective",
    [
        ("full", "full", "full"),
        ("full", "redacted", "redacted"),
        ("full", "omit", "omit"),
        ("redacted", "full", "redacted"),
        ("redacted", "redacted", "redacted"),
        ("redacted", "omit", "omit"),
        ("omit", "full", "omit"),
        ("omit", "redacted", "omit"),
        ("omit", "omit", "omit"),
    ],
)
def test_a_call_can_withhold_more_of_the_credential_rows_than_the_instance_never_less(instance, argument, effective):
    instance_mode = ASM.LeakDisclosure(ASM.LeakRecordsMode(instance))
    assert instance_mode.narrowed_by(ASM.LeakDisclosure(ASM.LeakRecordsMode(argument))).mode == effective


@pytest.mark.parametrize("instance", ["redacted", "omit"])
def test_list_leaks_cannot_disclose_more_than_the_instance_and_says_so(client, mocker, instance):
    """`Leaked credential rows` keeps the logins out of XSOAR for every command; a call cannot bring them back."""
    commands = ASM.LeakCommands(client, _options(disclosure=ASM.LeakDisclosure(ASM.LeakRecordsMode(instance))), UNPACED)
    mocker.patch.object(client, "list_collection_page", return_value=LEAKS_FLAT_RESPONSE)
    note, main, _ = commands.list_leaks(ASM.CommandArgs({"company_id": "company-id-1", "leak_records": "full"}))
    assert note.readable_output == (
        f"`leak_records=full` cannot disclose more than the instance's `Leaked credential rows` (`{instance}`); "
        f"the rows follow `{instance}`."
    )
    for written in (json.dumps(main.outputs), json.dumps(main.raw_response), main.readable_output):
        assert "user1@example.com" not in written
        assert "user2" not in written


def test_list_leaks_sends_a_status_in_the_lowercase_the_feed_takes_and_refuses_one_it_does_not_know(leak_commands, mocker):
    """`leaks/updated` answers a title-case status with HTTP 400."""
    page = mocker.patch.object(leak_commands.client, "list_collection_page", return_value=LEAKS_FLAT_RESPONSE)
    leak_commands.list_leaks(ASM.CommandArgs({"company_id": "company-id-1", "status": "Detected, Under Review"}))
    assert page.call_args.args[1]["status"] == ["detected", "under review"]
    page.reset_mock()
    with pytest.raises(ASM.ConfigurationError, match="^Unknown status value"):
        leak_commands.list_leaks(ASM.CommandArgs({"company_id": "company-id-1", "status": "open"}))
    page.assert_not_called()


@pytest.mark.parametrize(
    "mode,written",
    [
        (ASM.LeakRecordsMode.SIGNATURE, [{"domain": "smtp.example.net", "password": "<pwd:len=8,stars=6>"}]),
        (ASM.LeakRecordsMode.REDACTED, [{"domain": "smtp.example.net"}]),
        (ASM.LeakRecordsMode.OMIT, []),
    ],
    ids=["signature", "redacted", "omit"],
)
def test_a_row_that_carries_a_password_and_no_login_is_a_credential_row(mode, written):
    row = {"domain": "smtp.example.net", "password": "a******5"}
    disclosure = ASM.LeakDisclosure(mode)
    assert disclosure.evidence_answer({"items": [row]}) == {"items": written}
    assert disclosure.raw({"body": {"rows": [row]}}) == {"body": {"rows": written}}


def test_a_leak_reads_its_context_and_its_description_each_from_its_own_key():
    record = LEAKS_FLAT_RESPONSE["items"][0]
    parsed = ASM.LeakParser.parse(record, DEFAULT_OPTIONS)
    assert (parsed["context"], parsed["description"]) == (record["body"]["context"], record["body"]["descriptions"])
    assert parsed["context"] != parsed["description"]


@pytest.mark.parametrize("mode", [ASM.LeakRecordsMode.SIGNATURE, ASM.LeakRecordsMode.OMIT])
def test_a_leak_whose_record_states_no_row_count_counts_the_rows_it_carries(mode):
    """Under `omit` too: the rows are withheld, their number is not."""
    record = json.loads(json.dumps(LEAKS_FLAT_RESPONSE["items"][0]))
    del record["body"]["leaksCount"]
    parsed = ASM.LeakParser.parse(record, _options(disclosure=ASM.LeakDisclosure(mode)))
    assert parsed["count"] == len(record["body"]["leaks"]) == 2
    assert ASM.LeakDisclosure.row_count({"leaks": "not a list"}) is None


def test_list_leaks_rejects_an_unknown_disclosure_mode(leak_commands, mocker):
    mocker.patch.object(leak_commands.client, "list_collection_page", return_value=LEAKS_RESPONSE)
    with pytest.raises(ASM.DemistoException, match="leak_records"):
        leak_commands.list_leaks(ASM.CommandArgs({"company_id": "company-id-1", "leak_records": "everything"}))


def test_the_disclosure_setting_defaults_to_signature_and_refuses_an_unknown_mode():
    assert ASM.LeakDisclosure.from_setting("redacted").mode == ASM.LeakRecordsMode.REDACTED
    assert ASM.LeakDisclosure.from_setting(None).mode == ASM.LeakRecordsMode.SIGNATURE
    with pytest.raises(ASM.ConfigurationError):
        ASM.LeakDisclosure.from_setting("everything")


ROW_LIMIT = "Maximum credential rows per record"


def _rows(number):
    """`number` credential rows, each with its own login and service."""
    return [
        {
            "domain": f"svc{index}.example.com",
            "leak_name": "Combolist",
            "login": f"user{index}",
            "password": "a******5",
            "date": "2026-09-08",
        }
        for index in range(number)
    ]


def _leak_with_rows(number):
    """The leaked-credential record of the flat fixture with `number` rows and the count ASM gives them."""
    record = _record_with_leaks(_rows(number))
    record["body"]["leaksCount"] = number
    return record


@pytest.mark.parametrize(
    "value,maximum",
    [(None, 1000), ("", 1000), ("0", 0), ("250", 250), (5000, 5000)],
    ids=["absent", "empty", "every-row", "text", "number"],
)
def test_the_credential_row_limit_reads_a_whole_number_and_an_absent_value_as_the_default(value, maximum):
    assert ASM.ParseOptions.from_params({"max_credential_rows": value}, BASE_URL).row_limit == ASM.CredentialRowLimit(maximum)
    assert ASM.ParseOptions().row_limit.maximum == ASM.CredentialRowLimit.DEFAULT == 1000


@pytest.mark.parametrize(
    "value,message",
    [
        ("-1", f"`{ROW_LIMIT}` must be 0 or greater; got -1."),
        ("1.5", f"`{ROW_LIMIT}` must be a whole number; got '1.5'."),
        ("many", f"`{ROW_LIMIT}` must be a whole number; got 'many'."),
    ],
    ids=["negative", "fraction", "word"],
)
def test_an_unusable_credential_row_limit_is_refused_in_the_terms_of_the_setting(value, message):
    with pytest.raises(ASM.ConfigurationError, match=f"^{re.escape(message)}$"):
        ASM.ParseOptions.from_params({"max_credential_rows": value}, BASE_URL)


@pytest.mark.parametrize("command", ["test-module", "fetch-incidents", "gibasm-list-leaks", "gibasm-get-issue-evidence"])
def test_the_connection_test_every_fetch_and_every_command_refuse_an_unusable_credential_row_limit_before_any_request(
    mocker, command
):
    send = mocker.patch.object(ASM.ASMPoller, "send_request", return_value=COMPANIES_RESPONSE)
    generator = mocker.patch.object(ASM.ASMPoller, "create_update_generator")
    mocker.patch.object(ASM.demisto, "debug")
    _, errors = _run_main(
        mocker,
        command,
        params={"companyId": "company-id-1", "isFetch": True, "max_credential_rows": "-5"},
        args={"company_id": "company-id-1", "issue_id": "issue-id-3"},
    )
    assert errors.call_args.args[0] == f"Failed to execute {command}. Error: `{ROW_LIMIT}` must be 0 or greater; got -5."
    send.assert_not_called()
    generator.assert_not_called()


@pytest.mark.parametrize("parser", [ASM.LeakParser, ASM.IssueParser], ids=["leak", "issue"])
def test_a_record_copies_its_first_rows_and_names_every_account_and_service_and_the_rows_left_out(parser):
    """The leak playbook asks to reset every account the incident names, so the accounts cover the rows left out too."""
    parsed = parser.parse(_leak_with_rows(5), _options(row_limit=ASM.CredentialRowLimit(2)))
    assert [(row["login"], row["password"]) for row in parsed["leaks"]] == [
        ("user0", "<pwd:len=8,stars=6>"),
        ("user1", "<pwd:len=8,stars=6>"),
    ]
    assert parsed["count"] == 5
    assert parsed["leak_logins"] == [f"user{index}" for index in range(5)]
    assert parsed["leak_domains"] == [f"svc{index}.example.com" for index in range(5)]
    assert parsed["leaks_not_copied"] == 3
    lines = parsed["summary"].splitlines()
    assert lines[lines.index("Credential rows: 5") + 1] == f"Credential rows not copied: 3 ({ROW_LIMIT})"


@pytest.mark.parametrize(
    "maximum,mode,copied,left_out,accounts,services",
    [
        (0, ASM.LeakRecordsMode.SIGNATURE, 5, 0, 5, 5),
        (5, ASM.LeakRecordsMode.SIGNATURE, 5, 0, 5, 5),
        (9, ASM.LeakRecordsMode.FULL, 5, 0, 5, 5),
        (2, ASM.LeakRecordsMode.FULL, 2, 3, 5, 5),
        (2, ASM.LeakRecordsMode.SIGNATURE, 2, 3, 5, 5),
        (2, ASM.LeakRecordsMode.REDACTED, 2, 3, 0, 5),
        (2, ASM.LeakRecordsMode.OMIT, 0, 0, 0, 0),
    ],
    ids=["zero-copies-every-row", "at-the-limit", "below-the-limit", "full", "signature", "redacted", "omit-copies-none"],
)
@pytest.mark.parametrize("parser", [ASM.LeakParser, ASM.IssueParser], ids=["leak", "issue"])
def test_a_record_says_it_left_rows_out_only_when_the_limit_cut_rows_the_mode_copies(
    parser, maximum, mode, copied, left_out, accounts, services
):
    """Under `omit` the mode keeps the rows out, not the limit; accounts and services come from every row the mode
    discloses them for, so `redacted` gives no account and every service."""
    options = _options(disclosure=ASM.LeakDisclosure(mode), row_limit=ASM.CredentialRowLimit(maximum))
    parsed = parser.parse(_leak_with_rows(5), options)
    assert (len(parsed["leaks"]), parsed["leaks_not_copied"], parsed["count"]) == (copied, left_out, 5)
    assert (len(parsed["leak_logins"]), len(parsed["leak_domains"])) == (accounts, services)
    assert ("Credential rows not copied" in parsed["summary"]) is bool(left_out)


@pytest.mark.parametrize(
    "leaks,in_grid,left_out",
    [
        ({str(index): row for index, row in enumerate(_rows(5))}, 0, 0),
        ([[row] for row in _rows(4)], 0, 0),
        (["x", None, *_rows(3), 7], 0, 3),
        ([_rows(1)[0], 7, _rows(2)[1], None, _rows(3)[2]], 1, 2),
    ],
    ids=["keyed-object", "nested-lists", "entries-that-are-no-row-first", "an-entry-that-is-no-row-among-the-rows"],
)
def test_the_rows_left_out_count_only_the_rows_the_grid_would_show(leaks, in_grid, left_out):
    """The grid takes the objects of a `leaks` list; a keyed object, nested lists and entries that are no row put
    nothing in it and never count as left out. The raw evidence keeps the first entries of each shape."""
    parsed = ASM.LeakParser.parse(_record_with_leaks(leaks), _options(row_limit=ASM.CredentialRowLimit(2)))
    assert (len(parsed["leaks"]), parsed["leaks_not_copied"]) == (in_grid, left_out)
    assert ("Credential rows not copied" in parsed["summary"]) is bool(left_out)
    assert len(json.loads(parsed["evidence"])["body"]["leaks"]) <= 2


def test_a_record_without_credential_rows_leaves_none_out():
    parsed = ASM.IssueParser.parse(ISSUES_FLAT_RESPONSE["items"][0], _options(row_limit=ASM.CredentialRowLimit(1)))
    assert (parsed["leaks"], parsed["leaks_not_copied"]) == ([], 0)
    assert "not copied" not in parsed["summary"]


@pytest.mark.parametrize("mode", list(ASM.LeakRecordsMode), ids=str)
@pytest.mark.parametrize("parser", [ASM.LeakParser, ASM.IssueParser], ids=["leak", "issue"])
def test_the_raw_evidence_carries_the_first_rows_under_the_mode_and_the_count_as_served(parser, mode):
    record = _leak_with_rows(5)
    options = _options(disclosure=ASM.LeakDisclosure(mode), row_limit=ASM.CredentialRowLimit(2))
    evidence = json.loads(parser.parse(record, options)["evidence"])
    assert evidence["body"]["leaks"] == ASM.LeakDisclosure(mode).raw({"leaks": _rows(2)})["leaks"]
    assert evidence["body"]["leaksCount"] == 5
    assert record["body"]["leaks"] == _rows(5)


def test_a_raw_payload_cuts_the_rows_of_every_record_in_the_order_served_whatever_shape_holds_them():
    """A `leaks` list and a `leaks` object keyed by row number keep their first entries; nothing else changes."""
    rows = _rows(3)
    keyed = {str(index): row for index, row in enumerate(rows)}
    payload = {"count": "2 of 2", "items": [{"id": "a", "body": {"leaks": rows}}, {"alertBody": {"leaks": keyed}}]}
    payloads = ASM.RawPayloadFilter(ASM.LeakDisclosure(ASM.LeakRecordsMode.FULL), row_limit=ASM.CredentialRowLimit(2))
    assert payloads.apply(payload, ASM.Collection.LEAKS) == {
        "count": "2 of 2",
        "items": [{"id": "a", "body": {"leaks": rows[:2]}}, {"alertBody": {"leaks": {"0": rows[0], "1": rows[1]}}}],
    }
    assert payload["items"][0]["body"]["leaks"] == rows
    assert ASM.CredentialRowLimit(0).payload(payload) is payload
    assert _options(row_limit=ASM.CredentialRowLimit(7)).raw_payloads.row_limit == ASM.CredentialRowLimit(7)


def _leak_page(*records):
    return {"count": f"{len(records)} of {len(records)}", "items": list(records), "seqUpdate": 7}


@pytest.mark.parametrize(
    "group,command,args,copied",
    [
        (ASM.LeakCommands, "list_leaks", {}, [2]),
        (ASM.IssueCommands, "list_issues", {}, [2]),
        (ASM.IssueCommands, "get_issue", {"issue_id": "issue-id-3"}, [2]),
        (ASM.IssueCommands, "extract_issue_iocs", {"issue_id": "issue-id-3"}, [None]),
    ],
    ids=["list-leaks", "list-issues", "get-issue", "extract-iocs"],
)
def test_a_feed_command_copies_the_first_rows_of_a_record_and_says_how_many_it_left_out(
    client, mocker, group, command, args, copied
):
    """`gibasm-extract-issue-iocs` outputs identifiers, which carry no row."""
    mocker.patch.object(client.poller, "send_request", return_value=_leak_page(_leak_with_rows(5)))
    commands = group(client, _options(row_limit=ASM.CredentialRowLimit(2)), UNPACED)
    results = getattr(commands, command)(ASM.CommandArgs({"company_id": "company-id-1", **args}))
    main = results[0] if isinstance(results, list) else results
    raw = json.dumps(main.raw_response)
    assert [login for login in (f'"user{index}"' for index in range(5)) if login in raw] == ['"user0"', '"user1"']
    records = main.outputs if isinstance(main.outputs, list) else [main.outputs]
    assert [len(record["leaks"]) if "leaks" in record else None for record in records] == copied
    assert main.readable_output.endswith(
        f"\n3 credential row(s) not copied, 3 of record issue-id-3: `{ROW_LIMIT}` is set to `2`."
    )


@pytest.mark.parametrize(
    "group,command,args",
    [
        (ASM.LeakCommands, "list_leaks", {}),
        (ASM.IssueCommands, "list_issues", {}),
        (ASM.IssueCommands, "get_issue", {"issue_id": "issue-id-3"}),
        (ASM.IssueCommands, "extract_issue_iocs", {"issue_id": "issue-id-3"}),
    ],
    ids=["list-leaks", "list-issues", "get-issue", "extract-iocs"],
)
def test_a_feed_command_under_omit_says_no_row_was_left_out_by_the_limit(client, mocker, group, command, args):
    """`omit` withholds every row, so the limit leaves none out and the War Room line would blame the wrong setting."""
    mocker.patch.object(client.poller, "send_request", return_value=_leak_page(_leak_with_rows(5)))
    omitted = _options(disclosure=ASM.LeakDisclosure(ASM.LeakRecordsMode.OMIT), row_limit=ASM.CredentialRowLimit(2))
    results = getattr(group(client, omitted, UNPACED), command)(ASM.CommandArgs({"company_id": "company-id-1", **args}))
    main = results[0] if isinstance(results, list) else results
    assert "not copied" not in main.readable_output
    assert "user0" not in json.dumps(main.raw_response)


def test_a_listing_names_each_record_whose_rows_were_cut_and_none_other(client, mocker):
    first = dict(_leak_with_rows(4), id="leak-1")
    second = dict(_leak_with_rows(3), id="leak-2")
    whole = dict(_leak_with_rows(2), id="leak-3")
    mocker.patch.object(client.poller, "send_request", return_value=_leak_page(first, whole, second))
    main, _ = ASM.LeakCommands(client, _options(row_limit=ASM.CredentialRowLimit(2)), UNPACED).list_leaks(
        ASM.CommandArgs({"company_id": "company-id-1"})
    )
    assert [record["leaks_not_copied"] for record in main.outputs] == [2, 0, 1]
    assert main.readable_output.endswith(
        f"\n3 credential row(s) not copied, 2 of record leak-1 and 1 of record leak-2: `{ROW_LIMIT}` is set to `2`."
    )
    every_row = ASM.LeakCommands(client, _options(row_limit=ASM.CredentialRowLimit(0)), UNPACED)
    main, _ = every_row.list_leaks(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert [len(record["leaks"]) for record in main.outputs] == [4, 2, 3]
    assert "not copied" not in main.readable_output


def test_the_evidence_commands_keep_their_own_limit_and_copy_rows_past_the_credential_row_limit(client, mocker):
    rows = _rows(5)
    mocker.patch.object(client.poller, "get_issue_evidence", return_value={"items": rows, "count": 5})
    bulk = {"items": [{"issueId": "leak-1", "category": "Leaked Credentials", "items": rows}]}
    mocker.patch.object(client.poller, "get_issues_evidence_bulk", return_value=bulk)
    commands = ASM.IssueCommands(client, _options(row_limit=ASM.CredentialRowLimit(2)), UNPACED)
    single = commands.get_issue_evidence(ASM.CommandArgs({"issue_id": "leak-1"}))
    several = commands.get_issue_evidence_bulk(ASM.CommandArgs({"issue_ids": "leak-1"}))
    assert (len(single.outputs["items"]), len(single.raw_response["items"])) == (5, 5)
    assert (len(several.outputs[0]["items"]), len(several.raw_response["items"][0]["items"])) == (5, 5)
    assert "not copied" not in single.readable_output + several.readable_output
    limited = commands.get_issue_evidence(ASM.CommandArgs({"issue_id": "leak-1", "limit": "3"}))
    assert len(limited.outputs["items"]) == 3


def test_changing_the_credential_row_limit_moves_the_content_hash_and_not_the_source_hash():
    """The source hash parses every row: a new limit leaves it alone, and a password changed past every limit moves it."""
    record = _leak_with_rows(ASM.CredentialRowLimit.DEFAULT + 1)
    changed = json.loads(json.dumps(record))
    changed["body"]["leaks"][-1]["password"] = "b******6"
    for parser in (ASM.LeakParser, ASM.IssueParser):
        heads = {
            ASM.ContentHash.of(_fetched(parser, record, options=_options(row_limit=ASM.CredentialRowLimit(maximum))))
            for maximum in (2, 3, 0)
        }
        assert len(heads) == 3, parser.COLLECTION
        assert ASM.SourceHash.of(parser, record) != ASM.SourceHash.of(parser, changed), parser.COLLECTION
    assert ASM.SourceHash.OPTIONS.row_limit == ASM.CredentialRowLimit(0)


def test_the_number_of_rows_left_out_is_derived_and_moves_no_hash():
    """`leaks` carries the rows the limit keeps; hashing the number beside them would move the source hash of every record."""
    parsed = _fetched(ASM.LeakParser, _leak_with_rows(5), options=_options(row_limit=ASM.CredentialRowLimit(2)))
    assert parsed["leaks_not_copied"] == 3
    without = {key: value for key, value in parsed.items() if key != "leaks_not_copied"}
    assert ASM.ContentHash.of(without) == ASM.ContentHash.of(parsed)


def test_the_credential_row_limit_sits_beside_leaked_credential_rows_and_its_help_says_what_it_leaves_whole():
    names = [parameter["name"] for parameter in INTEGRATION_YML["configuration"]]
    assert names[names.index("leak_records_mode") + 1] == "max_credential_rows"
    setting = YML_PARAMETERS["max_credential_rows"]
    assert (setting["display"], setting["type"], setting["section"], setting.get("advanced"), setting["required"]) == (
        ROW_LIMIT,
        0,
        "Optimize",
        True,
        False,
    )
    assert int(setting["defaultvalue"]) == ASM.CredentialRowLimit.DEFAULT
    for phrase in (
        "`0` copies every row",
        "**GIB ASM Leak Count**",
        "**GIB ASM Leak Accounts**",
        "**GIB ASM Leak Domains**",
        "`gibasm-get-issue-evidence`",
        "`gibasm-get-issue-evidence-bulk`",
        "their `limit` argument bounds the rows in the context and the War Room",
        "their raw response keeps every row the API served",
        "*Changing a setting*",
    ):
        assert phrase in setting["additionalinfo"], phrase
    assert "up to their own `limit`" not in setting["additionalinfo"]


@pytest.mark.parametrize(
    "command,prefix",
    [("gibasm-list-issues", "GIBASM.Issue"), ("gibasm-get-issue", "GIBASM.Issue"), ("gibasm-list-leaks", "GIBASM.Leak")],
)
def test_the_record_commands_declare_how_many_rows_the_limit_left_out(command, prefix):
    [declared] = [output for output in YML_COMMANDS[command]["outputs"] if output["contextPath"] == f"{prefix}.leaks_not_copied"]
    assert declared["type"] == "number"
    assert ROW_LIMIT in declared["description"]


def test_get_company_assets_returns_the_configured_scope(asset_commands, mocker):
    mocker.patch.object(asset_commands.client.poller, "get_seed_assets", return_value=COMPANY_SCOPE_RESPONSE)
    result = asset_commands.get_company_assets(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert result.outputs["confirmed_domain"] == COMPANY_SCOPE_RESPONSE["confirmedDomain"]


def test_change_asset_status_validates_the_status(asset_commands):
    with pytest.raises(ASM.DemistoException, match="Unknown asset status"):
        asset_commands.change_asset_status(ASM.CommandArgs({"asset_ids": "a", "status": "archived"}))


def test_change_asset_status_writes_the_lowercase_form_the_sdk_takes(asset_commands, mocker):
    """The SDK checks the status against its lowercase set; a capitalized value would be refused there."""
    write = mocker.patch.object(asset_commands.client.poller, "send_request", return_value={"status": "Ok"})
    result = asset_commands.change_asset_status(
        ASM.CommandArgs({"asset_ids": "asset-1", "status": "Confirmed", "acknowledge_license_impact": "true"})
    )
    assert write.call_args.kwargs["json"] == {"assetsId": ["asset-1"], "status": "confirmed"}
    assert [(row["id"], row["status"]) for row in result.outputs] == [("asset-1", "confirmed")]


def test_asset_mutation_requires_at_least_one_scope_argument(asset_commands):
    with pytest.raises(ASM.DemistoException, match="At least one of"):
        asset_commands.add_assets(ASM.CommandArgs({"company_id": "company-id-1"}))
    with pytest.raises(ASM.DemistoException, match="At least one of"):
        asset_commands.add_assets(ASM.CommandArgs({"company_id": "company-id-1", "confirmed_domain": " , "}))


def test_a_scope_list_drops_empty_entries(asset_commands, mocker):
    write = mocker.patch.object(asset_commands.client.poller, "add_assets", return_value={"status": "Ok"})
    args = ASM.CommandArgs(
        {
            "company_id": "company-id-1",
            "confirmed_domain": "example.com,\n",
            "excluded_ip": ",203.0.113.9",
            "acknowledge_license_impact": "true",
        }
    )
    asset_commands.add_assets(args)
    assert write.call_args.kwargs == {
        "confirmed_domain": ["example.com"],
        "excluded_domain": None,
        "confirmed_ip": None,
        "excluded_ip": ["203.0.113.9"],
    }


@pytest.mark.parametrize(
    "scope",
    [
        {"confirmed_domain": "example.com"},
        {"confirmed_ip": "203.0.113.9"},
        {"confirmed_domain": "example.com", "excluded_ip": "203.0.113.9"},
    ],
    ids=["domain", "address", "with-an-exclusion"],
)
def test_adding_a_confirmed_domain_or_address_needs_the_license_acknowledgment(asset_commands, mocker, scope):
    """A confirmed domain or address becomes a permanent ASM asset that the license counts; no endpoint deletes it."""
    write = mocker.patch.object(asset_commands.client.poller, "add_assets", return_value={"status": "ok"})
    for acknowledgment in ({}, {"acknowledge_license_impact": "false"}):
        with pytest.raises(ASM.ConfigurationError, match=re.escape(ASM.AssetCommands.CONFIRMATION_NOT_ACKNOWLEDGED)):
            asset_commands.add_assets(ASM.CommandArgs({"company_id": "company-id-1", **scope, **acknowledgment}))
    write.assert_not_called()
    asset_commands.add_assets(ASM.CommandArgs({"company_id": "company-id-1", **scope, "acknowledge_license_impact": "true"}))
    assert write.call_count == 1


@pytest.mark.parametrize(
    "scope",
    [
        {"excluded_domain": "example.net"},
        {"excluded_ip": "203.0.113.9"},
        {"confirmed_domain": "example.com", "excluded_ip": "203.0.113.9"},
    ],
    ids=["domain", "address", "with-a-confirmed-entry"],
)
def test_taking_a_domain_or_address_off_the_excluded_list_needs_the_license_acknowledgment(asset_commands, mocker, scope):
    """An excluded domain or address leaves status `false` for `new`, which the license counts."""
    write = mocker.patch.object(asset_commands.client.poller, "remove_assets", return_value={"status": "ok"})
    for acknowledgment in ({}, {"acknowledge_license_impact": "false"}):
        with pytest.raises(ASM.ConfigurationError, match=re.escape(ASM.AssetCommands.UNEXCLUSION_NOT_ACKNOWLEDGED)):
            asset_commands.remove_assets(ASM.CommandArgs({"company_id": "company-id-1", **scope, **acknowledgment}))
    write.assert_not_called()
    asset_commands.remove_assets(ASM.CommandArgs({"company_id": "company-id-1", **scope, "acknowledge_license_impact": "true"}))
    assert write.call_count == 1


def test_adding_only_exclusions_or_removing_only_confirmations_needs_no_license_acknowledgment(asset_commands, mocker):
    """An excluded domain or address, in status `false`, is not counted by the license; a confirmed one taken off its
    list goes to `new`, which the license counts as it counted `confirmed`."""
    add = mocker.patch.object(asset_commands.client.poller, "add_assets", return_value={"status": "ok"})
    remove = mocker.patch.object(asset_commands.client.poller, "remove_assets", return_value={"status": "ok"})
    asset_commands.add_assets(
        ASM.CommandArgs({"company_id": "company-id-1", "excluded_domain": "example.net", "excluded_ip": "203.0.113.9"})
    )
    asset_commands.remove_assets(ASM.CommandArgs({"company_id": "company-id-1", "confirmed_domain": "example.com"}))
    assert (add.call_count, remove.call_count) == (1, 1)


def test_the_add_assets_help_names_the_acknowledgment_and_warns_against_adding_a_look_alike_domain():
    argument = _yaml_argument("gibasm-add-assets", "acknowledge_license_impact")
    assert (argument.get("required", False), argument["predefined"]) == (False, ["true", "false"])
    assert "confirmed_domain" in argument["description"]
    assert "confirmed_ip" in argument["description"]
    description = YML_COMMANDS["gibasm-add-assets"]["description"]
    assert "Requires `acknowledge_license_impact=true` to confirm a domain or IP" in description
    assert "Never add a look-alike domain" in description
    removal = _yaml_argument("gibasm-remove-assets", "acknowledge_license_impact")
    assert (removal.get("required", False), removal["predefined"]) == (False, ["true", "false"])
    assert "excluded_domain" in removal["description"]
    assert "excluded_ip" in removal["description"]
    assert (
        "Requires `acknowledge_license_impact=true` to take a domain or IP off the excluded list"
        in (YML_COMMANDS["gibasm-remove-assets"]["description"])
    )


@pytest.mark.parametrize("typed", ["new", "confirmed", "Confirmed"])
@pytest.mark.parametrize("acknowledgment", [{}, {"acknowledge_license_impact": "false"}], ids=["absent", "false"])
def test_setting_new_or_confirmed_on_an_asset_needs_the_license_acknowledgment(asset_commands, mocker, typed, acknowledgment):
    """An excluded asset set to `new` or `confirmed` starts to count, and so does a `new` one confirmed in a company that
    counts only its confirmed assets; the command reads neither the asset's status nor the company's setting first."""
    send = mocker.patch.object(asset_commands.client.poller, "send_request")
    write = mocker.patch.object(asset_commands.client.poller, "change_asset_status")
    with pytest.raises(ASM.ConfigurationError, match=f"^{re.escape(ASM.AssetCommands.STATUS_NOT_ACKNOWLEDGED)}$"):
        asset_commands.change_asset_status(ASM.CommandArgs({"asset_ids": "asset-1,asset-2", "status": typed, **acknowledgment}))
    send.assert_not_called()
    write.assert_not_called()
    assert ASM.StatusWriteLedger.load() == []


def test_excluding_an_asset_needs_no_license_acknowledgment_and_an_acknowledged_confirmation_is_written(asset_commands, mocker):
    """An excluded asset, in status `false`, is not counted by the license."""
    write = mocker.patch.object(asset_commands.client.poller, "change_asset_status", return_value={"status": "Ok"})
    asset_commands.change_asset_status(ASM.CommandArgs({"asset_ids": "asset-1", "status": "false"}))
    asset_commands.change_asset_status(
        ASM.CommandArgs({"asset_ids": "asset-2", "status": "confirmed", "acknowledge_license_impact": "true"})
    )
    assert [call.args for call in write.call_args_list] == [(["asset-1"], "false"), (["asset-2"], "confirmed")]


def test_the_asset_status_command_asks_for_the_license_acknowledgment_for_the_statuses_that_can_make_an_asset_count():
    argument = _yaml_argument("gibasm-change-asset-status", "acknowledge_license_impact")
    assert (argument.get("required", False), argument["predefined"]) == (False, ["true", "false"])
    for phrase in ("`new` or `confirmed`", "excluded", "only its confirmed assets", "Not needed for `false`"):
        assert phrase in argument["description"], phrase
    description = YML_COMMANDS["gibasm-change-asset-status"]["description"]
    assert "**Affects license quota.** Requires `acknowledge_license_impact=true` to set `new` or `confirmed`" in description
    assert "takes no license acknowledgment" not in description


def test_the_scope_table_renders_an_entry_that_is_not_text():
    """The lists are the API's; a number among them is shown, not refused as an unexpected error."""
    scope = {
        "company_id": "c",
        "confirmed_domain": ["example.com", 7],
        "excluded_domain": [],
        "confirmed_ip": [],
        "excluded_ip": [],
    }
    assert "example.com, 7" in ASM.AssetCommands._scope_table(scope)


@pytest.mark.parametrize(
    "command,args",
    [
        ("create_client", {"name": "Acme", "country": "AD", "partner_id": "partner-1"}),
        ("create_user", {"name": "A", "email": "u@example.com", "role": "user", "access_type": "client", "client_id": "c"}),
        ("create_company", {"client_id": "c", "root": "example.com", "name": "n"}),
        ("create_companies_bulk", {"companies": '[{"client_id": "c", "root": "example.com", "name": "n"}]'}),
        ("update_company", {"company_id": "c", "name": "n"}),
    ],
)
def test_every_license_write_needs_the_acknowledgment(provisioning_commands, mocker, command, args):
    send = mocker.patch.object(provisioning_commands.client.poller, "send_request")
    with pytest.raises(ASM.ConfigurationError, match="^This command changes what counts against the Group-IB ASM license"):
        getattr(provisioning_commands, command)(ASM.CommandArgs(args))
    with pytest.raises(ASM.ConfigurationError, match="acknowledge_license_impact"):
        getattr(provisioning_commands, command)(ASM.CommandArgs({**args, "acknowledge_license_impact": "false"}))
    send.assert_not_called()


def test_create_company_names_a_missing_field_before_the_acknowledgment(provisioning_commands):
    with pytest.raises(ASM.ConfigurationError, match="^A company needs client_id, root, name.$"):
        provisioning_commands.create_company(ASM.CommandArgs({}))


def test_create_company_defaults_the_license_type(provisioning_commands, mocker):
    create = mocker.patch.object(provisioning_commands.client, "create_company", return_value={"status": "Ok"})
    provisioning_commands.create_company(
        ASM.CommandArgs({"client_id": "c1", "root": "example.com", "name": "Example", "acknowledge_license_impact": "true"})
    )
    assert create.call_args.args[0] == {
        "clientId": "c1",
        "root": "example.com",
        "name": "Example",
        "licenseType": "asm",
        "activeScan": False,
        "subAsRoot": False,
        # The API refuses a body without `branch` ("Input should be a valid list") and accepts [].
        "branch": [],
    }


def test_create_company_reports_the_new_company_under_id(provisioning_commands, mocker):
    """The API answers with `result.companyId`; every other command joins on `id`."""
    answer = {
        "status": "OK",
        "result": {"companyId": "new-company", "name": "Example", "domain": "example.org", "clientId": "c1"},
    }
    mocker.patch.object(provisioning_commands.client, "create_company", return_value=answer)
    result = provisioning_commands.create_company(
        ASM.CommandArgs(
            {
                "client_id": "c1",
                "root": "example.org",
                "name": "Example",
                "branch": "Retail",
                "acknowledge_license_impact": "true",
            }
        )
    )
    assert result.outputs["id"] == "new-company"
    assert result.outputs["domain"] == "example.org"
    assert result.outputs["response_status"] == "OK"
    assert "status" not in result.outputs
    assert "new-company" in result.readable_output
    assert result.raw_response == answer


@pytest.mark.parametrize(
    "body, bulk, expected",
    [
        (
            {"error": "Client Example reach limit of 5 active companies."},
            False,
            "Client Example reach limit of 5 active companies.",
        ),
        (
            {"errors": [{"field": "branch", "message": "Input should be a valid list"}]},
            True,
            "branch: Input should be a valid list",
        ),
        # A bulk create lists the companies it refused beside the ones it created.
        ({"status": "FAILED", "items": [], "errors": [{"name": "One", "error": "limit", "status": 403}]}, True, None),
        # One company refused is the whole write refused.
        (
            {"status": "Errors occurred during saving", "errors": [{"company-1": "Domain is invalid"}], "companies": {}},
            False,
            "company-1: Domain is invalid",
        ),
        ({"detail": "Not enough rights"}, False, "Not enough rights"),
        ({"message": "Forbidden"}, False, "Forbidden"),
        ({"status": "error", "message": "Forbidden", "code": 403}, False, "Forbidden"),
        ({"errors": ["Client not found"]}, False, "Client not found"),
        (
            {"detail": [{"loc": ["body", "name"], "msg": "field required"}]},
            False,
            '[{"loc": ["body", "name"], "msg": "field required"}]',
        ),
        ("Bad request", False, "Bad request"),
        ([], False, "[]"),
        ({"status": "OK", "result": {"companyId": "x"}}, False, None),
        ({"status": "Ok", "errors": []}, False, None),
    ],
)
def test_an_admin_write_refusal_reads_the_reason_the_api_gives(body, bulk, expected):
    assert ASM.AdminWriteResponse(body).refusal(bulk=bulk) == expected


@pytest.mark.parametrize(
    "status,body,expected",
    [
        (400, {}, "HTTP 400: {}"),
        (403, {"status": "error"}, 'HTTP 403: {"status": "error"}'),
        (403, {"message": "Forbidden"}, "Forbidden"),
        (500, {"status": "Ok"}, 'HTTP 500: {"status": "Ok"}'),
        (200, {}, None),
        (207, {"status": "Ok", "items": []}, None),
        (None, {}, None),
    ],
    ids=["400-empty", "403-no-reason", "403-message", "500", "200", "207", "status-unknown"],
)
def test_an_admin_write_answered_outside_200_and_207_is_a_refusal_whatever_its_body(status, body, expected):
    """A refusal is never reported as a submitted request; without the status, the body alone decides."""
    assert ASM.AdminWriteResponse(body).refusal(status=status) == expected


def test_a_single_create_the_api_refused_in_another_form_is_an_error(provisioning_commands, mocker):
    """A refusal is never reported as a submitted request."""
    refused = {"status": "Errors occurred during saving", "errors": [{"company-1": "Domain is invalid"}], "companies": {}}
    mocker.patch.object(provisioning_commands.client.poller, "send_request", return_value=refused)
    args = {"client_id": "c1", "root": "example.com", "name": "Acme", "acknowledge_license_impact": "true"}
    with pytest.raises(ASM.ApiRefusal, match="^ASM refused POST api/v1/companies/create: company-1: Domain is invalid$"):
        provisioning_commands.create_company(ASM.CommandArgs(args))


def test_create_companies_bulk_builds_one_body_per_entry(provisioning_commands, mocker):
    create = mocker.patch.object(
        provisioning_commands.client,
        "create_companies_bulk",
        return_value={
            "status": "Ok",
            "count": 2,
            "result": [{"status": "Ok", "result": {"companyId": "new-1", "name": "One"}}],
            "errors": [{"name": "Two", "root": "two.example.com", "status": 400, "error": "duplicate"}],
        },
    )
    result = provisioning_commands.create_companies_bulk(
        ASM.CommandArgs(
            {
                "companies": json.dumps(
                    [
                        {"client_id": "c1", "root": "one.example.com", "name": "One", "branch": "Retail"},
                        {"client_id": "c1", "root": "two.example.com", "name": "Two"},
                    ]
                ),
                "acknowledge_license_impact": "true",
            }
        )
    )
    bodies = create.call_args.args[0]["companies"]
    assert [body["name"] for body in bodies] == ["One", "Two"]
    assert bodies[0]["branch"] == ["Retail"]
    assert result.outputs["created"] == [{"companyId": "new-1", "name": "One"}]
    assert result.outputs["errors"][0]["error"] == "duplicate"

    with pytest.raises(ASM.DemistoException, match="needs client_id"):
        provisioning_commands.create_companies_bulk(
            ASM.CommandArgs({"companies": json.dumps([{"root": "x", "name": "y"}]), "acknowledge_license_impact": "true"})
        )
    with pytest.raises(ASM.DemistoException, match="valid JSON"):
        provisioning_commands.create_companies_bulk(
            ASM.CommandArgs({"companies": "not json", "acknowledge_license_impact": "true"})
        )


def test_a_bulk_create_the_api_refused_entirely_lists_the_reason_per_company(provisioning_commands, mocker):
    answer = {
        "status": "FAILED",
        "count": 0,
        "items": [],
        "errors": [
            {"name": "One", "root": "one.example.com", "clientId": "c1", "error": "Client reached limit of 5", "status": 403}
        ],
    }
    _answering(mocker, provisioning_commands.client, 207, answer)
    result = provisioning_commands.create_companies_bulk(
        ASM.CommandArgs(
            {
                "companies": json.dumps([{"client_id": "c1", "root": "one.example.com", "name": "One"}]),
                "acknowledge_license_impact": "true",
            }
        )
    )
    assert result.outputs["status"] == "FAILED"
    assert result.outputs["created"] == []
    assert result.outputs["errors"][0]["error"] == "Client reached limit of 5"
    assert "0 created, 1 refused" in result.readable_output
    assert "Client reached limit of 5" in result.readable_output


def _declared_leaves(command, prefix):
    """The output paths `command` declares under `prefix`, without it."""
    return {output["contextPath"][len(prefix) + 1 :] for output in YML_COMMANDS[command]["outputs"]}


def _written_leaves(value, path=""):
    """The paths a context entry fills: a key's path, and inside a list of objects each key of its rows."""
    if isinstance(value, dict):
        return {leaf for key, item in value.items() for leaf in _written_leaves(item, f"{path}.{key}" if path else key)}
    if isinstance(value, list) and value and all(isinstance(row, dict) for row in value):
        return {leaf for row in value for leaf in _written_leaves(row, path)}
    return {path}


@pytest.mark.parametrize(
    "command,args,answer",
    [
        (
            "gibasm-create-company",
            {"client_id": "c1", "root": "example.com", "name": "Example"},
            {
                "status": "Ok",
                "result": {"companyId": "company-new", "name": "Example", "domain": "example.com", "clientName": "C"},
            },
        ),
        (
            "gibasm-create-client",
            {"name": "Acme", "country": "US", "partner_id": "p1"},
            {"status": "Ok", "result": {"clientId": "client-new"}},
        ),
        (
            "gibasm-create-user",
            {"name": "A", "email": "user@example.com", "role": "user", "access_type": "client", "client_id": "c1"},
            {"status": "Ok", "result": {"userId": "user-new", "clientId": "c1"}},
        ),
        (
            "gibasm-create-companies-bulk",
            {"companies": json.dumps([{"client_id": "c1", "root": "example.com", "name": "Example"}])},
            {
                "status": "Ok",
                "count": 1,
                "items": [
                    {
                        "status": "Ok",
                        "result": {"companyId": "company-new", "name": "Example", "domain": "example.com", "clientName": "C"},
                    }
                ],
                "errors": [{"clientId": "c1", "name": "Two", "root": "two.example.com", "error": "duplicate", "status": 400}],
            },
        ),
    ],
    ids=["create-company", "create-client", "create-user", "create-companies-bulk"],
)
def test_a_create_command_declares_the_keys_its_documented_answer_gives_and_no_other(
    client, router, mocker, command, args, answer
):
    """Each answer is a status and the created record under `result`; a bulk create lists the created and refused ones."""
    mocker.patch.object(client.poller, "send_request", return_value=answer)
    result = router.route(command, {**args, "acknowledge_license_impact": "true"})
    assert _declared_leaves(command, result.outputs_prefix) == _written_leaves(result.outputs)


@pytest.mark.parametrize(
    "parser,record",
    [
        (ASM.IssueParser, _issue_record()),
        (ASM.IssueParser, _leak_issue_record()),
        (ASM.LeakParser, _leak_issue_record()),
        (ASM.LeakParser, _leak_record()),
    ],
    ids=["issue", "leaked-credential-issue", "leak", "documented-leak-alert"],
)
def test_an_issue_or_a_leak_carries_no_key_the_live_api_leaves_empty(parser, record):
    """The documented record shape names them and the API fills none; no field and no output takes them."""
    unread = {
        "asset_type",
        "client_id",
        "client_name",
        "issue_hash",
        "alert_hash",
        "recommendation",
        "test_id",
        "lifetime",
        "tags",
    }
    if parser is ASM.LeakParser:
        unread.add("score")
    assert not unread & set(parser.parse(record, DEFAULT_OPTIONS))


def test_a_bulk_create_reads_the_created_companies_from_items(provisioning_commands, mocker):
    answer = {"status": "OK", "count": 1, "items": [{"companyId": "new-1", "name": "One"}], "errors": []}
    mocker.patch.object(provisioning_commands.client, "create_companies_bulk", return_value=answer)
    result = provisioning_commands.create_companies_bulk(
        ASM.CommandArgs(
            {
                "companies": json.dumps([{"client_id": "c1", "root": "one.example.com", "name": "One"}]),
                "acknowledge_license_impact": "true",
            }
        )
    )
    assert result.outputs["created"] == [{"companyId": "new-1", "name": "One"}]


def test_a_bulk_create_answer_that_lists_no_company_says_what_the_api_answered(provisioning_commands, mocker):
    mocker.patch.object(
        provisioning_commands.client, "create_companies_bulk", return_value={"status": "Ok", "items": [], "errors": []}
    )
    result = provisioning_commands.create_companies_bulk(
        ASM.CommandArgs(
            {
                "companies": json.dumps([{"client_id": "c1", "root": "one.example.com", "name": "One"}]),
                "acknowledge_license_impact": "true",
            }
        )
    )
    assert result.readable_output == (
        "Bulk create request submitted for 1 company(ies): 0 created, 0 refused. "
        "The API answered with status `Ok` and listed no company."
    )


def test_a_bulk_create_with_an_unreadable_field_is_an_error(provisioning_commands, mocker):
    mocker.patch.object(
        provisioning_commands.client.poller,
        "send_request",
        return_value={"errors": [{"field": "companies", "message": "Input should be a valid list"}]},
    )
    with pytest.raises(ASM.DemistoException, match="companies: Input should be a valid list"):
        provisioning_commands.create_companies_bulk(
            ASM.CommandArgs(
                {
                    "companies": json.dumps([{"client_id": "c1", "root": "x.example.com", "name": "x"}]),
                    "acknowledge_license_impact": "true",
                }
            )
        )


def test_update_company_sends_the_two_booleans_and_refuses_an_empty_update(provisioning_commands, mocker):
    update = mocker.patch.object(provisioning_commands.client, "update_company", return_value={"status": "Ok"})
    provisioning_commands.update_company(
        ASM.CommandArgs(
            {
                "company_id": "company-id-1",
                "use_only_confirmed_assets": "true",
                "use_auto_resolving_cloud_assets": "false",
                "acknowledge_license_impact": "true",
            }
        )
    )
    assert update.call_args.args[0] == {
        "companyId": "company-id-1",
        "useOnlyConfirmedAssets": True,
        "useAutoResolvingCloudAssets": False,
    }
    with pytest.raises(ASM.DemistoException, match="Nothing to update"):
        provisioning_commands.update_company(
            ASM.CommandArgs({"company_id": "company-id-1", "acknowledge_license_impact": "true"})
        )


def test_update_company_sends_the_branches_as_a_list_and_can_switch_a_flag_off(provisioning_commands, mocker):
    """The API answers a `branches` string with an unexplained HTTP 400 and takes a list."""
    update = mocker.patch.object(provisioning_commands.client, "update_company", return_value={"status": "ok"})
    result = provisioning_commands.update_company(
        ASM.CommandArgs(
            {
                "company_id": "company-id-1",
                "branches": "Commerce and Shopping, Information Technology",
                "use_only_confirmed_assets": "false",
                "acknowledge_license_impact": "true",
            }
        )
    )
    assert update.call_args.args[0] == {
        "companyId": "company-id-1",
        "branches": ["Commerce and Shopping", "Information Technology"],
        "useOnlyConfirmedAssets": False,
    }
    assert result.outputs == {"response_status": "ok", "id": "company-id-1"}


@pytest.mark.parametrize(
    "command,args,answer,prefix",
    [
        (
            "gibasm-update-company",
            {"company_id": "company-id-1", "name": "Example"},
            {"status": "Ok"},
            "GIBASM.Company",
        ),
        (
            "gibasm-create-company",
            {"client_id": "c1", "root": "example.com", "name": "Example"},
            {"status": "Ok", "result": {"companyId": "company-id-1", "status": "active"}},
            "GIBASM.Company",
        ),
        (
            "gibasm-create-client",
            {"name": "Acme", "country": "US", "partner_id": "p1"},
            {"status": "Ok", "result": {"clientId": "client-1"}},
            "GIBASM.Client",
        ),
        (
            "gibasm-create-user",
            {"name": "A", "email": "user@example.com", "role": "user", "access_type": "client", "client_id": "c1"},
            {"status": "Ok", "result": {"userId": "user-1"}},
            "GIBASM.User",
        ),
    ],
    ids=["update-company", "create-company", "create-client", "create-user"],
)
def test_a_write_acknowledgment_leaves_the_record_s_own_status_alone(client, router, mocker, command, args, answer, prefix):
    """`gibasm-list-companies` fills `GIBASM.Company.status` with the company's status, and an update merges into
    that entry, so the acknowledgment goes under `response_status`."""
    mocker.patch.object(client.poller, "send_request", return_value=answer)
    result = router.route(command, {**args, "acknowledge_license_impact": "true"})
    assert result.outputs_prefix == prefix
    assert result.outputs["response_status"] == "Ok"
    assert result.outputs.get("status") == answer.get("result", {}).get("status")


@pytest.mark.parametrize(
    "access_type,argument,key", [("client", "client_id", "clientId"), ("partner", "partner_id", "partnerId")]
)
def test_create_user_carries_the_client_or_partner(provisioning_commands, mocker, access_type, argument, key):
    create = mocker.patch.object(provisioning_commands.client, "create_user", return_value={"status": "Ok"})
    provisioning_commands.create_user(
        ASM.CommandArgs(
            {
                "name": "A",
                "email": "user@example.com",
                "role": "user",
                "access_type": access_type,
                argument: "c1",
                "acknowledge_license_impact": "true",
            }
        )
    )
    assert create.call_args.args[0] == {
        "name": "A",
        "email": "user@example.com",
        "role": "user",
        "accessType": access_type,
        key: "c1",
    }


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"role": "owner"}, "Unknown user role"),
        ({"access_type": "tenant"}, "Unknown access type"),
        ({"client_id": ""}, "needs `client_id`"),
        ({"access_type": "partner"}, "needs `partner_id`"),
    ],
)
def test_create_user_checks_what_the_api_would_refuse(provisioning_commands, mocker, overrides, message):
    create = mocker.patch.object(provisioning_commands.client, "create_user")
    args = {
        "name": "A",
        "email": "user@example.com",
        "role": "read only",
        "access_type": "client",
        "client_id": "c1",
        "acknowledge_license_impact": "true",
        **overrides,
    }
    with pytest.raises(ASM.DemistoException, match=message):
        provisioning_commands.create_user(ASM.CommandArgs(args))
    create.assert_not_called()


@pytest.mark.parametrize("status", ["new", "blocked"])
def test_list_companies_refuses_a_status_the_api_does_not_know(tenancy_commands, mocker, status):
    """The API documents `active` and `deleted` as the company statuses it filters on."""
    listing = mocker.patch.object(tenancy_commands.client, "list_companies", return_value=[])
    with pytest.raises(ASM.DemistoException, match="Unknown company status value"):
        tenancy_commands.list_companies(ASM.CommandArgs({"status": status}))
    listing.assert_not_called()
    tenancy_commands.list_companies(ASM.CommandArgs({"status": "Deleted"}))
    assert listing.call_args.kwargs["status"] == ["deleted"]


def test_dashboard_scores_flattens_the_sdk_model(report_commands, mocker):
    from ciaops import ASMDashboardScores

    scores = mocker.patch.object(
        report_commands.client, "get_dashboard_scores", return_value=ASMDashboardScores(raw_response=DASHBOARD_RESPONSE)
    )
    result = report_commands.get_dashboard_scores(
        ASM.CommandArgs({"company_id": "company-id-1", "date_from": "2025-04-01T22:00:00-03:00", "date_to": "2025-04-30"})
    )
    assert scores.call_args.kwargs == {"company_id": "company-id-1", "date_from": "2025-04-02", "date_to": "2025-04-30"}
    assert (result.outputs["current_score"], result.outputs["score_change"], result.outputs["score_trend"]) == (
        7.6,
        0.0,
        "stable",
    )
    assert set(result.outputs["severity"]) == {"critical", "high", "medium", "low"}
    assert set(result.outputs["counters"]) == {
        "new_assets",
        "new_issues",
        "resolved_issues",
        "ignored_issues",
    }
    assert result.outputs["industry_score"] == [{"industry": "Retail", "score": 6.5}]
    assert result.outputs["category_checks"][0] == {
        "name": "Vulnerabilities",
        "last_score": 0.8,
        "new": {"crit": 0, "high": 0, "medium": 0, "low": 0},
        "total": {"crit": 9, "high": 0, "medium": 0, "low": 0},
    }


def test_a_company_without_a_report_has_no_score(report_commands, mocker):
    """The SDK reads a missing score as 0.0, the worst posture on the scale; the context leaves it empty."""
    from ciaops import ASMDashboardScores

    mocker.patch.object(report_commands.client, "get_dashboard_scores", return_value=ASMDashboardScores(raw_response={}))
    result = report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert (result.outputs["current_score"], result.outputs["previous_score"], result.outputs["score_change"]) == (
        None,
        None,
        None,
    )
    assert result.outputs["score_trend"] is None
    assert result.outputs["category_checks"] == []


@pytest.mark.parametrize(
    "change,expected",
    [(0.3, "improving"), (-0.1, "declining"), (0, "stable"), (0.0, "stable"), (None, None), ("1", None), (True, None)],
)
def test_the_score_trend_follows_the_change_asm_reports_and_is_empty_without_one(report_commands, mocker, change, expected):
    """The SDK reads a missing change as 0.0 and so as `stable`; a company without a previous period has no trend."""
    from ciaops import ASMDashboardScores

    scores = ASMDashboardScores(raw_response={"overallScore": {"current": 6.4, "change": change}})
    mocker.patch.object(report_commands.client, "get_dashboard_scores", return_value=scores)
    result = report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert result.outputs["score_trend"] == expected
    assert result.outputs["score_change"] == change
    trend_cell = result.readable_output.splitlines()[3].strip("|").split("|")[3].strip()
    assert trend_cell == (expected or "")


def test_last_report_surfaces_the_category_breakdown(report_commands, mocker):
    mocker.patch.object(report_commands.client.poller, "get_last_report", return_value=LAST_REPORT_RESPONSE)
    result = report_commands.get_last_report(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert result.outputs["score"] == LAST_REPORT_RESPONSE["score"]
    assert "Checks by category" in result.readable_output


def test_a_report_read_by_id_shows_the_summary_the_last_report_shows(report_commands, mocker):
    """A report carries every finding and indicator of a scan; those lists stay out of the War Room."""
    mocker.patch.object(report_commands.client.poller, "get_last_report", return_value=LAST_REPORT_RESPONSE)
    mocker.patch.object(report_commands.client.poller, "get_report", return_value=LAST_REPORT_RESPONSE)
    last = report_commands.get_last_report(ASM.CommandArgs({"company_id": "company-id-1"}))
    by_id = report_commands.get_report_by_id(ASM.CommandArgs({"report_id": "report-1"}))
    assert by_id.outputs == LAST_REPORT_RESPONSE
    assert by_id.readable_output.replace("### Group-IB ASM report report-1", "") == last.readable_output.replace(
        "### Group-IB ASM last report for company company-id-1", ""
    )
    assert "graphIndicators" not in by_id.readable_output
    assert "Checks by category" in by_id.readable_output


def test_the_report_summary_renders_a_root_indicator_that_is_not_text():
    table = ASM.ReportCommands._report_table("Report", {"score": 8.9, "rootIndicators": ["example.com", 7]})
    assert "example.com, 7" in table
    assert ASM.ReportCommands._report_table("Report", None).startswith("### Report")


def test_report_by_id_can_be_delivered_as_a_file(report_commands, mocker):
    request = mocker.patch.object(report_commands.client.poller, "send_request", return_value=b'{"score": 8.9}')
    # fileResult writes to the working directory; the entry itself is not under test.
    file_entry = mocker.patch.object(ASM, "fileResult", return_value={"Type": 3})
    results = report_commands.get_report_by_id(ASM.CommandArgs({"report_id": "report/1", "as_file": "true"}))
    assert request.call_args.kwargs["endpoint"] == "api/v1/reports/report%2F1/report"
    assert request.call_args.kwargs["decode"] is False
    # The ID is one path segment in the URL and one file name in the War Room.
    assert file_entry.call_args.args == ("GIB_ASM_report_report_1.json", b'{"score": 8.9}')
    # The report names the company's own assets: nothing in it is an indicator to extract.
    assert results[0] == {"Type": 3, "IgnoreAutoExtract": True}
    assert results[1].outputs["delivered_as"] == "file"


@pytest.mark.parametrize("report_id", ["..", ".", " "])
def test_a_report_id_that_would_leave_its_path_segment_is_refused(report_commands, mocker, report_id):
    request = mocker.patch.object(report_commands.client.poller, "send_request")
    with pytest.raises(ASM.ConfigurationError, match="Invalid report_id"):
        report_commands.get_report_by_id(ASM.CommandArgs({"report_id": report_id, "as_file": "true"}))
    request.assert_not_called()


@pytest.mark.parametrize(
    "content,expected",
    [(b'{"score": 8.9}', ".json"), (b"[1]", ".json"), (b"\x00binary", ".bin"), (b"%PDF-1.4", ".bin")],
)
def test_report_file_extension_follows_the_payload(content, expected):
    """The endpoint serves JSON, saved as `.json`; any other payload is saved as bytes under `.bin`."""
    assert ASM.ApiPayload.file_extension(content) == expected


def test_report_by_id_defaults_to_parsed_json(report_commands, mocker):
    mocker.patch.object(report_commands.client.poller, "get_report", return_value=LAST_REPORT_RESPONSE)
    result = report_commands.get_report_by_id(ASM.CommandArgs({"report_id": "report-1"}))
    assert result.outputs["score"] == LAST_REPORT_RESPONSE["score"]


def test_company_logs_report_an_empty_window(tenancy_commands, mocker):
    mocker.patch.object(
        tenancy_commands.client.poller,
        "get_company_logs",
        return_value={"count": 0, "items": {"company-id-1": {"companyName": "Company A", "count": 0, "logs": []}}},
    )
    result = tenancy_commands.get_company_logs(
        ASM.CommandArgs({"company_id": "company-id-1", "date_from": "2025-04-01", "date_to": "2025-04-30"})
    )
    assert result.outputs == []
    assert "No log entries" in result.readable_output


def test_short_report_lists_the_reports(report_commands, mocker):
    mocker.patch.object(
        report_commands.client.poller,
        "get_reports",
        return_value={"count": 1, "items": [{"id": "report_id1", "score": 8.9, "timestamp": "2025-04-16T04:13:28+00:00"}]},
    )
    result = report_commands.get_short_report(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert result.outputs[0]["id"] == "report_id1"


def test_asset_mutations_go_through_the_sdk(asset_commands, mocker):
    add = mocker.patch.object(asset_commands.client.poller, "add_assets", return_value={"status": "ok"})
    remove = mocker.patch.object(asset_commands.client.poller, "remove_assets", return_value={"status": "ok"})
    asset_commands.add_assets(
        ASM.CommandArgs({"company_id": "company-id-1", "confirmed_domain": "example.com", "acknowledge_license_impact": "true"})
    )
    asset_commands.remove_assets(
        ASM.CommandArgs({"company_id": "company-id-1", "excluded_ip": "203.0.113.10", "acknowledge_license_impact": "true"})
    )
    assert add.call_args.kwargs["confirmed_domain"] == ["example.com"]
    assert remove.call_args.kwargs["excluded_ip"] == ["203.0.113.10"]


def test_asset_status_change_and_comment_go_through_the_sdk(client, asset_commands, issue_commands, mocker):
    status = mocker.patch.object(client.poller, "change_asset_status", return_value={"status": "Ok"})
    comment = mocker.patch.object(client.poller, "add_issue_comment", return_value={"status": "OK"})
    asset_commands.change_asset_status(
        ASM.CommandArgs({"asset_ids": "asset-1", "status": "confirmed", "acknowledge_license_impact": "true"})
    )
    issue_commands.add_issue_comment(
        ASM.CommandArgs({"company_id": "company-id-1", "issue_id": "issue-id-1", "body": "Tracked in XSOAR"})
    )
    assert status.call_args.args == (["asset-1"], "confirmed")
    assert comment.call_args.args == ("company-id-1", "issue-id-1", "Tracked in XSOAR")
    assert client.poller._session.hooks["response"] == []


def test_create_client_sends_the_documented_body(provisioning_commands, mocker):
    create = mocker.patch.object(provisioning_commands.client, "create_client", return_value={"status": "Ok"})
    provisioning_commands.create_client(
        ASM.CommandArgs(
            {
                "name": "Acme",
                "country": "AD",
                "partner_id": "partner-1",
                "industry": "Retail",
                "acknowledge_license_impact": "true",
            }
        )
    )
    assert create.call_args.args[0] == {"name": "Acme", "country": "AD", "partnerId": "partner-1", "industry": "Retail"}


def test_create_client_needs_the_partner_the_api_requires(provisioning_commands, mocker):
    create = mocker.patch.object(provisioning_commands.client, "create_client")
    with pytest.raises(ASM.DemistoException, match="partner_id"):
        provisioning_commands.create_client(
            ASM.CommandArgs({"name": "Acme", "country": "AD", "acknowledge_license_impact": "true"})
        )
    create.assert_not_called()


def _integration_calls():
    """Every call in the integration's source, as (callee, node) pairs."""
    with open(os.path.join(REALPATH, "GroupIBAttackSurfaceManagement.py"), encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    return [(ast.unparse(node.func), node) for node in ast.walk(tree) if isinstance(node, ast.Call)]


def test_no_command_result_carries_an_indicator_and_no_dbot_score_is_built():
    """Indicators come from the incident types' extraction and from GIBASMCreateIndicators, from `GIB ASM Indicator Data`."""
    calls = _integration_calls()
    assert not [name for name, _ in calls if name.startswith(("Common.", "DBotScore"))]
    for name, call in calls:
        if name == "CommandResults":
            assert not {"indicator", "indicators", "relationships"} & {keyword.arg for keyword in call.keywords}
    assert "DBotScore" not in INTEGRATION_YML_SOURCE


def test_certificates_on_the_attribution_path_are_captured(options):
    ssl_asset = _asset_record("ssl")
    parsed = ASM.AssetParser.parse(ssl_asset, options)
    assert parsed["ioc_certificates"] == ["ssl-hash-001"]


def test_certificate_attributes_are_captured(options):
    parsed = ASM.AssetParser.parse(_asset_record("ssl"), options)
    assert parsed["certificate_issuer"] == "R11"
    assert parsed["certificate_common_name"] == "cloud.example-anon1.test"
    assert parsed["certificate_valid_till"].startswith("2025-07-10")


def test_software_attributes_are_captured(options):
    parsed = ASM.AssetParser.parse(_asset_record("software"), options)
    assert parsed["software_name"] == "nginx"
    assert parsed["software_type"] == "Web servers, Reverse proxies"
    assert parsed["software_port"] == "80"


def test_login_form_attributes_are_captured(options):
    parsed = ASM.AssetParser.parse(_asset_record("login_form"), options)
    assert parsed["login_form_domain"] == "service.example-anon1.test"


@pytest.mark.parametrize(
    "record,logins,hosts",
    [
        (_leak_issue_record(), ["user1@example.com", "user2"], ["smtp.example.net", "portal.example.com"]),
        (_leak_record(), ["user1@example.com", "user2@example.com"], ["smtp.example.net"]),
    ],
    ids=["issue", "alert"],
)
def test_leak_rows_yield_their_accounts_and_hosts(options, record, logins, hosts):
    parsed = ASM.LeakParser.parse(record, options)
    assert parsed["leak_logins"] == logins
    assert parsed["leak_domains"] == hosts


@pytest.mark.parametrize(
    "mode,expected_logins",
    [(ASM.LeakRecordsMode.FULL, 2), (ASM.LeakRecordsMode.REDACTED, 0), (ASM.LeakRecordsMode.OMIT, 0)],
)
@LEAK_SHAPES
def test_leak_accounts_follow_the_disclosure_mode(mode, expected_logins, record, count):
    options = _options(disclosure=ASM.LeakDisclosure(mode))
    assert len(ASM.LeakParser.parse(record, options)["leak_logins"]) == expected_logins


@pytest.mark.parametrize("proxy,kept", [(True, True), (False, False)])
def test_the_proxy_setting_decides_whether_the_api_session_sees_the_system_proxy(monkeypatch, proxy, kept):
    """The poller's `requests` session reads the proxy from the environment, where `BaseClient` keeps or removes it."""
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.local:3128")
    client = ASM.Client(base_url=BASE_URL, auth=("user@example.com", "KEY"), proxy=proxy)
    assert client.poller._session.trust_env is True
    assert ("HTTPS_PROXY" in os.environ) is kept


def test_client_request_forwards_the_http_method_to_the_sdk(client, mocker):
    send = mocker.patch.object(client.poller, "send_request", return_value={"ok": True})

    assert client.request(ASM.Client.PATH_COMPANIES, method="POST", json_data={"a": 1}) == {"ok": True}

    assert send.call_args.kwargs["method"] == "POST"
    assert send.call_args.kwargs["endpoint"] == "api/v1/companies"
    assert send.call_args.kwargs["json"] == {"a": 1}


def test_client_request_reports_an_sdk_failure_in_the_integration_s_terms(client, mocker):
    mocker.patch.object(client.poller, "send_request", side_effect=ASM.ConnectionException("boom"))
    with pytest.raises(ASM.DemistoException, match="GET api/v1/companies failed"):
        client.request(ASM.Client.PATH_COMPANIES)


@pytest.mark.parametrize(
    "call,endpoint,body",
    [
        (lambda client: client.create_client({"name": "Acme"}), "api/v1/clients/create", {"name": "Acme"}),
        (lambda client: client.create_user({"name": "A"}), "api/v1/users/create", {"name": "A"}),
        (lambda client: client.update_company({"companyId": "c"}), "api/v1/companies/update", {"companyId": "c"}),
        (lambda client: client.create_companies_bulk({"companies": []}), "api/v1/companies/create/bulk", {"companies": []}),
    ],
)
def test_an_administration_write_posts_its_body_to_its_endpoint(client, mocker, call, endpoint, body):
    send = mocker.patch.object(client.poller, "send_request", return_value={"status": "Ok"})
    assert call(client) == {"status": "Ok"}
    assert (send.call_args.kwargs["endpoint"], send.call_args.kwargs["method"], send.call_args.kwargs["json"]) == (
        endpoint,
        "POST",
        body,
    )


def test_the_dashboard_request_names_the_company_and_the_window(client, mocker):
    scores = mocker.patch.object(client.poller, "get_dashboard_scores", return_value="scores")
    assert client.get_dashboard_scores("company-1", "2025-04-01", None) == "scores"
    assert scores.call_args.kwargs == {"company_id": "company-1", "date_from": "2025-04-01", "date_to": None}


def test_the_client_identifies_the_integration_to_the_api(client):
    user_agent = client.poller._session.headers["User-Agent"]
    assert user_agent.startswith("SOAR/CortexSOAR")
    assert "GroupIBAttackSurfaceManagement_1.0.0" in user_agent


def test_an_administration_write_reports_a_refusal_in_the_server_s_words(client, mocker):
    """The SDK replaces a 403 with a text about keys and IP allowlists; the body says what happened."""
    send = mocker.patch.object(
        client.poller, "send_request", return_value={"error": "Client Example reach limit of 5 active companies."}
    )
    with pytest.raises(ASM.ApiRefusal, match="ASM refused POST api/v1/companies/create: Client Example reach limit"):
        client.create_company({"clientId": "c1"})
    assert send.call_args.kwargs["ok_status_codes"] == ASM.Client.ADMIN_WRITE_STATUS_CODES
    assert 403 in ASM.Client.ADMIN_WRITE_STATUS_CODES
    assert 400 in ASM.Client.ADMIN_WRITE_STATUS_CODES


def test_a_read_request_keeps_the_sdk_s_own_status_handling(client, mocker):
    send = mocker.patch.object(client.poller, "send_request", return_value=COMPANIES_RESPONSE)
    client.list_companies()
    assert "ok_status_codes" not in send.call_args.kwargs
    assert "hooks" not in send.call_args.kwargs


def _answering(mocker, client, status, body):
    """Patch the session's adapter to answer with `status` and `body`, so the status reaches the response hooks."""
    answer = ASM.requests.Response()
    answer.status_code = status
    answer._content = body if isinstance(body, bytes) else json.dumps(body).encode()
    answer.encoding = "utf-8"
    answer.url = f"{BASE_URL}/api/v1/companies/create"
    adapter = mocker.Mock()
    adapter.send.return_value = answer
    mocker.patch.object(client.poller._session, "get_adapter", return_value=adapter)
    return adapter


@pytest.mark.parametrize(
    "status,body,refusal",
    [
        (403, {"message": "Forbidden"}, "Forbidden"),
        (400, {}, "HTTP 400: {}"),
        (403, {"status": "error", "code": 403}, 'HTTP 403: {"status": "error", "code": 403}'),
    ],
    ids=["403-message", "400-empty", "403-no-reason"],
)
def test_an_administration_write_the_api_answered_with_a_4xx_is_refused_whatever_the_body(client, mocker, status, body, refusal):
    """The body of a refusal takes forms the integration does not know; the status says it was one."""
    adapter = _answering(mocker, client, status, body)
    with pytest.raises(ASM.ApiRefusal) as raised:
        client.create_company({"clientId": "c1"})
    assert str(raised.value) == f"ASM refused POST api/v1/companies/create: {refusal}"
    assert adapter.send.call_count == 1


def test_an_administration_write_the_api_acknowledged_is_submitted(client, mocker):
    _answering(mocker, client, 200, {"status": "Ok", "result": {"companyId": "new-1"}})
    assert client.create_company({"clientId": "c1"}) == {"status": "Ok", "result": {"companyId": "new-1"}}
    _answering(mocker, client, 207, {"status": "Ok", "items": [], "errors": []})
    assert client.create_companies_bulk({"companies": []})["status"] == "Ok"


def test_a_4xx_answer_whose_body_is_no_json_fails_with_a_known_outcome(client, mocker, caplog):
    """The API answered, so the write was not applied: the warning about an unknown outcome would be wrong here."""
    # The SDK reports the body it could not decode on its own logger, which the forwarder carries into the error log.
    error = mocker.patch.object(ASM.demisto, "error")
    _answering(mocker, client, 400, b"<html>bad request</html>")
    with pytest.raises(ASM.ApiError) as raised:
        client.create_company({"clientId": "c1"})
    assert "JSON decode error" in str(raised.value)
    assert ASM.RetryPolicy.UNKNOWN_OUTCOME not in str(raised.value)
    # The SDK's text names no HTTP status, so `main` logs it as a failure, with its traceback.
    assert not ASM.is_refusal(raised.value)
    assert error.call_args.args[0].startswith("[GIBASM][sdk] JSON decode error for ")
    assert [record.name for record in caplog.records if record.levelno >= logging.ERROR] == ["ciaops.pollers.base"]
    caplog.clear()


def test_an_sdk_failure_is_an_api_error(client, mocker):
    mocker.patch.object(client.poller, "get_company_logs", side_effect=ASM.ConnectionException("HTTP 403: nope"))
    with pytest.raises(ASM.ApiError, match="^ASM company log request failed: HTTP 403: nope On the ASM API a 403"):
        client.get_company_logs("company-x", "2025-04-01", "2025-04-02")


@pytest.mark.parametrize(
    "call",
    [
        lambda client: client.list_companies(),
        lambda client: client.list_partners(),
        lambda client: client.list_clients(),
        lambda client: client.get_user_logs("2025-04-01"),
    ],
)
def test_a_403_to_an_account_level_read_names_no_company(client, mocker, call):
    """These reads name no ID: a 403 there is the key or the source address, as the SDK's own text says."""
    forbidden = ASM.ConnectionException("HTTP 403: Something is wrong with your account.")
    for method in ("send_request", "get_partners", "get_clients", "get_user_logs"):
        mocker.patch.object(client.poller, method, side_effect=forbidden)
    with pytest.raises(ASM.ApiError) as raised:
        call(client)
    assert str(raised.value).endswith("HTTP 403: Something is wrong with your account.")


@pytest.mark.parametrize(
    "call",
    [
        lambda client: client.get_issue_evidence("issue-1"),
        lambda client: client.get_issues_evidence_bulk(["issue-1"]),
        lambda client: client.get_report("report-1"),
        lambda client: client.download_report("report-1"),
        lambda client: client.change_issue_status("issue-1", "Solved"),
        lambda client: client.change_asset_status("asset-1", "confirmed"),
    ],
    ids=["evidence", "evidence-bulk", "report", "report-file", "issue-status", "asset-status"],
)
def test_a_403_to_a_call_by_record_id_names_no_company(client, mocker, call):
    """These calls send issue, asset or report IDs and no company ID: there is none to check against the company list."""
    forbidden = ASM.ConnectionException("HTTP 403: Something is wrong with your account.")
    for method in (
        "send_request",
        "get_issue_evidence",
        "get_issues_evidence_bulk",
        "get_report",
        "change_issue_status",
        "change_asset_status",
    ):
        mocker.patch.object(client.poller, method, side_effect=forbidden)
    with pytest.raises(ASM.ApiError) as raised:
        call(client)
    assert str(raised.value).endswith("HTTP 403: Something is wrong with your account.")


@pytest.mark.parametrize(
    "url",
    [
        "https://asm.example.com",
        "https://asm.example.com/",
        "https://asm.example.com/api/v1/",
        "https://asm.example.com/api/v1",
        " https://asm.example.com/api ",
    ],
)
def test_an_instance_url_written_with_the_api_path_reaches_the_same_routes(url):
    """The SDK joins `api/v1/<route>` onto the URL itself; the API documentation writes the base URL with that path."""
    assert ASM.ConnectionSettings.from_params({"url": url}).base_url == "https://asm.example.com"


@pytest.mark.parametrize(
    "call,record_id",
    [
        (lambda client: client.get_issue_evidence("issue-x"), "issue-x"),
        (lambda client: client.get_report("report-x"), "report-x"),
        (lambda client: client.download_report("report-x"), "report-x"),
    ],
    ids=["issue-evidence", "report", "report-file"],
)
def test_a_404_to_a_read_by_id_names_the_id_the_api_does_not_know(client, mocker, call, record_id):
    """The SDK's text for a 404 suggests a wrong endpoint; on these routes it is an unknown ID."""
    not_found = NotFoundException("HTTP 404: Not found. There is no such data on server or you are using wrong endpoint.")
    mocker.patch.object(client.poller, "send_request", side_effect=not_found)
    with pytest.raises(ASM.ApiError) as raised:
        call(client)
    assert str(raised.value).endswith(f"failed: {not_found} {ASM.Client.UNKNOWN_ID.format(record_id=record_id)}")
    assert "ASM API answers a 404 when it has no record with the requested ID" in ASM.Client.UNKNOWN_ID


def test_a_read_by_id_that_failed_otherwise_is_reported_as_the_sdk_words_it(client, mocker):
    failure = ASM.ConnectionException("HTTP 500: There are some troubles on server with your request.")
    mocker.patch.object(client.poller, "send_request", side_effect=failure)
    with pytest.raises(ASM.ApiError) as raised:
        client.get_issue_evidence("issue-x")
    assert str(raised.value).endswith(f"failed: {failure}")


def test_a_404_to_a_read_by_name_is_reported_as_the_sdk_words_it(client, mocker):
    not_found = NotFoundException("HTTP 404: Not found. There is no such data on server or you are using wrong endpoint.")
    mocker.patch.object(client.poller, "send_request", side_effect=not_found)
    with pytest.raises(ASM.ApiError) as raised:
        client.list_collection_page(ASM.Collection.ISSUES, {"companyId": "company-id-1"})
    assert str(raised.value).endswith(f"failed: {not_found}")


def _adapter_for(client, path):
    """The adapter `requests` picks for `path`: the one mounted under the longest prefix of its URL."""
    url = f"{BASE_URL}/{path}"
    adapters = client.poller._session.adapters
    return adapters[max((prefix for prefix in adapters if url.lower().startswith(prefix.lower())), key=len)]


@pytest.mark.parametrize(
    "path",
    [
        "api/v1/clients/create",
        "api/v1/companies/create",
        "api/v1/companies/create/bulk",
        "api/v1/users/create",
        "api/v1/issues/comments/add",
    ],
)
def test_a_write_that_creates_something_is_retried_only_when_the_api_cannot_have_applied_it(client, path):
    """A 429 and a connection that never opened are retried; a 5xx answer, a read timeout and an unreadable answer are not."""
    adapter = _adapter_for(client, path)
    # A plain adapter: the SDK's https adapter sends a request again when its answer fails to decompress.
    assert type(adapter) is ASM.HTTPAdapter
    retry = adapter.max_retries
    assert (retry.read, retry.other, tuple(retry.status_forcelist)) == (False, 0, (429,))
    assert retry.connect == retry.status == ASM.RequestConsts.RETRIES
    assert set(retry.allowed_methods) == {"POST"}
    # urllib3 also sends a 413 or a 503 again when it carries `Retry-After`, after which ASM may have applied the write.
    assert retry.respect_retry_after_header is False


@pytest.mark.parametrize(
    "path",
    [
        *(f"api/v1/{collection}" for collection in ASM.Collection),
        "api/v1/companies",
        "api/v1/companies/update",
        "api/v1/issues/status/change",
        "api/v1/assets/status/change",
        "api/v1/issues/evidence/issue-1",
    ],
)
def test_every_other_request_is_retried_as_the_sdk_retries_it_except_after_a_read_timeout(client, path):
    """A read, and a write that sets a value, can be sent again; one that hangs costs one timeout, not one per retry."""
    sdk = client.poller._session.adapters["https://"]
    adapter = _adapter_for(client, path)
    assert adapter is not sdk
    assert type(adapter) is type(sdk)
    sdk_retry, route_retry = vars(sdk.max_retries), vars(adapter.max_retries)
    assert {key for key in sdk_retry if sdk_retry[key] != route_retry[key]} == {"read"}
    assert route_retry["read"] is False
    assert list(route_retry["status_forcelist"]) == [429, 500, 502, 503, 504]
    assert route_retry["respect_retry_after_header"] is True


def _sdk_failure(message, cause=None):
    """A failure as `send_request` raises it: a ciaops ConnectionException, raised from the transport error behind it."""
    failure = ASM.ConnectionException(message)
    failure.__cause__ = cause
    return failure


WRITE_URL = f"{BASE_URL}/api/v1/companies/create"
UNKNOWN_OUTCOME_FAILURES = {
    "500": _sdk_failure("HTTP 500: There are some troubles on server with your request."),
    "502": _sdk_failure("Unexpected HTTP status code: 502. Response: '<html>bad gateway</html>'"),
    "read-timeout": _sdk_failure(
        f"Request to {WRITE_URL} timed out after 120s: read timed out", ASM.requests.exceptions.ReadTimeout("read timed out")
    ),
    "connection-lost": _sdk_failure(
        f"Request to {WRITE_URL} failed: ('Connection aborted.', ...)",
        ASM.requests.exceptions.ConnectionError(ProtocolError("Connection aborted.")),
    ),
    "answer-fails-to-decompress": _sdk_failure(
        f"Failed to decompress response from {WRITE_URL}: incorrect header check",
        ASM.requests.exceptions.ContentDecodingError("incorrect header check"),
    ),
    "answer-is-not-json": _sdk_failure(
        f"JSON decode error for {WRITE_URL}: Expecting value",
        ASM.requests.exceptions.JSONDecodeError("Expecting value", "<html>", 0),
    ),
    "answer-cut-off": _sdk_failure(
        f"Request to {WRITE_URL} failed: ('Connection broken: IncompleteRead(21 bytes read, 79 more expected)', ...)",
        ASM.requests.exceptions.ChunkedEncodingError(ProtocolError("Connection broken: IncompleteRead")),
    ),
    "answer-stalls": _sdk_failure(
        f"Request to {WRITE_URL} failed: Read timed out.",
        ASM.requests.exceptions.ConnectionError(ReadTimeoutError(None, WRITE_URL, "Read timed out.")),
    ),
}
SINGLE_SHOT_WRITES = {
    "create-client": lambda client: client.create_client({"name": "Acme"}),
    "create-company": lambda client: client.create_company({"clientId": "c1"}),
    "create-companies-bulk": lambda client: client.create_companies_bulk({"companies": []}),
    "create-user": lambda client: client.create_user({"name": "A"}),
    "add-issue-comment": lambda client: client.add_issue_comment("company-1", "issue-1", "Tracked in Cortex XSOAR."),
}


@pytest.mark.parametrize("failure", list(UNKNOWN_OUTCOME_FAILURES.values()), ids=list(UNKNOWN_OUTCOME_FAILURES))
@pytest.mark.parametrize("write", list(SINGLE_SHOT_WRITES.values()), ids=list(SINGLE_SHOT_WRITES))
def test_a_write_that_failed_after_the_api_may_have_applied_it_says_the_outcome_is_unknown(client, mocker, write, failure):
    send = mocker.patch.object(client.poller, "send_request", side_effect=failure)
    with pytest.raises(ASM.ApiError) as raised:
        write(client)
    assert send.call_count == 1
    assert str(raised.value).endswith(f"failed: {failure} {ASM.RetryPolicy.UNKNOWN_OUTCOME}")
    assert raised.value.__cause__ is failure


class _BodyBreakingOff:
    """The body of an answer whose status line arrived: part of it comes, then reading it fails with `failure`."""

    def __init__(self, failure):
        self.failure = failure

    def stream(self, chunk_size, decode_content=True):
        yield b'{"status": "Ok", "res'
        raise self.failure


BODY_FAILURES = {
    "answer-cut-off": ProtocolError("Connection broken: IncompleteRead(21 bytes read, 79 more expected)"),
    "answer-stalls": ReadTimeoutError(None, WRITE_URL, "Read timed out."),
}
WRITES_WITH_AN_ANSWER = {
    "create-client": lambda client: client.create_client({"name": "Acme"}),
    "add-issue-comment": lambda client: client.add_issue_comment("company-1", "issue-1", "Tracked in Cortex XSOAR."),
}


def _answering_with_a_body_breaking_off(mocker, client, status, failure):
    """Patch the session's adapter to answer with `status`, then fail with `failure` while `Session.send` reads the body."""
    mocker.patch.object(ASM.demisto, "error")
    answer = ASM.requests.Response()
    answer.status_code = status
    answer.raw = _BodyBreakingOff(failure)
    answer.url = WRITE_URL
    adapter = mocker.Mock()
    adapter.send.return_value = answer
    mocker.patch.object(client.poller._session, "get_adapter", return_value=adapter)
    return adapter


@pytest.mark.parametrize("failure", list(BODY_FAILURES.values()), ids=list(BODY_FAILURES))
@pytest.mark.parametrize("write", list(WRITES_WITH_AN_ANSWER.values()), ids=list(WRITES_WITH_AN_ANSWER))
def test_a_write_whose_answer_breaks_off_says_the_outcome_is_unknown(client, mocker, caplog, write, failure):
    """The status line arrived, so the API received the write; the body that says what it did never came whole."""
    adapter = _answering_with_a_body_breaking_off(mocker, client, 200, failure)
    with pytest.raises(ASM.ApiError) as raised:
        write(client)
    assert adapter.send.call_count == 1
    assert str(raised.value).endswith(ASM.RetryPolicy.UNKNOWN_OUTCOME)
    # The SDK logs the failed request on its own logger, which the forwarder carries into the error log.
    assert [record.name for record in caplog.records if record.levelno >= logging.ERROR] == ["ciaops.pollers.base"]
    caplog.clear()


@pytest.mark.parametrize("failure", list(BODY_FAILURES.values()), ids=list(BODY_FAILURES))
@pytest.mark.parametrize("status", [400, 403])
@pytest.mark.parametrize("write", list(WRITES_WITH_AN_ANSWER.values()), ids=list(WRITES_WITH_AN_ANSWER))
def test_a_write_refused_with_a_4xx_whose_body_breaks_off_fails_with_a_known_outcome(
    client, mocker, caplog, write, status, failure
):
    """The 4xx status line says the write was not applied, whatever became of the body after it."""
    adapter = _answering_with_a_body_breaking_off(mocker, client, status, failure)
    with pytest.raises(ASM.ApiError) as raised:
        write(client)
    assert adapter.send.call_count == 1
    assert ASM.RetryPolicy.UNKNOWN_OUTCOME not in str(raised.value)
    assert client.poller._session.hooks["response"] == []
    assert [record.name for record in caplog.records if record.levelno >= logging.ERROR] == ["ciaops.pollers.base"]
    caplog.clear()


@pytest.mark.parametrize(
    "failure",
    [
        _sdk_failure("HTTP 401: Bad Credentials."),
        _sdk_failure("HTTP 404: Not found. There is no such data on server or you are using wrong endpoint."),
        _sdk_failure(
            f"Retries exhausted for {WRITE_URL}: too many 429 error responses",
            ASM.requests.exceptions.RetryError("too many 429 error responses"),
        ),
        _sdk_failure(
            f"Request to {WRITE_URL} timed out after 120s: connect timed out",
            ASM.requests.exceptions.ConnectTimeout("connect timed out"),
        ),
        _sdk_failure(
            f"Request to {WRITE_URL} failed: Max retries exceeded",
            ASM.requests.exceptions.ConnectionError(
                MaxRetryError(None, WRITE_URL, NewConnectionError(None, "Failed to establish a new connection"))
            ),
        ),
    ],
    ids=["401", "404", "429-retries-exhausted", "connect-timeout", "connection-refused"],
)
def test_a_write_the_api_refused_or_never_received_reports_its_failure_as_it_is(client, mocker, failure):
    mocker.patch.object(client.poller, "send_request", side_effect=failure)
    with pytest.raises(ASM.ApiError) as raised:
        client.create_company({"clientId": "c1"})
    assert str(raised.value).endswith(f"failed: {failure}")


@pytest.mark.parametrize(
    "write",
    [
        lambda client: client.update_company({"companyId": "c1"}),
        lambda client: client.change_issue_status("issue-1", "Solved"),
    ],
    ids=["update-company", "change-issue-status"],
)
def test_a_write_that_sets_a_value_reports_a_server_error_as_it_is(client, mocker, write):
    """A second request sets the same value, so the SDK's own retries apply and the outcome is not in doubt."""
    failure = UNKNOWN_OUTCOME_FAILURES["500"]
    mocker.patch.object(client.poller, "send_request", side_effect=failure)
    with pytest.raises(ASM.ApiError) as raised:
        write(client)
    assert str(raised.value).endswith(f"failed: {failure}")


def _load_pack_json(relative_path):
    with open(os.path.join(PACK_ROOT, relative_path), encoding="utf-8") as handle:
        return json.load(handle)


def _incident_fields():
    directory = os.path.join(PACK_ROOT, "IncidentFields")
    return {
        doc["name"]: doc
        for doc in (
            _load_pack_json(os.path.join("IncidentFields", filename))
            for filename in os.listdir(directory)
            if filename.endswith(".json")
        )
    }


def _mapper():
    return _load_pack_json(os.path.join("Classifiers", "classifier-Group-IB_Attack_Surface_Management_(mapper).json"))


def _parsed_by_incident_type():
    """One record per incident type, as the fetch emits it: the parser's output plus the policy and indicator stamps."""
    return {
        "GIB ASM Issue": _fetched(ASM.IssueParser, _leak_issue_record(), extraction=_all_indicators()),
        "GIB ASM Asset": _fetched(ASM.AssetParser, _flat_asset_record("ip"), extraction=_all_indicators()),
        "GIB ASM Leak": _fetched(ASM.LeakParser, _leak_issue_record(), extraction=_all_indicators()),
    }


def test_mapper_targets_exist_and_are_associated():
    """A mapped field is associated with the incident types that map it, and with no other."""
    fields = _incident_fields()
    mapped_for = {}
    for incident_type, spec in _mapper()["mapping"].items():
        for target in spec["internalMapping"]:
            if target in BUILTIN_MAPPING_TARGETS | NATIVE_MAPPING_TARGETS:
                continue
            assert target in fields, f"{incident_type}: no incident field named {target!r}"
            assert (
                incident_type in fields[target]["associatedTypes"]
            ), f"{incident_type}: field {target!r} is not associated with this incident type"
            mapped_for.setdefault(target, set()).add(incident_type)
    for target, incident_types in mapped_for.items():
        associated = set(fields[target]["associatedTypes"])
        assert (
            associated == incident_types
        ), f"{target!r}: associated with {sorted(associated)}, mapped for {sorted(incident_types)}"
        system_associated = set(fields[target].get("systemAssociatedTypes") or ())
        assert system_associated <= incident_types, f"{target!r}: system-associated with a type that does not map it"


def test_an_issue_and_a_leak_name_their_asset_by_the_id_asm_gives_the_asset():
    """`body.assetId` is the GIB ASM ID of the asset's incident and the ID an asset write takes."""
    for parser, response in ((ASM.IssueParser, ISSUES_FLAT_RESPONSE), (ASM.LeakParser, LEAKS_FLAT_RESPONSE)):
        for record in response["items"]:
            assert parser.parse(record, DEFAULT_OPTIONS)["asset_id"] == record["body"].get("assetId")
    mapping = _mapper()["mapping"]
    for incident_type in ("GIB ASM Issue", "GIB ASM Leak"):
        assert mapping[incident_type]["internalMapping"]["GIB ASM Asset ID"] == {"simple": "asset_id"}
        layout = _load_pack_json(os.path.join("Layouts", LAYOUTS[incident_type]))
        [section] = [
            section
            for tab in layout["detailsV2"]["tabs"]
            for section in tab.get("sections") or []
            if section.get("name") == "Affected Asset"
        ]
        fields = [item["fieldId"] for item in sorted(section["items"], key=lambda item: item["index"])]
        assert fields[:2] == ["gibasmasset", "gibasmassetid"], incident_type
    assert "GIB ASM Asset ID" not in mapping["GIB ASM Asset"]["internalMapping"]
    field = _incident_fields()["GIB ASM Asset ID"]
    assert (field["cliName"], field["type"], field["associatedTypes"], field["unsearchable"]) == (
        "gibasmassetid",
        "shortText",
        ["GIB ASM Issue", "GIB ASM Leak"],
        True,
    )


# The keys the live API serves: nine top-level keys on every issue record (a leak is a Leaked Credentials issue),
# fourteen body keys in every category, five more in Leaked Credentials and one more in Darkweb mentions.
LIVE_RECORD_KEYS = frozenset(
    {"id", "companyName", "companyWebsite", "companyId", "status", "body", "additionInfo", "firstSeen", "lastSeen"}
)
LIVE_BODY_KEYS = frozenset(
    {
        "category",
        "type",
        "status",
        "reason",
        "asset",
        "assetId",
        "assetDiscovered",
        "assetStatus",
        "descriptions",
        "alertMitreInfo",
        "firstSeen",
        "lastSeen",
        "path",
        "context",
    }
)
LIVE_CREDENTIAL_BODY_KEYS = frozenset({"leakType", "leakName", "leaksCount", "massiveLeaksCount", "leaks"})
LIVE_DARKWEB_BODY_KEYS = frozenset({"mentions"})
PATH_NODE_NAMES = {
    "ips": "203.0.113.10",
    "domains": "example.com",
    "certificates": "mail.example.com",
}


def _live_shape_issue_records():
    """A leaked-credentials, a vulnerability and a darkweb issue with only the keys the live API serves, every key filled."""
    path = [
        {"name": PATH_NODE_NAMES[bucket], "type": node_type} for node_type, bucket in ASM.AttributionPath.IOC_TYPE_BUCKETS.items()
    ]
    credentials = json.loads(json.dumps(_leak_issue_record()))
    other = next(record for record in ISSUES_FLAT_RESPONSE["items"] if record["body"]["category"] != "Leaked Credentials")
    vulnerability = json.loads(json.dumps(other))
    vulnerability["body"].update(
        {"category": "Vulnerabilities", "type": "CVE vulnerability", "assetDiscovered": "auto", "assetStatus": "new"}
    )
    vulnerability["additionInfo"] = {"Cve": "CVE-2099-0001", "Port": 443, "Score": 7.5, "Software": "nginx", "Version": "1.0"}
    darkweb = json.loads(json.dumps(other))
    darkweb["body"].update(
        {
            "category": "Darkweb mentions",
            "type": "Hackers mention the host",
            "asset": "example.com",
            "assetDiscovered": "auto",
            "assetStatus": "confirmed",
            "mentions": [
                {
                    "datetime": "2025-04-14T09:30:00+00:00",
                    "forum": "forum.example",
                    "id": 1,
                    "message": "Selling access to the admin panel of example.com, contact in private.",
                    "nickname": "invented-nick",
                    "topic": "Access for sale",
                }
            ],
        }
    )
    darkweb["additionInfo"] = {}
    records = [credentials, vulnerability, darkweb]
    for record in records:
        record["body"]["path"] = path
        assert set(record) == LIVE_RECORD_KEYS
        assert LIVE_BODY_KEYS <= set(record["body"]) <= LIVE_BODY_KEYS | LIVE_CREDENTIAL_BODY_KEYS | LIVE_DARKWEB_BODY_KEYS
    return records


@pytest.mark.parametrize(
    "incident_type, parser, categories",
    [
        ("GIB ASM Issue", ASM.IssueParser, {"Leaked Credentials", "Vulnerabilities", "Darkweb mentions"}),
        ("GIB ASM Leak", ASM.LeakParser, {"Leaked Credentials"}),
    ],
)
def test_a_field_is_mapped_for_an_issue_or_a_leak_only_when_the_live_record_fills_it(incident_type, parser, categories):
    """The parsers also read keys the API documentation names and the live API does not serve; the mapper routes none.
    An issue flag is set by a request that filtered on it, never by the record, so the records are parsed under all four."""
    options = _options(request_flags=frozenset(ASM.FetchFilters.ISSUE_FLAGS))
    parsed = [
        _fetched(parser, record, options=options, extraction=_all_indicators())
        for record in _live_shape_issue_records()
        if record["body"]["category"] in categories
    ]
    mapping = _mapper()["mapping"][incident_type]["internalMapping"]
    never_filled = sorted(
        target
        for target, rule in mapping.items()
        if target not in HIDDEN_MAPPING_TARGETS and all(record[rule["simple"]] in (None, "", [], {}) for record in parsed)
    )
    assert not never_filled, f"{incident_type}: mapped from keys the live record does not carry: {never_filled}"


def test_a_field_cli_name_is_its_display_name_normalized():
    """The incoming mapper names a field by its display name, and Cortex XSOAR 8 leaves the field empty unless its
    cliName is that name normalized."""
    for name, doc in _incident_fields().items():
        normalized = re.sub(r"[^a-z0-9]", "", name.lower())
        assert doc["cliName"] == normalized, f"{name!r}: cliName {doc['cliName']!r} is not {normalized!r}"
        assert doc["id"] == f"incident_{normalized}", f"{name!r}: id {doc['id']!r} does not follow the cliName"


def test_a_grid_field_starts_without_a_row():
    """`defaultRows` holds one object per row a grid starts with; an empty object is a row without a value."""
    grids = {name: doc for name, doc in _incident_fields().items() if doc["type"] == "grid"}
    assert set(grids) == {
        "GIB ASM Attribution Graph",
        "GIB ASM Darkweb Mentions",
        "GIB ASM Finding Details",
        "GIB ASM Leak Records",
    }
    for name, doc in grids.items():
        assert doc["defaultRows"] == [], name


def test_mapper_sources_are_emitted_by_the_fetch():
    """A source the fetch never emits leaves its field empty without an error."""
    parsed = _parsed_by_incident_type()
    for incident_type, spec in _mapper()["mapping"].items():
        emitted = set(parsed[incident_type])
        for target, rule in spec["internalMapping"].items():
            source = rule.get("simple")
            assert source in emitted, f"{incident_type}: {target!r} reads {source!r}, never emitted"


@pytest.mark.parametrize(
    "name,cli_name,key",
    [
        ("GIB ASM Source Unchanged", "gibasmsourceunchanged", "source_unchanged"),
        ("GIB ASM Outside Filters", "gibasmoutsidefilters", "outside_filters"),
    ],
)
def test_every_incident_type_maps_what_the_fetch_found_about_the_record_into_a_field_like_the_skip_switch(name, cli_name, key):
    """The pre-processing rule reads each stamp from a boolean field that no layout shows."""
    fields = _incident_fields()
    identity = {"cliName", "id", "name", "description"}
    shape = {field_key: value for field_key, value in fields[name].items() if field_key not in identity}
    assert shape == {
        field_key: value for field_key, value in fields["GIB ASM Skip Unchanged Updates"].items() if field_key not in identity
    }
    assert (fields[name]["cliName"], fields[name]["id"]) == (cli_name, f"incident_{cli_name}")
    assert (shape["type"], shape["unsearchable"]) == ("boolean", True)
    for incident_type, spec in _mapper()["mapping"].items():
        assert spec["internalMapping"].get(name) == {"simple": key}, incident_type
    assert set(shape["associatedTypes"]) == set(_mapper()["mapping"])


# The fields GIBASMIncidentUpdate decides by (its `AsmField`), by cliName, each with the record key it is mapped from.
RULE_FIELD_SOURCES = {
    "gibasmid": "id",
    "gibasmcompanyid": "company_id",
    "gibasmstatus": "status",
    "gibasmclosereason": "close_reason",
    "gibasmskipunchangedupdates": "skip_unchanged_updates",
    "gibasmsourceunchanged": "source_unchanged",
    "gibasmoutsidefilters": "outside_filters",
}


def test_every_incident_type_maps_the_fields_the_pre_processing_script_decides_by_from_the_keys_that_carry_them():
    """A field filled from another key matches the wrong incidents, or none; the severity comes from the mapped number."""
    script = _pack_script("GIBASMIncidentUpdate")
    assert set(RULE_FIELD_SOURCES) == {field.value for field in script.AsmField}
    names = {doc["cliName"]: name for name, doc in _incident_fields().items()}
    for incident_type, spec in _mapper()["mapping"].items():
        mapping = spec["internalMapping"]
        assert {cli_name: mapping.get(names[cli_name]) for cli_name in RULE_FIELD_SOURCES} == {
            cli_name: {"simple": source} for cli_name, source in RULE_FIELD_SOURCES.items()
        }, incident_type
        assert mapping["severity"] == {"simple": "severity_xsoar"}, incident_type


def _incoming_incident(incident_type, record):
    """The incident the mapper fills from a fetched record, as the pre-processing rule hands it to its script."""
    fields = _incident_fields()
    incident = {"name": record.get("title"), "CustomFields": {}, "rawJSON": json.dumps(record)}
    for target, rule in _mapper()["mapping"][incident_type]["internalMapping"].items():
        value = record.get(rule["simple"])
        if target in BUILTIN_MAPPING_TARGETS:
            incident[target] = value
        else:
            cli_name = fields[target]["cliName"] if target in fields else re.sub(r"[^a-z0-9]", "", target.lower())
            incident["CustomFields"][cli_name] = value
    return incident


class _IncidentsOfOneRecord:
    """The incidents the pre-processing script finds for one record of one company, and what it writes to them."""

    OPEN_ID, CLOSED_ID = "41", "40"

    def __init__(self, script, record_id, company_id, open_incident=None, closed=False):
        self._script = script
        self._key = (record_id, company_id)
        self._open = open_incident
        self._closed = closed
        self.updates, self.closes = [], []

    def open_duplicates(self, record_id, company_id=None):
        if (record_id, company_id) == self._key and self._open is not None:
            yield self._script.ExistingIncident(self.OPEN_ID, {"id": self.OPEN_ID, **self._open})

    def newest_closed(self, record_id, company_id=None):
        found = (record_id, company_id) == self._key and self._closed
        return self._script.ExistingIncident(self.CLOSED_ID, {"id": self.CLOSED_ID}) if found else None

    def update(self, incident_id, fields):
        self.updates.append((incident_id, dict(fields)))
        return True

    def close(self, incident_id, reason, notes):
        self.closes.append((incident_id, reason.value))
        return True


# Per incident type: its parser, a fixture record, and a status of each kind the rule tells apart under
# `RULE_POLICY`: one that closes the incident, a decision status that does not, and an active one.
RULE_CASES = {
    "GIB ASM Issue": (ASM.IssueParser, lambda: _leak_issue_record(), "Solved", "Under review", "Detected"),
    "GIB ASM Asset": (ASM.AssetParser, lambda: _flat_asset_record("ip"), "confirmed", "false", "new"),
    "GIB ASM Leak": (ASM.LeakParser, lambda: LEAKS_FLAT_RESPONSE["items"][0], "Solved", "Under review", "Detected"),
}
RULE_POLICY = ASM.IncidentPolicy(close_issue_statuses=frozenset({"solved"}), close_asset_statuses=frozenset({"confirmed"}))


@pytest.mark.parametrize("incident_type", list(RULE_CASES))
def test_a_fetched_record_reaches_the_pre_processing_script_through_the_mapper_and_updates_closes_or_opens_as_it_should(
    incident_type,
):
    """An open incident takes the record unless it already matches and closes on a closing status; a closed one is
    refreshed on a decision status, and an active record opens a new incident."""
    script = _pack_script("GIBASMIncidentUpdate")
    parser, fixture, closing, decision, active = RULE_CASES[incident_type]

    def arriving(status):
        parsed = _fetched(parser, {**fixture(), "status": status}, policy=RULE_POLICY)
        return parsed, _incoming_incident(incident_type, parsed)

    def evaluated(incident, parsed, **found):
        store = _IncidentsOfOneRecord(script, parsed["id"], parsed["company_id"], **found)
        verdict = script.IncomingRecordHandler(store, script.FieldComparator(), {}).evaluate(incident)
        return verdict, store

    parsed, incident = arriving(closing)
    verdict, store = evaluated(incident, parsed, open_incident={"CustomFields": {"gibasmcompanyid": parsed["company_id"]}})
    [(written_to, fields)] = store.updates
    assert written_to == store.OPEN_ID
    assert (fields["gibasmid"], fields["gibasmstatus"], fields["severity"]) == (
        parsed["id"],
        closing,
        parsed["severity_xsoar"],
    )
    assert store.closes == [(store.OPEN_ID, "Resolved")]
    assert verdict.keep is False

    parsed, incident = arriving(active)
    held = {"CustomFields": incident["CustomFields"], **{key: value for key, value in incident.items() if key != "CustomFields"}}
    verdict, store = evaluated(incident, parsed, open_incident=held)
    assert (store.updates, store.closes, verdict.keep) == ([], [], False)

    parsed, incident = arriving(decision)
    verdict, store = evaluated(incident, parsed, closed=True)
    assert ([written_to for written_to, _ in store.updates], verdict.keep) == ([store.CLOSED_ID], False)
    parsed, incident = arriving(active)
    verdict, store = evaluated(incident, parsed, closed=True)
    assert (store.updates, verdict.keep) == ([], True)


def test_a_grid_has_a_short_text_column_for_each_key_of_the_rows_mapped_into_it():
    """A grid date column refuses a bare date when `setIncident` writes the grid, and the pre-processing rule writes
    every grid that way."""
    fields = _incident_fields()
    grids = {name: doc for name, doc in fields.items() if doc["type"] == "grid"}
    assert set(grids) == {
        "GIB ASM Attribution Graph",
        "GIB ASM Darkweb Mentions",
        "GIB ASM Finding Details",
        "GIB ASM Leak Records",
    }
    live = _live_shape_issue_records()
    parsed = {
        "GIB ASM Issue": [_fetched(ASM.IssueParser, record) for record in live],
        "GIB ASM Asset": [_fetched(ASM.AssetParser, record) for record in ASSETS_FLAT_RESPONSE["items"]],
        "GIB ASM Leak": [
            _fetched(ASM.LeakParser, record) for record in live if record["body"]["category"] == "Leaked Credentials"
        ],
    }
    checked = set()
    for incident_type, spec in _mapper()["mapping"].items():
        for target, rule in spec["internalMapping"].items():
            if target not in grids:
                continue
            row_keys = {key for record in parsed[incident_type] for row in record[rule["simple"]] for key in row}
            columns = grids[target]["columns"]
            assert [column["key"] for column in columns if column["key"] not in row_keys] == [], (incident_type, target)
            assert row_keys <= {column["key"] for column in columns}, (incident_type, target)
            assert {(column["type"], column["orgType"]) for column in columns} == {("shortText", "shortText")}, target
            checked.add(target)
    assert checked == set(grids)


def _fixture_records_by_incident_type():
    """Every record the fixtures carry, parsed and keyed by the incident type it becomes."""
    options = _options()
    issues = ASM.FeedPage.flatten(ISSUES_RESPONSE["items"]) + list(ISSUES_FLAT_RESPONSE["items"])
    assets = ASM.FeedPage.flatten(ASSETS_RESPONSE["items"]) + list(ASSETS_FLAT_RESPONSE["items"])
    leaks = ASM.FeedPage.flatten(LEAKS_RESPONSE["items"]) + list(LEAKS_FLAT_RESPONSE["items"])
    return {
        "GIB ASM Issue": [ASM.IssueParser.parse(record, options) for record in issues],
        "GIB ASM Asset": [ASM.AssetParser.parse(record, options) for record in assets],
        "GIB ASM Leak": [ASM.LeakParser.parse(record, options) for record in leaks],
    }


def test_a_value_mapped_onto_a_date_field_is_a_date_or_null():
    """A date field refuses anything it cannot parse, the empty string included; Cortex XSOAR 8 then drops the whole
    fetch silently and stores no `lastRun`, so the instance re-reads the same page forever."""
    fields = _incident_fields()
    parsed = _fixture_records_by_incident_type()
    checked = 0
    for incident_type, spec in _mapper()["mapping"].items():
        date_sources = {
            rule["simple"]
            for target, rule in spec["internalMapping"].items()
            if target == "occurred" or (target in fields and fields[target]["type"] == "date")
        }
        assert date_sources, f"{incident_type}: the mapper routes nothing into a date field"
        for record in parsed[incident_type]:
            for source in date_sources:
                value = record[source]
                assert (
                    value is None or ASM.FeedDate.parse(value) is not None
                ), f"{incident_type}: {source!r} is {value!r}, which a date field cannot parse"
                checked += 1
    assert checked > 50


@pytest.mark.parametrize(
    "values, expected",
    [
        (("2025-04-16T04:13:30+00:00",), "2025-04-16T04:13:30+00:00"),
        (("", None, "\u2014", "2025-04-16"), "2025-04-16"),
        (("not a date", "2025-04-16T04:13:30Z"), "2025-04-16T04:13:30Z"),
        (("", None, "\u2014", "-"), None),
        (("not a date",), None),
        ((), None),
    ],
)
def test_feed_date_first_of_returns_the_first_parseable_value_or_null(values, expected):
    assert ASM.FeedDate.first_of(*values) == expected


def test_widgets_and_the_dashboard_name_custom_fields_by_their_cli_name():
    """An incident query or a group-by takes the bare cliName; `CustomFields.<name>` matches nothing on Cortex XSOAR 8."""
    cli_names = {doc["cliName"] for doc in _incident_fields().values()}
    # The system fields the widgets group by: the severity, the day of occurrence of a line, and the close reason.
    system_fields = {"severity", "occurred(d)", "rawCloseReason"}
    documents = [_load_pack_json(os.path.join("Dashboards", "dashboard-GIB_ASM_Overview.json"))]
    widgets_dir = os.path.join(PACK_ROOT, "Widgets")
    documents += [_load_pack_json(os.path.join("Widgets", name)) for name in os.listdir(widgets_dir) if name.endswith(".json")]
    checked = 0
    for document in documents:
        text = json.dumps(document)
        assert "CustomFields." not in text, f"{document.get('name')}: uses the CustomFields. prefix"
        # Every level of a group-by, `["gibasmcompanyname", "severity"]` included.
        for group_by in re.findall(r'"groupBy": \[([^\]]+)\]', text):
            for field in (level.strip('"') for level in group_by.split(", ")):
                assert field in system_fields or field in cli_names, f"{document.get('name')}: groups by unknown field {field!r}"
                checked += 1
        for field in re.findall(r"\b(gibasm[a-z]+):", text):
            assert field in cli_names, f"{document.get('name')}: queries unknown field {field!r}"
    # The eight grouped widgets, twice: in their files and on the dashboard, two of them on two levels.
    assert checked == 20


def test_the_score_widget_is_a_text_widget_in_its_own_file_and_on_the_dashboard():
    """The script returns Markdown: a dashboard number widget takes only a whole number from a script."""
    widget = _load_pack_json(os.path.join("Widgets", "widget-GIB_ASM_Security_Score.json"))
    dashboard = _load_pack_json(os.path.join("Dashboards", "dashboard-GIB_ASM_Overview.json"))
    embedded = next(cell["widget"] for cell in dashboard["layout"] if cell["widget"]["id"] == widget["id"])
    for definition in (widget, embedded):
        assert definition["dataType"] == "scripts"
        assert definition["query"] == "GIBASMDashboardWidget"
        assert definition["widgetType"] == "text"


def _widget_files():
    directory = os.path.join(PACK_ROOT, "Widgets")
    return [_load_pack_json(os.path.join("Widgets", name)) for name in sorted(os.listdir(directory)) if name.endswith(".json")]


# A widget over a closed vocabulary (severity, issue category, the six inventory asset types) shows every group; an
# asset name, a company name or a leak type has none, so its widget shows the ten largest groups.
TOP_GROUPS = 10
# A pie of closed incidents shows the pack's three close reasons (Resolved, False Positive, Other) with room for the
# server's Duplicate and the tenant's custom reasons.
PACK_CLOSE_REASONS = len(
    set(ASM.IncidentPolicy.ISSUE_CLOSE_REASONS.values()) | set(ASM.IncidentPolicy.ASSET_CLOSE_REASONS.values())
)
CLOSE_REASON_GROUPS = 6


def _groups_of(field):
    return {
        "severity": len(set(ASM.SeverityMap.NAMES.values())),
        "gibasmcategory": len(ASM.IssueCategory),
        "gibasmassettype": len(ASM.ApiVocabulary.INVENTORY_ASSET_TYPES),
        "rawCloseReason": CLOSE_REASON_GROUPS,
    }.get(field, TOP_GROUPS)


def test_a_grouped_widget_shows_every_group_its_field_can_take():
    grouped = [widget for widget in _widget_files() if (widget.get("params") or {}).get("groupBy")]
    assert len(grouped) == 8
    assert _groups_of("rawCloseReason") >= PACK_CLOSE_REASONS
    for widget in grouped:
        if widget["widgetType"] == "line":
            # GIB ASM New Issues per Day: a line per severity over the days ASM detected the issues; a line has no size.
            assert widget["params"]["groupBy"] == ["occurred(d)", "severity"], widget["name"]
            assert "size" not in widget, widget["name"]
            continue
        # GIB ASM Open Findings by Company stacks the severities within each company's bar.
        field, *stack = widget["params"]["groupBy"]
        assert stack in ([], ["severity"]), widget["name"]
        assert widget["size"] == _groups_of(field), widget["name"]


def test_the_dashboard_rows_are_filled_and_each_cell_shows_its_widget_file():
    """The dashboard grid is twelve columns wide; a row with a hole leaves an empty tile on the dashboard."""
    dashboard = _load_pack_json(os.path.join("Dashboards", "dashboard-GIB_ASM_Overview.json"))
    files = {widget["id"]: widget for widget in _widget_files()}
    taken: dict[tuple[int, int], str] = {}
    for cell in dashboard["layout"]:
        embedded = cell["widget"]
        assert cell["id"] == cell["i"] == embedded["id"]
        shared = {key: value for key, value in files[embedded["id"]].items() if key != "isPredefined"}
        assert {key: embedded.get(key) for key in shared} == shared, embedded["id"]
        for column in range(cell["x"], cell["x"] + cell["w"]):
            for row in range(cell["y"], cell["y"] + cell["h"]):
                assert (column, row) not in taken, (embedded["id"], taken.get((column, row)))
                taken[(column, row)] = embedded["id"]
    rows = {row for _, row in taken}
    assert {column for column, _ in taken} == set(range(12))
    assert [(column, row) for row in rows for column in range(12) if (column, row) not in taken] == []
    assert set(files) == {cell["id"] for cell in dashboard["layout"]}


_QUERY_TOKEN = re.compile(r'\(|\)|-?[A-Za-z]+:(?:"[^"]*"|[^\s()]+)|\S+')


def _matches(query, incident):
    """Whether an incident matches a widget query: whole-value `field:value` terms, `-`, parentheses, `and` before `or`."""
    tokens = _QUERY_TOKEN.findall(query)
    position = 0

    def term():
        nonlocal position
        token = tokens[position]
        position += 1
        if token == "(":
            value = either()
            assert tokens[position] == ")", query
            position += 1
            return value
        field, _, value = token.removeprefix("-").partition(":")
        return (str(incident.get(field)) == value.strip('"')) is not token.startswith("-")

    def joined(operator, operand):
        nonlocal position
        value = operand()
        while position < len(tokens) and tokens[position] == operator:
            position += 1
            right = operand()
            value = (value and right) if operator == "and" else (value or right)
        return value

    def either():
        return joined("or", lambda: joined("and", term))

    matched = either()
    assert position == len(tokens), query
    return matched


def test_the_leak_widgets_count_the_leaked_credentials_of_either_feed_and_nothing_else():
    """Leaked credentials open `GIB ASM Issue` incidents through `issues/updated` and `GIB ASM Leak` incidents through
    `leaks/updated`; no instance fetches a leak through both, so none is counted twice."""

    def opened(incident_type, parser, record):
        return {"type": incident_type, **_incoming_incident(incident_type, _fetched(parser, record))["CustomFields"]}

    leak = opened("GIB ASM Leak", ASM.LeakParser, LEAKS_FLAT_RESPONSE["items"][0])
    leaked_issue = opened("GIB ASM Issue", ASM.IssueParser, _leak_issue_record())
    others = [
        opened("GIB ASM Issue", ASM.IssueParser, _vulnerability_issue_record("CVE-2099-0001")),
        opened("GIB ASM Asset", ASM.AssetParser, _flat_asset_record("ip")),
    ]
    assert leak["gibasmleaktype"]
    assert leaked_issue["gibasmleaktype"]
    for filename in ("widget-GIB_ASM_Open_Leaks.json", "widget-GIB_ASM_Leaks_by_Type.json"):
        widget = _load_pack_json(os.path.join("Widgets", filename))
        query = widget["query"]
        assert widget["params"]["query"] == query, filename
        for incident in (leak, leaked_issue):
            assert _matches(query, {**incident, "status": "active"}), (filename, incident["type"])
            assert not _matches(query, {**incident, "status": "closed"}), (filename, incident["type"])
        assert not [incident["type"] for incident in others if _matches(query, {**incident, "status": "active"})], filename


def test_the_pre_processing_rule_names_its_script_as_content_s_rules_do():
    """`scriptID` fails demisto-sdk's ST110, which cannot be ignored; the rule names the script by its name alone."""
    directory = os.path.join(PACK_ROOT, "PreProcessRules")
    [filename] = os.listdir(directory)
    rule = _load_pack_json(os.path.join("PreProcessRules", filename))
    assert (rule["action"], rule["scriptName"]) == ("script", "GIBASMIncidentUpdate")
    assert "scriptID" not in rule


def test_the_widget_reads_the_keys_the_scoring_and_company_commands_write(report_commands, tenancy_commands, mocker):
    """The widget calls the command only with arguments it declares: `timeout` when it can wait, `cache_only` when not."""
    from ciaops import ASMDashboardScores

    widget = _pack_script("GIBASMDashboardWidget")
    sent = []
    mocker.patch.object(widget.demisto, "executeCommand", side_effect=lambda command, args: sent.append((command, args)) or [])
    company = widget.Company(id="company-id-1")
    widget.AsmIntegration().read_score(company, widget.RenderBudget(120, clock=lambda: 0.0), 60)
    widget.AsmIntegration().read_score(company, widget.RenderBudget(10, clock=lambda: 0.0), 60)
    [(command, waiting), (_, cached)] = sent
    assert (command, {"timeout", "cache_only"} & {*waiting}, {"timeout", "cache_only"} & {*cached}) == (
        "gibasm-get-dashboard-scores",
        {"timeout"},
        {"cache_only"},
    )
    declared = {argument["name"] for argument in YML_COMMANDS[command]["arguments"]}
    assert {*waiting, *cached} <= declared

    mocker.patch.object(ASM.time, "time", return_value=NOW)
    mocker.patch.object(
        report_commands.client,
        "get_dashboard_scores",
        side_effect=[ASMDashboardScores(raw_response=DASHBOARD_RESPONSE), ASM_DID_NOT_ANSWER],
    )
    mocker.patch.object(tenancy_commands.client, "request", return_value=COMPANIES_RESPONSE)
    report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-id-1"}))
    mocker.patch.object(ASM.time, "time", return_value=NOW + 2 * SECONDS_IN_AN_HOUR)
    scores = report_commands.get_dashboard_scores(ASM.CommandArgs(waiting)).to_context()["EntryContext"]
    companies = tenancy_commands.list_companies(ASM.CommandArgs({})).to_context()["EntryContext"]
    [(score_key, score)] = scores.items()
    [(company_key, listed)] = companies.items()
    assert widget.AsmContext.DASHBOARD_SCORE.matches(score_key)
    assert widget.DashboardScore.from_context(score) == widget.DashboardScore(
        current=7.6, change=0.0, trend="stable", retrieved_at="2025-04-17T12:00:00Z", refresh_error=str(ASM_DID_NOT_ANSWER)
    )
    assert widget.AsmContext.COMPANY.matches(company_key)
    assert [widget.Company.from_context(company, None) for company in listed] == [
        widget.Company(id=company["id"], name=company["name"]) for company in COMPANIES_RESPONSE["items"]
    ]


LAYOUTS = {
    "GIB ASM Issue": "layoutscontainer-GIB_ASM_Issue_Layout.json",
    "GIB ASM Asset": "layoutscontainer-GIB_ASM_Asset_Layout.json",
    "GIB ASM Leak": "layoutscontainer-GIB_ASM_Leak_Layout.json",
}
# The fields the platform's standard blocks show on the Incident Info tab, by cliName.
STANDARD_LAYOUT_FIELDS = {
    "type",
    "severity",
    "owner",
    "sourcebrand",
    "sourceinstance",
    "playbookid",
    "details",
    "occurred",
    "dbotcreated",
    "dbotmodified",
    "dbotduedate",
    "dbotclosed",
    "remediationsla",
    "closereason",
    "closinguserid",
    "closenotes",
}
# The tabs of the pack's layouts: the standard ones the DRP layout has, with the pack's own sections on a tab
# of their own.
LAYOUT_TABS = [
    ("caseinfoid", "Incident Info", "custom"),
    ("gibasmdata", "Group-IB ASM", "custom"),
    ("warRoom", "War Room", "warRoom"),
    ("workPlan", "Work Plan", "workPlan"),
    ("evidenceBoard", "Evidence Board", "evidenceBoard"),
    ("relatedIncidents", "Related Incidents", "relatedIncidents"),
    ("canvas", "Canvas", "canvas"),
]
# The issue layout has a third custom tab for the leaked-credential and dark-web sections, right after the pack's tab.
LEAKS_TAB = ("gibasmleaks", "Leaks & Darkweb", "custom")
EXPECTED_LAYOUT_TABS = {
    "GIB ASM Issue": LAYOUT_TABS[:2] + [LEAKS_TAB] + LAYOUT_TABS[2:],
    "GIB ASM Asset": LAYOUT_TABS,
    "GIB ASM Leak": LAYOUT_TABS,
}
# The standard blocks of the Incident Info tab under the section IDs the platform gives them, with the
# built-in widget a block shows (None for a block of fields).
STANDARD_BLOCKS = {
    "caseinfoid-fce71720-98b0-11e9-97d7-ed26ef9e46c8": ("Case Details", None),
    "caseinfoid-e54b1770-a0b1-11e9-b27f-13ae1773d289": ("Investigation Data", None),
    "caseinfoid-ac32f620-a0b0-11e9-b27f-13ae1773d289": ("Timeline Information", None),
    "caseinfoid-88e6bf70-a0b1-11e9-b27f-13ae1773d289": ("Closing Information", None),
    "caseinfoid-7717e580-9bed-11e9-9a3f-8b4b2158e260": ("Team Members", "team"),
    "caseinfoid-61263cc0-98b1-11e9-97d7-ed26ef9e46c8": ("Notes", "notes"),
    "caseinfoid-770ec200-98b1-11e9-97d7-ed26ef9e46c8": ("Linked Incidents", "linkedIncidents"),
    "caseinfoid-842632c0-98b1-11e9-97d7-ed26ef9e46c8": ("Child Incidents", "childInv"),
    "caseinfoid-7ce69dd0-a07f-11e9-936c-5395a1acf11e": ("Indicators", "indicators"),
    "caseinfoid-4a31afa0-98ba-11e9-a519-93a53c759fe0": ("Evidence", "evidence"),
}


# Common Types fields that stand on the pack's tab, by cliName, each with its section: beside the pack's fields of the
# same subject.
COMMON_FIELDS_ON_THE_PACK_TAB = {"asn": "Network", "registrationemail": "Registration & Ownership"}


def _cli_name(display_name):
    """The cliName the server derives from a field's display name."""
    return re.sub(r"[^a-z0-9]", "", display_name.lower())


def _placed(tab):
    """The fields a layout tab shows, by cliName."""
    return {item["fieldId"] for section in tab.get("sections", []) for item in section.get("items", [])}


def test_every_mapped_field_is_placed_on_its_layout():
    """A mapped field no layout shows is data an analyst cannot see; a shown field the type does not map stays empty."""
    fields = _incident_fields()
    mapping = _mapper()["mapping"]
    for incident_type, spec in mapping.items():
        layout = _load_pack_json(os.path.join("Layouts", LAYOUTS[incident_type]))
        placed = set().union(*(_placed(tab) for tab in layout["detailsV2"]["tabs"]))
        for target in spec["internalMapping"]:
            if target in BUILTIN_MAPPING_TARGETS | HIDDEN_MAPPING_TARGETS | NAME_MAPPING_TARGETS:
                continue
            cli_name = _cli_name(target) if target in NATIVE_MAPPING_TARGETS else fields[target]["cliName"]
            assert cli_name in placed, f"{incident_type}: {target!r} is mapped but not on the layout"
        hidden_fields = {fields[target]["cliName"] for target in HIDDEN_MAPPING_TARGETS}
        assert not hidden_fields & placed, f"{incident_type}: a hidden field is shown on the layout"
        native_here = {_cli_name(target) for target in spec["internalMapping"] if target in NATIVE_MAPPING_TARGETS}
        pack_placed = placed - native_here - STANDARD_LAYOUT_FIELDS
        assert pack_placed <= {
            doc["cliName"] for doc in fields.values()
        }, f"{incident_type}: layout names {sorted(pack_placed - {doc['cliName'] for doc in fields.values()})}"
        mapped_here = {fields[target]["cliName"] for target in spec["internalMapping"] if target in fields}
        unmapped = sorted(pack_placed - mapped_here)
        assert not unmapped, f"{incident_type}: layout shows {unmapped}, which this type does not map"


def test_an_asset_s_asn_and_registration_email_are_common_types_fields_in_the_sections_of_their_subject():
    """A pack field would duplicate a field every incident type has."""
    names = set(_incident_fields())
    assert not {name for name in names if name.endswith((" ASN", " Registration Email"))}
    tabs = _load_pack_json(os.path.join("Layouts", LAYOUTS["GIB ASM Asset"]))["detailsV2"]["tabs"]
    [pack_tab] = [tab for tab in tabs if tab["id"] == "gibasmdata"]
    shown = {
        item["fieldId"]: section["name"]
        for section in pack_tab["sections"]
        for item in section.get("items", [])
        if item["fieldId"] in COMMON_FIELDS_ON_THE_PACK_TAB
    }
    assert shown == COMMON_FIELDS_ON_THE_PACK_TAB
    asset = _mapper()["mapping"]["GIB ASM Asset"]["internalMapping"]
    assert (asset["ASN"], asset["Registration Email"]) == ({"simple": "asn"}, {"simple": "email"})
    for incident_type in ("GIB ASM Issue", "GIB ASM Leak"):
        placed = set().union(
            *(_placed(tab) for tab in _load_pack_json(os.path.join("Layouts", LAYOUTS[incident_type]))["detailsV2"]["tabs"])
        )
        assert not placed & set(COMMON_FIELDS_ON_THE_PACK_TAB), incident_type


def test_a_layout_has_the_tabs_of_the_group_ib_packs_and_the_standard_blocks_on_incident_info():
    """Incident Info holds the platform's standard blocks and the Cortex fields; the pack's own fields have tabs of their own."""
    pack_fields = {doc["cliName"] for doc in _incident_fields().values()}
    for incident_type, filename in LAYOUTS.items():
        tabs = _load_pack_json(os.path.join("Layouts", filename))["detailsV2"]["tabs"]
        assert [(tab["id"], tab["name"], tab["type"]) for tab in tabs] == EXPECTED_LAYOUT_TABS[incident_type], incident_type
        info, pack_tabs = tabs[0], [tab for tab in tabs[1:] if tab["type"] == "custom"]
        blocks = {section["i"]: (section["name"], section.get("type")) for section in info["sections"]}
        assert STANDARD_BLOCKS.items() <= blocks.items(), incident_type
        [indicators] = [section for section in info["sections"] if section.get("type") == "indicators"]
        assert (indicators["query"], indicators["queryType"]) == ("", "input"), incident_type
        assert (
            {"details", "remediationsla", "closinguserid"}
            <= _placed(info)
            <= STANDARD_LAYOUT_FIELDS | {_cli_name(target) for target in NATIVE_MAPPING_TARGETS}
        ), incident_type
        assert not _placed(info) & pack_fields, incident_type
        assert not _placed(info) & set(COMMON_FIELDS_ON_THE_PACK_TAB), incident_type
        for pack_tab in pack_tabs:
            assert _placed(pack_tab) <= pack_fields | set(COMMON_FIELDS_ON_THE_PACK_TAB), (incident_type, pack_tab["id"])
            assert not {section["i"] for section in pack_tab["sections"]} & set(STANDARD_BLOCKS), (incident_type, pack_tab["id"])
    # The Leaks & Darkweb tab of an issue opens with the GIBASMLeaksSummary dynamic section, above its fields.
    issue = _load_pack_json(os.path.join("Layouts", LAYOUTS["GIB ASM Issue"]))
    [leaks] = [tab for tab in issue["detailsV2"]["tabs"] if tab["id"] == "gibasmleaks"]
    [summary] = [section for section in leaks["sections"] if section.get("type") == "dynamic"]
    placement = (summary["queryType"], summary["query"], summary["x"], summary["y"], summary["w"])
    assert placement == ("script", "GIBASMLeaksSummary", 0, 0, 2)
    assert os.path.isfile(os.path.join(PACK_ROOT, "Scripts", "GIBASMLeaksSummary", "GIBASMLeaksSummary.yml"))


def test_the_sections_of_a_layout_tab_sit_in_the_three_columns_of_the_grid_without_overlapping():
    for filename in sorted(os.listdir(os.path.join(PACK_ROOT, "Layouts"))):
        layout = _load_pack_json(os.path.join("Layouts", filename))
        for tab in layout["detailsV2"]["tabs"]:
            taken: dict[tuple[int, int], str] = {}
            sections = tab.get("sections", [])
            assert len({section["i"] for section in sections}) == len(sections), filename
            for section in sections:
                assert section["x"] >= 0, (filename, section["name"])
                assert section["x"] + section["w"] <= 3, (filename, section["name"])
                for cell in (
                    (column, row)
                    for column in range(section["x"], section["x"] + section["w"])
                    for row in range(section["y"], section["y"] + section["h"])
                ):
                    assert cell not in taken, (filename, section["name"], taken.get(cell))
                    taken[cell] = section["name"]


def test_the_registrant_of_a_look_alike_domain_fills_its_field_in_the_look_alike_section_and_its_output():
    """`typosqOwner` can hold a person's name, so the field reads `[masked]` unless the instance shows it."""
    field = _incident_fields()["GIB ASM Typosquat Owner"]
    assert (field["cliName"], field["associatedTypes"], field["type"]) == ("gibasmtyposquatowner", ["GIB ASM Asset"], "shortText")
    assert _mapper()["mapping"]["GIB ASM Asset"]["internalMapping"]["GIB ASM Typosquat Owner"] == {"simple": "typosquat_owner"}
    layout = _load_pack_json(os.path.join("Layouts", "layoutscontainer-GIB_ASM_Asset_Layout.json"))
    [section] = [
        section
        for tab in layout["detailsV2"]["tabs"]
        for section in tab.get("sections", [])
        if section["name"] == "Look-alike Domain"
    ]
    assert [item["fieldId"] for item in section["items"]][-1] == "gibasmtyposquatowner"
    outputs = {output["contextPath"] for output in YML_COMMANDS["gibasm-list-assets"]["outputs"]}
    assert "GIBASM.Asset.typosquat_owner" in outputs
    fetched = _fetched(ASM.AssetParser, _registered_look_alike())
    assert fetched["typosquat_owner"] == "[masked]"


def test_classifier_routes_every_supported_collection():
    classifier = _load_pack_json(os.path.join("Classifiers", "classifier-Group-IB_Attack_Surface_Management_classifier.json"))
    assert set(classifier["keyTypeMap"]) == set(ASM.Collection)
    assert classifier["transformer"]["simple"] == "gibType"
    assert set(classifier["keyTypeMap"].values()) == set(_mapper()["mapping"])


def test_every_parser_stamps_the_classifier_key():
    parsed = _parsed_by_incident_type()
    assert parsed["GIB ASM Issue"]["gibType"] == ASM.Collection.ISSUES
    assert parsed["GIB ASM Asset"]["gibType"] == ASM.Collection.ASSETS
    assert parsed["GIB ASM Leak"]["gibType"] == ASM.Collection.LEAKS


_ASM_COMMAND_PREFIX = "|||gibasm-"
_STATUS_WRITES = {
    "|||gibasm-change-issue-status": ASM.IncidentPolicy.ISSUE_CLOSE_REASONS,
    "|||gibasm-change-asset-status": ASM.IncidentPolicy.ASSET_CLOSE_REASONS,
}
# Where each status command leaves its rows, one per record with the outcome of the write.
_STATUS_ROWS = {
    "|||gibasm-change-issue-status": "GIBASM.IssueStatusChange",
    "|||gibasm-change-asset-status": "GIBASM.AssetStatusChange",
}
_ISSUE_TRIAGE = "Group-IB_ASM_-_Issue_Triage.yml"
_ASSET_CONFIRMATION = "Group-IB_ASM_-_New_Asset_Confirmation.yml"
_LEAK_RESPONSE = "Group-IB_ASM_-_Leaked_Credentials_Response.yml"
_POSTPROCESSING = "Group-IB_ASM_-_Incident_Postprocessing.yml"
_POSTPROCESSING_NAME = "Group-IB ASM - Incident Postprocessing"
_INDICATOR_SCRIPT = "GIBASMCreateIndicators"
# The playbook each incident type runs as its triage, from the postprocessing playbook or by hand.
_TRIAGE_PLAYBOOKS = {
    "GIB ASM Issue": "Group-IB ASM - Issue Triage",
    "GIB ASM Asset": "Group-IB ASM - New Asset Confirmation",
    "GIB ASM Leak": "Group-IB ASM - Leaked Credentials Response",
}


def _playbooks():
    directory = os.path.join(PACK_ROOT, "Playbooks")
    playbooks = {}
    for filename in sorted(os.listdir(directory)):
        if filename.endswith(".yml"):
            with open(os.path.join(directory, filename), encoding="utf-8") as handle:
                playbooks[filename] = yaml.safe_load(handle)
    return playbooks


def _checks_the_outcome(task):
    """Whether a condition task takes its yes branch on the `written` outcome of the status write before it."""
    try:
        [[check]] = task["conditions"][0]["condition"]
    except (KeyError, ValueError):
        return False
    read = check["left"]["value"].get("complex") or {}
    return (
        read.get("root") in _STATUS_ROWS.values()
        and read.get("accessor") == "outcome"
        and check["right"]["value"] == {"simple": "written"}
    )


def _close_reason_after(tasks, task_id):
    """The close reason of the closeInvestigation a task leads to without a decision, or None.

    The check that ASM took a written status is followed along its yes branch.
    """
    seen = set()
    while task_id not in seen:
        seen.add(task_id)
        task = tasks[task_id]
        if task["task"].get("script") == "Builtin|||closeInvestigation":
            return task["scriptarguments"]["closeReason"]["simple"]
        following = task.get("nexttasks") or {}
        if _checks_the_outcome(task):
            [task_id] = following["yes"]
            continue
        if list(following) != ["#none#"] or len(following["#none#"]) != 1:
            return None
        task_id = following["#none#"][0]
    return None


def test_every_asm_command_in_a_playbook_runs_on_the_source_instance_and_continues_on_error():
    """A command goes to the instance that owns the company, and an API failure does not stop the playbook. The
    refresh playbook runs as a job, whose incident has no source instance, so it takes the instance from an input."""
    for filename, playbook in _playbooks().items():
        for task_id, task in playbook["tasks"].items():
            if not str(task["task"].get("script", "")).startswith(_ASM_COMMAND_PREFIX):
                continue
            assert task.get("continueonerror") is True, (filename, task_id)
            if filename == REFRESH_PLAYBOOK:
                continue
            using = task["scriptarguments"]["using"]
            assert using == {"complex": {"root": "incident", "accessor": "sourceInstance"}}, (filename, task_id)


def test_a_playbook_closes_with_the_reason_the_pack_gives_the_status_it_wrote():
    """The pre-processing rule closes with the same reason, so one ASM outcome reads one way in XSOAR reporting."""
    found = set()
    for filename, playbook in _playbooks().items():
        tasks = playbook["tasks"]
        for task_id, task in tasks.items():
            reasons = _STATUS_WRITES.get(task["task"].get("script"))
            if reasons is None:
                continue
            status = task["scriptarguments"]["status"]["simple"]
            close_reason = _close_reason_after(tasks, task_id)
            if close_reason is None:
                continue  # the playbook goes on to the analyst instead of closing
            assert close_reason == reasons[status], (filename, task_id, status)
            found.add((filename, status))
    assert found == {
        (_ISSUE_TRIAGE, "false positive"),
        (_ASSET_CONFIRMATION, "confirmed"),
        (_ASSET_CONFIRMATION, "false"),
        (_LEAK_RESPONSE, "solved"),
        (_LEAK_RESPONSE, "false positive"),
    }


def test_turning_the_leak_write_back_off_keeps_the_same_close():
    playbook = _playbooks()[_LEAK_RESPONSE]
    tasks = playbook["tasks"]
    gates = [task_id for task_id, task in tasks.items() if task["task"]["name"] == "Write the outcome back to ASM?"]
    assert len(gates) == 2
    for gate in gates:
        following = tasks[gate]["nexttasks"]
        assert _close_reason_after(tasks, following["#default#"][0]) == _close_reason_after(tasks, following["yes"][0])
    inputs = {item["key"]: item["value"]["simple"] for item in playbook["inputs"]}
    assert inputs["WriteBackStatus"] == "true"


def _asks(task):
    """An ask task: a condition a person answers, not one the playbook evaluates."""
    return task["type"] == "condition" and "message" in task


def test_the_leak_playbook_writes_and_closes_only_after_someone_answered_an_ask_task():
    """`solved` in ASM and the close as Resolved follow only a reset someone confirmed, on either branch."""
    tasks = _playbooks()[_LEAK_RESPONSE]["tasks"]
    outcomes = {
        task_id
        for task_id, task in tasks.items()
        if task["task"].get("script") in {"|||gibasm-change-issue-status", "Builtin|||closeInvestigation"}
    }
    reached, pending = set(), ["0"]
    while pending:
        current = pending.pop()
        if current in reached or _asks(tasks[current]):
            continue
        reached.add(current)
        pending.extend(following for branch in (tasks[current].get("nexttasks") or {}).values() for following in branch)
    assert len(outcomes) == 4
    assert reached & outcomes == set()


def test_accounts_the_incident_does_not_name_are_reset_from_the_portal_with_the_same_answers():
    tasks = _playbooks()[_LEAK_RESPONSE]["tasks"]
    disclosed = tasks[_task_named(tasks, "Were the leaked accounts disclosed to Cortex?")]["nexttasks"]
    named = tasks[disclosed["disclosed"][0]]
    [portal] = [tasks[task_id] for task_id in _reachable(tasks, disclosed["#default#"][0]) if _asks(tasks[task_id])]
    assert named is not portal
    assert (portal["message"]["to"], portal["message"]["timings"]) == (named["message"]["to"], named["message"]["timings"])
    assert portal["message"]["replyOptions"] == named["message"]["replyOptions"] == ["Reset done", "Not our accounts"]
    assert portal["nexttasks"] == named["nexttasks"]
    # The accounts field is empty on this branch, so the question points at the portal link instead.
    assert "GIB ASM Portal Link" in portal["message"]["body"]["simple"]


def test_the_leak_playbook_names_both_reasons_an_incident_names_no_account_and_where_to_tell_them_apart():
    """The setting withheld the credential rows, or the record carried none; the raw evidence shows which. Under
    `signature` or `full` the setting withholds nothing, so advice to choose one of them alone would not hold."""
    tasks = _playbooks()[_LEAK_RESPONSE]["tasks"]
    question = _task_named(tasks, "Were the leaked accounts disclosed to Cortex?")
    [portal] = tasks[question]["nexttasks"]["#default#"]
    with open(
        os.path.join(PACK_ROOT, "Playbooks", "Group-IB_ASM_-_Leaked_Credentials_Response_README.md"), encoding="utf-8"
    ) as handle:
        first_step = handle.read().split("\n1. ", 1)[1].split("\n2. ", 1)[0]
    for text in (tasks[question]["task"]["description"], tasks[portal]["task"]["description"], first_step):
        flat = " ".join(text.split())
        assert "`Leaked credential rows`" in flat or "**Leaked credential rows**" in flat, flat
        assert "or the record carried none" in flat, flat
        assert "GIB ASM Evidence" in flat, flat


def _task_named(tasks, name):
    [task_id] = [task_id for task_id, task in tasks.items() if task["task"]["name"] == name]
    return task_id


def _reachable(tasks, task_id):
    """Every task a playbook can run from `task_id` on, `task_id` included."""
    reached, pending = set(), [task_id]
    while pending:
        current = pending.pop()
        if current not in reached:
            reached.add(current)
            pending.extend(following for branch in (tasks[current].get("nexttasks") or {}).values() for following in branch)
    return reached


def _asset_confirmation():
    """The asset playbook's tasks, its router and the first task of the look-alike branch."""
    tasks = _playbooks()[_ASSET_CONFIRMATION]["tasks"]
    router = tasks[_task_named(tasks, "Which asset type was discovered?")]
    return tasks, router, router["nexttasks"]["typosq"][0]


def test_the_asset_playbook_runs_only_the_pack_s_commands_its_indicator_script_and_built_ins():
    """A reputation command would create an indicator for the organization's own asset, with third-party verdicts."""
    playbook = _playbooks()[_ASSET_CONFIRMATION]
    scripts = [
        task["task"].get("script") or task["task"]["scriptName"]
        for task in playbook["tasks"].values()
        if task["task"].get("script") or task["task"].get("scriptName")
    ]
    assert _INDICATOR_SCRIPT in scripts
    assert all(script.startswith((_ASM_COMMAND_PREFIX, "Builtin|||")) or script == _INDICATOR_SCRIPT for script in scripts)
    assert [item["key"] for item in playbook["inputs"]] == ["SurfaceOwner", "UseCompanyLists"]


def test_the_asset_playbook_sends_a_look_alike_domain_to_its_own_branch_and_any_other_asset_to_the_status_check():
    tasks, router, look_alike = _asset_confirmation()
    ownership = _task_named(tasks, "Does this asset belong to the organization?")
    assert router["type"] == "condition"
    assert set(router["nexttasks"]) == {"#default#", "typosq"}
    assert router["nexttasks"]["#default#"] == [_task_named(tasks, "Is the asset still new in ASM?")]
    [condition] = router["conditions"]
    [[clause]] = condition["condition"]
    assert condition["label"] == "typosq"
    assert (clause["operator"], clause["left"]["value"]["complex"], clause["right"]["value"]["simple"]) == (
        "isEqualString",
        {"root": "incident", "accessor": "gibasmassettype"},
        "typosq",
    )
    assert ownership not in _reachable(tasks, look_alike)


@pytest.mark.parametrize("status", ["new", "New", "NEW", "confirmed", "false", ""])
def test_the_asset_playbook_asks_about_an_asset_only_while_asm_lists_it_as_new(status):
    """A confirmed or excluded asset was decided in ASM; a write over `false` would bring it back into the license count."""
    tasks, _, _ = _asset_confirmation()
    reached = _reached(_ASSET_CONFIRMATION, "Is the asset still new in ASM?", {"gibasmstatus": status}, {})
    if status.casefold() == "new":
        assert reached == "Does this asset belong to the organization?"
        return
    assert reached == "Decide on the asset: ASM no longer lists it as new"
    manual = _task_named(tasks, reached)
    assert not [
        task_id
        for task_id in _reachable(tasks, manual)
        if str(tasks[task_id]["task"].get("script", "")).startswith(_ASM_COMMAND_PREFIX)
    ]
    assert "acknowledge_license_impact=true" in tasks[manual]["task"]["description"]


def test_the_asset_playbook_reaches_the_ownership_decision_only_through_the_status_check():
    tasks, router, _ = _asset_confirmation()
    gate = _task_named(tasks, "Is the asset still new in ASM?")
    ownership = _task_named(tasks, "Does this asset belong to the organization?")
    leading_to_ownership = [
        task_id for task_id, task in tasks.items() for branch in (task.get("nexttasks") or {}).values() if ownership in branch
    ]
    assert leading_to_ownership == [gate]
    assert tasks[gate]["nexttasks"]["yes"] == [ownership]


@pytest.mark.parametrize("status", ["new", "New", "confirmed", "false", ""])
def test_the_asset_playbook_checks_the_status_again_after_the_reply_before_it_writes(status):
    """A question can wait days; a status set in ASM meanwhile, once a fetch brings it in, stops the write."""
    tasks, _, _ = _asset_confirmation()
    ownership = tasks[_task_named(tasks, "Does this asset belong to the organization?")]
    changed = "Decide on the asset: its status changed in ASM before the reply"
    for reply, write in (("Confirm", "Confirm the asset in ASM"), ("Reject", "Reject the asset in ASM")):
        [gate] = ownership["nexttasks"][reply]
        reached = _reached(_ASSET_CONFIRMATION, tasks[gate]["task"]["name"], {"gibasmstatus": status}, {})
        assert reached == (write if status.casefold() == "new" else changed), reply
    manual = _task_named(tasks, changed)
    assert not [
        task_id
        for task_id in _reachable(tasks, manual)
        if str(tasks[task_id]["task"].get("script", "")).startswith(_ASM_COMMAND_PREFIX)
    ]
    assert "acknowledge_license_impact=true" in tasks[manual]["task"]["description"]


def test_every_asset_status_write_of_the_asset_playbook_follows_a_check_that_the_asset_is_still_new():
    tasks, _, _ = _asset_confirmation()
    writes = [task_id for task_id, task in tasks.items() if task["task"].get("script") == "|||gibasm-change-asset-status"]
    assert len(writes) == 2
    for write in writes:
        [gate] = [
            task_id for task_id, task in tasks.items() for branch in (task.get("nexttasks") or {}).values() if write in branch
        ]
        assert tasks[gate]["nexttasks"]["yes"] == [write]
        assert _branch(tasks[gate], {"gibasmstatus": "new"}, {}) == "yes"
        assert _branch(tasks[gate], {"gibasmstatus": "false"}, {}) == "#default#"


def _canvas(playbook):
    """Each task's position, the edge labels and the paper of a playbook's canvas."""
    view = json.loads(playbook["view"])
    positions = {task_id: json.loads(task["view"])["position"] for task_id, task in playbook["tasks"].items()}
    return positions, view.get("linkLabelsPosition") or {}, view["paper"]["dimensions"]


@pytest.mark.parametrize("filename", sorted(_playbooks()))
def test_a_playbook_canvas_labels_only_its_edges_and_its_paper_covers_tasks_that_do_not_overlap(filename):
    """A task box is 380 pixels wide; tasks in one column sit at least a row apart."""
    playbook = _playbooks()[filename]
    positions, labels, paper = _canvas(playbook)
    edges = {
        f"{task_id}_{following}_{branch}"
        for task_id, task in playbook["tasks"].items()
        for branch, followers in (task.get("nexttasks") or {}).items()
        for following in followers
    }
    assert set(labels) <= edges
    overlapping = [
        (first, second)
        for first in positions
        for second in positions
        if first < second
        and abs(positions[first]["x"] - positions[second]["x"]) < 380
        and abs(positions[first]["y"] - positions[second]["y"]) < 120
    ]
    assert overlapping == []
    xs, ys = [position["x"] for position in positions.values()], [position["y"] for position in positions.values()]
    assert (paper["x"], paper["y"], paper["width"]) == (min(xs), min(ys), max(xs) + 380 - min(xs))
    assert paper["height"] >= max(ys) - min(ys) + 65


def test_the_look_alike_branch_writes_nothing_to_asm_and_every_task_of_it_continues_on_error():
    """What `confirmed` or `false` does to a look-alike domain is unknown: ASM refused every `assets/status/change` for one."""
    tasks, _, look_alike = _asset_confirmation()
    branch = {task_id for task_id in _reachable(tasks, look_alike) if tasks[task_id]["type"] != "title"}
    assert not [task_id for task_id in branch if str(tasks[task_id]["task"].get("script", "")).startswith(_ASM_COMMAND_PREFIX)]
    assert [task_id for task_id in branch if tasks[task_id].get("continueonerror") is not True] == []


def test_the_look_alike_decision_asks_the_way_the_ownership_decision_does():
    tasks, _, _ = _asset_confirmation()
    ownership = tasks[_task_named(tasks, "Does this asset belong to the organization?")]
    decision = tasks[_task_named(tasks, "Is this look-alike domain malicious?")]
    assert decision["type"] == "condition"
    assert "conditions" not in decision
    assert (decision["message"]["to"], decision["message"]["timings"]) == (
        ownership["message"]["to"],
        ownership["message"]["timings"],
    )
    assert decision["message"]["replyOptions"] == ["Malicious", "Not malicious"]
    assert set(decision["nexttasks"]) == {"#default#", "Malicious", "Not malicious"}


def test_the_look_alike_question_names_the_domain_defanged_and_the_incident_keeps_it_live():
    """A mail or chat message that carries the question shows no live link to a domain that may be hostile. Only the
    message is defanged, by a transformer; nothing writes `GIB ASM Asset`."""
    tasks, _, _ = _asset_confirmation()
    body = tasks[_task_named(tasks, "Is this look-alike domain malicious?")]["message"]["body"]
    incident = {"id": "7", "gibasmasset": "login.examp1e.example"}
    message = _operand(body, incident, {})
    assert "login[.]examp1e[.]example (incident 7)" in message
    assert "examp1e.example" not in message
    assert body["complex"]["accessor"] == "gibasmasset"
    assert all("gibasmasset" not in (task.get("scriptarguments") or {}) for task in tasks.values())


# The look-alike domain whose Domain indicator GIBASMCreateIndicators created, from the script's output.
_CREATED_DOMAIN_FILTERS = [
    [
        {
            "operator": "isEqualString",
            "left": {"value": {"simple": "GIBASM.Indicator.type"}, "iscontext": True},
            "right": {"value": {"simple": "Domain"}},
        }
    ],
    [{"operator": "isTrue", "left": {"value": {"simple": "GIBASM.Indicator.created"}, "iscontext": True}}],
]
CREATED_LOOK_ALIKE = {"complex": {"root": "GIBASM.Indicator", "filters": _CREATED_DOMAIN_FILTERS, "accessor": "value"}}


def test_the_look_alike_branch_creates_the_indicator_before_anything_reads_it():
    """The branch runs GIBASMCreateIndicators first, so it reads the indicator whether or not the incident type extracted one."""
    tasks, _, look_alike = _asset_confirmation()
    assert tasks[look_alike]["task"]["scriptName"] == _INDICATOR_SCRIPT
    assert tasks[look_alike].get("continueonerror") is True
    readers = [task_id for task_id, task in tasks.items() if "GIBASM.Indicator" in json.dumps(task)]
    assert readers
    assert all(task_id in _reachable(tasks, look_alike) and task_id != look_alike for task_id in readers)
    assert "gibasmlookalikedomain" not in json.dumps(_playbooks()[_ASSET_CONFIRMATION])


def test_only_the_analyst_s_answer_marks_the_look_alike_indicator_malicious():
    """GIBASMCreateIndicators only tags the indicator; the verdict is the playbook's one indicator write."""
    tasks, _, look_alike = _asset_confirmation()
    writes = {
        task_id: task["scriptarguments"]
        for task_id, task in tasks.items()
        if task["task"].get("script") == "Builtin|||setIndicator"
    }
    [verdict] = writes
    assert writes == {verdict: {"value": CREATED_LOOK_ALIKE, "verdict": {"simple": "Malicious"}}}
    decision_id = _task_named(tasks, "Is this look-alike domain malicious?")
    decision = tasks[decision_id]
    assert tasks[look_alike]["nexttasks"] == {"#none#": [decision_id]}
    assert verdict in _reachable(tasks, decision["nexttasks"]["Malicious"][0])
    assert verdict not in _reachable(tasks, decision["nexttasks"]["Not malicious"][0]) | _reachable(
        tasks, decision["nexttasks"]["#default#"][0]
    )


def test_an_indicator_is_written_only_when_the_script_created_it():
    """The script creates none when the instance does not create look-alike domain indicators."""
    tasks, _, _ = _asset_confirmation()
    for task_id, task in tasks.items():
        if task["task"].get("script") != "Builtin|||setIndicator":
            continue
        [(guard, label)] = [
            (guard_id, label)
            for guard_id, guard in tasks.items()
            for label, following in (guard.get("nexttasks") or {}).items()
            if task_id in following
        ]
        [condition] = [condition for condition in tasks[guard]["conditions"] if condition["label"] == label]
        [[clause]] = condition["condition"]
        assert (clause["operator"], clause["left"]["value"]) == ("isNotEmpty", CREATED_LOOK_ALIKE), task_id
        assert set(tasks[guard]["nexttasks"]) == {label, "#default#"}


def test_the_look_alike_decision_closes_the_incident_as_resolved_on_either_answer():
    """A `Malicious` answer reaches one of two closes: after the marked indicator, or for a domain without one. A reply
    outside the two answers closes nothing."""
    tasks, _, _ = _asset_confirmation()
    decision = tasks[_task_named(tasks, "Is this look-alike domain malicious?")]
    closes = {
        answer: [
            tasks[task_id]
            for task_id in _reachable(tasks, following[0])
            if tasks[task_id]["task"].get("script") == "Builtin|||closeInvestigation"
        ]
        for answer, following in decision["nexttasks"].items()
    }
    assert {answer: len(found) for answer, found in closes.items()} == {"Malicious": 2, "Not malicious": 1, "#default#": 0}
    for answer in ("Malicious", "Not malicious"):
        assert {task["scriptarguments"]["closeReason"]["simple"] for task in closes[answer]} == {"Resolved"}, answer
        assert all(task.get("continueonerror") is True for task in closes[answer]), answer


@pytest.mark.parametrize(
    "playbook,question",
    [
        (_ASSET_CONFIRMATION, "Does this asset belong to the organization?"),
        (_ASSET_CONFIRMATION, "Is this look-alike domain malicious?"),
        (_LEAK_RESPONSE, "Have the leaked accounts been reset?"),
        (_LEAK_RESPONSE, "Have the accounts the ASM portal lists been reset?"),
    ],
)
def test_a_reply_outside_the_options_leaves_the_incident_open_with_a_manual_task(playbook, question):
    """A reply sent through the API can fall outside the options."""
    tasks = _playbooks()[playbook]["tasks"]
    [task_id] = tasks[_task_named(tasks, question)]["nexttasks"]["#default#"]
    manual = tasks[task_id]
    assert (manual["type"], manual["task"]["type"], manual["task"]["iscommand"]) == ("regular", "regular", False)
    assert not {"script", "scriptName"} & set(manual["task"])
    assert [tasks[following]["type"] for following in _reachable(tasks, task_id) - {task_id}] == ["title"]
    description = manual["task"]["description"]
    assert "nothing was sent to Group-IB ASM" in description
    assert "the incident stays open" in description


def test_the_confirmation_close_follows_a_confirmation_asm_took_and_nothing_else():
    tasks, _, _ = _asset_confirmation()
    ownership = tasks[_task_named(tasks, "Does this asset belong to the organization?")]
    [gate] = ownership["nexttasks"]["Confirm"]
    [write] = tasks[gate]["nexttasks"]["yes"]
    [check] = tasks[write]["nexttasks"]["#none#"]
    [close] = tasks[check]["nexttasks"]["yes"]
    leading_to_close = [
        task_id for task_id, task in tasks.items() for following in (task.get("nexttasks") or {}).values() if close in following
    ]
    assert leading_to_close == [check]
    assert tasks[close]["scriptarguments"] == {
        "closeReason": {"simple": "Resolved"},
        "closeNotes": {"simple": "The surface owner confirmed the asset; Group-IB ASM took the `confirmed` status."},
    }


def test_a_playbook_closes_after_a_status_write_only_when_asm_took_the_status():
    """A refused or failed write, or one that left no row, keeps the incident open with a task for the analyst."""
    checked = []
    for filename, playbook in _playbooks().items():
        tasks = playbook["tasks"]
        for task_id, task in tasks.items():
            rows = _STATUS_ROWS.get(task["task"].get("script"))
            if rows is None or _close_reason_after(tasks, task_id) is None:
                continue
            [check_id] = task["nexttasks"]["#none#"]
            check = tasks[check_id]
            assert _checks_the_outcome(check), (filename, task_id)
            assert check["conditions"][0]["condition"][0][0]["left"]["value"]["complex"]["root"] == rows
            [manual_id] = check["nexttasks"]["#default#"]
            manual = tasks[manual_id]
            assert (manual["type"], manual["task"].get("script")) == ("regular", None), (filename, manual_id)
            assert manual["task"]["name"].endswith(": ASM did not take the status")
            assert "the incident stays open" in manual["task"]["description"]
            assert [tasks[following]["type"] for following in _reachable(tasks, manual_id) - {manual_id}] == ["title"]
            incident = {"gibasmid": "record-1"}
            sent = task["scriptarguments"]["status"]["simple"]
            other = "solved" if sent != "solved" else "false positive"
            for kept, branch in (
                (None, "#default#"),
                ([{"id": "record-1", "status": sent, "outcome": "refused"}], "#default#"),
                ([{"id": "record-1", "status": sent, "outcome": "failed"}], "#default#"),
                ([{"id": "record-2", "status": sent, "outcome": "written"}], "#default#"),
                ([{"id": "record-1", "status": other, "outcome": "written"}], "#default#"),
                (
                    [
                        {"id": "record-2", "status": sent, "outcome": "refused"},
                        {"id": "record-1", "status": sent.title(), "outcome": "written"},
                    ],
                    "yes",
                ),
            ):
                assert _branch(check, {**incident, rows: kept}, {}) == branch, (filename, task_id, kept)
            checked.append((filename, task["scriptarguments"]["status"]["simple"]))
    assert sorted(checked) == sorted(
        [
            (_ISSUE_TRIAGE, "false positive"),
            (_ASSET_CONFIRMATION, "confirmed"),
            (_ASSET_CONFIRMATION, "false"),
            (_LEAK_RESPONSE, "solved"),
            (_LEAK_RESPONSE, "false positive"),
        ]
    )


def test_the_look_alike_branch_closes_without_a_verdict_when_no_indicator_was_created():
    """The close note says why nothing was marked."""
    tasks, _, _ = _asset_confirmation()
    decision = tasks[_task_named(tasks, "Is this look-alike domain malicious?")]
    [guard] = decision["nexttasks"]["Malicious"]
    [close] = tasks[guard]["nexttasks"]["#default#"]
    assert tasks[close]["task"]["script"] == "Builtin|||closeInvestigation"
    assert "No indicator was created" in tasks[close]["scriptarguments"]["closeNotes"]["simple"]


def test_the_look_alike_incident_is_closed_as_malicious_only_when_the_verdict_was_set():
    """A verdict task that fails takes its error path to a manual task, and the incident stays open."""
    tasks, _, _ = _asset_confirmation()
    [verdict] = [task_id for task_id, task in tasks.items() if task["task"].get("script") == "Builtin|||setIndicator"]
    assert (tasks[verdict]["continueonerror"], tasks[verdict]["continueonerrortype"]) == (True, "errorPath")
    assert set(tasks[verdict]["nexttasks"]) == {"#none#", "#error#"}
    [close] = tasks[verdict]["nexttasks"]["#none#"]
    assert tasks[close]["task"]["script"] == "Builtin|||closeInvestigation"
    assert "set its indicator's verdict to Malicious" in tasks[close]["scriptarguments"]["closeNotes"]["simple"]
    leading_to_close = [
        (task_id, branch)
        for task_id, task in tasks.items()
        for branch, following in (task.get("nexttasks") or {}).items()
        if close in following
    ]
    assert leading_to_close == [(verdict, "#none#")]
    [manual_id] = tasks[verdict]["nexttasks"]["#error#"]
    manual = tasks[manual_id]
    assert (manual["type"], manual["task"]["type"], manual["task"]["iscommand"]) == ("regular", "regular", False)
    assert not {"script", "scriptName"} & set(manual["task"])
    assert manual["task"]["name"] == "Decide on the look-alike domain: the verdict was not set"
    assert "the incident stays open" in manual["task"]["description"]
    assert [tasks[following]["type"] for following in _reachable(tasks, manual_id) - {manual_id}] == ["title"]


def test_a_command_that_leads_straight_to_a_close_reaches_it_only_on_the_branch_it_succeeded_on():
    """Without an error path, a command that continues on error would close the incident over its own failure."""
    checked = []
    for filename, playbook in _playbooks().items():
        tasks = playbook["tasks"]
        closes = {task_id for task_id, task in tasks.items() if task["task"].get("script") == "Builtin|||closeInvestigation"}
        for task_id, task in tasks.items():
            branches = task.get("nexttasks") or {}
            to_a_close = {branch for branch, following in branches.items() if closes & set(following)}
            if task_id in closes or not task["task"].get("iscommand") or not to_a_close:
                continue
            assert task.get("continueonerrortype") == "errorPath", (filename, task_id)
            assert to_a_close == {"#none#"}, (filename, task_id)
            assert branches["#error#"], (filename, task_id)
            checked.append((filename, task["task"]["name"]))
    assert checked == [(_ASSET_CONFIRMATION, "Mark the look-alike domain indicator Malicious")]


def _input_defaults(playbook):
    return {item["key"]: item["value"].get("simple") for item in playbook["inputs"]}


def test_every_incident_type_runs_the_postprocessing_playbook_on_its_own():
    """The playbook an incident type names starts when an incident of that type is created."""
    types = _incident_types()
    assert set(types) == set(_TRIAGE_PLAYBOOKS)
    for name, doc in types.items():
        assert (doc["playbookId"], doc["autorun"]) == (_POSTPROCESSING_NAME, True), name


def test_the_postprocessing_playbook_creates_the_indicators_then_runs_the_type_s_triage_only_when_asked():
    playbook = _playbooks()[_POSTPROCESSING]
    assert playbook["id"] == playbook["name"] == _POSTPROCESSING_NAME
    assert _input_defaults(playbook) == {"RunTriagePlaybook": "false"}
    tasks = playbook["tasks"]
    [guard] = tasks[playbook["starttaskid"]]["nexttasks"]["#none#"]
    [first] = tasks[guard]["nexttasks"]["yes"]
    assert tasks[first]["task"]["scriptName"] == _INDICATOR_SCRIPT
    [gate] = tasks[first]["nexttasks"]["#none#"]
    [condition] = tasks[gate]["conditions"]
    [[clause]] = condition["condition"]
    assert (clause["operator"], clause["left"]["value"], clause["right"]["value"]) == (
        "isEqualString",
        {"complex": {"root": "inputs.RunTriagePlaybook"}},
        {"simple": "true"},
    )
    assert clause.get("ignorecase") is True
    [router] = tasks[gate]["nexttasks"][condition["label"]]
    [done] = tasks[gate]["nexttasks"]["#default#"]
    assert tasks[done]["type"] == "title"
    runs = {}
    for branch in tasks[router]["conditions"]:
        [[clause]] = branch["condition"]
        assert clause["left"]["value"] == {"complex": {"root": "incident", "accessor": "type"}}
        [task_id] = tasks[router]["nexttasks"][branch["label"]]
        assert tasks[task_id]["type"] == "playbook"
        assert tasks[task_id]["nexttasks"]["#none#"] == [done]
        runs[clause["right"]["value"]["simple"]] = tasks[task_id]["task"]["playbookName"]
    assert runs == _TRIAGE_PLAYBOOKS
    assert tasks[router]["nexttasks"]["#default#"] == [done]
    names = {doc["name"] for doc in _playbooks().values()}
    assert set(_TRIAGE_PLAYBOOKS.values()) <= names


def test_the_postprocessing_playbook_runs_the_indicator_script_only_on_an_incident_that_holds_indicator_data():
    """The fetch leaves the field empty when `Create indicators` is None or the record yields no indicator."""
    playbook = _playbooks()[_POSTPROCESSING]
    tasks = playbook["tasks"]
    [guard] = tasks[playbook["starttaskid"]]["nexttasks"]["#none#"]
    assert tasks[guard]["type"] == "condition"
    [condition] = tasks[guard]["conditions"]
    [[clause]] = condition["condition"]
    assert (condition["label"], clause["operator"], clause["left"]) == (
        "yes",
        "isNotEmpty",
        {"value": {"complex": {"root": "incident", "accessor": "gibasmindicatordata"}}, "iscontext": True},
    )
    assert _incident_fields()["GIB ASM Indicator Data"]["cliName"] == "gibasmindicatordata"
    [script] = tasks[guard]["nexttasks"]["yes"]
    assert tasks[script]["task"]["scriptName"] == _INDICATOR_SCRIPT
    assert tasks[guard]["nexttasks"]["#default#"] == tasks[script]["nexttasks"]["#none#"]
    assert [task_id for task_id, task in tasks.items() if task["task"].get("scriptName") == _INDICATOR_SCRIPT] == [script]


def test_the_postprocessing_playbook_asks_nobody_and_every_task_continues_on_error():
    tasks = _playbooks()[_POSTPROCESSING]["tasks"]
    assert not [task_id for task_id, task in tasks.items() if _asks(task)]
    working = [task_id for task_id, task in tasks.items() if task["type"] not in ("start", "title")]
    assert [task_id for task_id in working if tasks[task_id].get("continueonerror") is not True] == []


def test_the_triage_playbooks_are_left_to_the_postprocessing_playbook_or_an_analyst():
    assert not {doc["playbookId"] for doc in _incident_types().values()} & set(_TRIAGE_PLAYBOOKS.values())
    for filename, playbook in _playbooks().items():
        if filename in (_POSTPROCESSING, REFRESH_PLAYBOOK):
            continue
        assert playbook["name"] in _TRIAGE_PLAYBOOKS.values(), filename
        # A content enrichment sub-playbook only, never the postprocessing playbook or another triage playbook.
        nested = {task["task"]["playbookName"] for task in playbook["tasks"].values() if task["type"] == "playbook"}
        assert nested <= {"CVE Enrichment - Generic v2"}, filename


def test_the_triage_playbook_enriches_the_issue_s_cves_only_when_it_has_some_and_goes_on_without_a_cve_source():
    """An ASM record carries no vulnerability text; the CVE source enabled on the tenant fills it, and none is required."""
    tasks = _playbooks()[_ISSUE_TRIAGE]["tasks"]
    [enrich] = [task_id for task_id, task in tasks.items() if task["type"] == "playbook"]
    assert tasks[enrich]["task"]["playbookName"] == "CVE Enrichment - Generic v2"
    cve_id = tasks[enrich]["scriptarguments"]["cve_id"]["complex"]
    assert (cve_id["root"], cve_id["accessor"]) == ("incident", "gibasmcve")
    assert tasks[enrich].get("continueonerror") is True
    assert tasks[enrich]["separatecontext"] is True
    [gate] = [task_id for task_id, task in tasks.items() if enrich in (task.get("nexttasks") or {}).get("yes", [])]
    [[clause]] = tasks[gate]["conditions"][0]["condition"]
    assert (clause["operator"], clause["left"]["value"]) == (
        "isNotEmpty",
        {"complex": {"root": "incident", "accessor": "gibasmcve"}},
    )
    assert tasks[gate]["nexttasks"]["#default#"] == tasks[enrich]["nexttasks"]["#none#"]


def test_the_triage_playbook_starts_the_standard_remediation_sla_and_takes_its_minutes_from_an_input():
    """The standard Remediation SLA serves every incident type in every marketplace; the pack defines no timer of its own."""
    playbook = _playbooks()[_ISSUE_TRIAGE]
    tasks = playbook["tasks"]
    assert _input_defaults(playbook)["RemediationSLAMinutes"] == ""
    [start] = [task_id for task_id, task in tasks.items() if task["task"].get("script") == "Builtin|||startTimer"]
    assert tasks[start]["scriptarguments"] == {"timerField": {"simple": "remediationsla"}}
    [gate] = tasks[start]["nexttasks"]["#none#"]
    [condition] = tasks[gate]["conditions"]
    [[clause]] = condition["condition"]
    assert (clause["operator"], clause["left"]["value"]) == ("isNotEmpty", {"complex": {"root": "inputs.RemediationSLAMinutes"}})
    [duration] = tasks[gate]["nexttasks"][condition["label"]]
    assert tasks[duration]["task"]["script"] == "Builtin|||setIncident"
    assert tasks[duration]["scriptarguments"] == {
        "sla": {"complex": {"root": "inputs.RemediationSLAMinutes"}},
        "slaField": {"simple": "remediationsla"},
    }
    assert tasks[duration]["nexttasks"]["#none#"] == tasks[gate]["nexttasks"]["#default#"]
    assert all(tasks[task_id].get("continueonerror") is True for task_id in (start, gate, duration))
    pack = json.dumps(_playbooks()) + json.dumps([_load_pack_json(os.path.join("Layouts", name)) for name in LAYOUTS.values()])
    assert "gibasmremediationsla" not in pack


with open(os.path.join(REALPATH, "GroupIBAttackSurfaceManagement.yml"), encoding="utf-8") as _handle:
    INTEGRATION_YML_SOURCE = _handle.read()
INTEGRATION_YML = yaml.safe_load(INTEGRATION_YML_SOURCE)
YML_PARAMETERS = {parameter["name"]: parameter for parameter in INTEGRATION_YML["configuration"]}
YML_COMMANDS = {command["name"]: command for command in INTEGRATION_YML["script"]["commands"]}


def _yaml_argument(command_name, argument_name):
    return next(argument for argument in YML_COMMANDS[command_name]["arguments"] if argument["name"] == argument_name)


@pytest.mark.parametrize(
    "parameter,expected",
    [
        ("collections_to_fetch", set(ASM.Collection)),
        ("issue_statuses", ASM.ApiVocabulary.ISSUE_STATUSES.members),
        ("issue_severities", ASM.ApiVocabulary.ISSUE_SEVERITIES.members),
        ("leak_statuses", ASM.ApiVocabulary.ISSUE_STATUSES.members),
        ("asset_types", ASM.ApiVocabulary.ASSET_TYPES.members),
        ("asset_discovered", ASM.ApiVocabulary.ASSET_DISCOVERY.members),
        ("asset_discover", ASM.ApiVocabulary.ASSET_DISCOVER.members),
        ("asset_has_issues", ASM.ApiVocabulary.ASSET_HAS_ISSUES.members),
        ("issue_asset_status", ASM.ApiVocabulary.ASSET_STATUSES.members),
        ("asset_status", ASM.ApiVocabulary.ASSET_STATUSES.members),
        ("asset_incident_severity", set(ASM.AssetSeverityMode)),
        ("lookalike_severity", set(ASM.LookalikeSeverityChoice)),
        ("close_on_issue_statuses", {*ASM.IncidentPolicy.CLOSABLE_ISSUE_STATUSES.members, ASM.Vocabulary.NONE_OPTION}),
        ("close_on_asset_statuses", {*ASM.IncidentPolicy.CLOSABLE_ASSET_STATUSES.members, ASM.Vocabulary.NONE_OPTION}),
        ("leak_records_mode", set(ASM.LeakRecordsMode)),
        ("create_indicators", {*ASM.IndicatorType, ASM.Vocabulary.NONE_OPTION}),
        ("mask_registrant", {*ASM.RegistrantKind, ASM.Vocabulary.NONE_OPTION}),
        ("incident_delivery", set(ASM.DeliveryChoice)),
    ],
)
def test_instance_dropdowns_match_the_python_vocabularies(parameter, expected):
    """XSOAR reads the YAML before any code runs; a dropdown out of step with the vocabulary offers values the API rejects."""
    assert set(YML_PARAMETERS[parameter]["options"]) == set(expected)


@pytest.mark.parametrize(
    "command,argument,expected",
    [
        ("gibasm-change-issue-status", "status", ASM.ApiVocabulary.ISSUE_STATUSES.members),
        ("gibasm-change-asset-status", "status", ASM.ApiVocabulary.ASSET_STATUSES.members),
        ("gibasm-list-leaks", "leak_records", set(ASM.LeakRecordsMode)),
        ("gibasm-list-companies", "status", set(ASM.CompanyStatus)),
    ],
)
def test_command_choices_match_the_python_vocabularies(command, argument, expected):
    assert set(_yaml_argument(command, argument)["predefined"]) == set(expected)


def test_every_routed_command_is_declared_in_the_yaml(router):
    """`main` runs the rule check itself, as it does the connection test and the fetch."""
    assert set(YML_COMMANDS) == set(router.routes) | {"gibasm-check-preprocessing-rule"}


def test_the_integration_names_its_provider_as_the_other_group_ib_integrations_do():
    assert INTEGRATION_YML["provider"] == "Group IB"


@pytest.mark.parametrize(
    "command,parser,records,row_lists",
    [
        ("gibasm-list-issues", ASM.IssueParser, _live_shape_issue_records(), {"graph_path", "leaks", "mentions", "details"}),
        ("gibasm-get-issue", ASM.IssueParser, _live_shape_issue_records(), {"graph_path", "leaks", "mentions", "details"}),
        ("gibasm-list-assets", ASM.AssetParser, ASSETS_FLAT_RESPONSE["items"], {"graph_path"}),
        ("gibasm-list-leaks", ASM.LeakParser, [_leak_issue_record()], {"graph_path", "leaks"}),
    ],
)
def test_a_command_declares_each_key_of_the_rows_its_records_carry_and_no_other(command, parser, records, row_lists):
    parsed = [parser.parse(record, DEFAULT_OPTIONS) for record in records]
    assert {
        key
        for record in parsed
        for key, value in record.items()
        if isinstance(value, list) and value and all(isinstance(row, dict) for row in value)
    } == row_lists
    declared = [output["contextPath"] for output in YML_COMMANDS[command]["outputs"]]
    for key in row_lists:
        prefix = f"{parser.OUTPUTS_PREFIX}.{key}."
        row_keys = {name for record in parsed for row in record[key] for name in row}
        assert {path[len(prefix) :] for path in declared if path.startswith(prefix)} == row_keys, (command, key)


def test_every_command_that_changes_asm_is_marked_as_a_write():
    """XSOAR asks before it runs a command marked `execution`."""
    writes = {name for name in YML_COMMANDS if name.split("-")[1] in {"create", "update", "change", "add", "remove"}}
    assert len(writes) == 10
    assert {name for name, command in YML_COMMANDS.items() if command.get("execution")} == writes


def test_the_yaml_defaults_match_the_code_defaults():
    def default_of(parameter_name):
        return YML_PARAMETERS[parameter_name].get("defaultvalue")

    assert float(default_of("rate_limit_delay")) == ASM.RequestLimits.DEFAULT_REQUEST_DELAY
    assert int(default_of("full_rewalk_hours")) == ASM.FetchSettings.DEFAULT_FULL_REWALK_HOURS
    assert int(default_of("api_page_size_limit")) == ASM.RequestLimits.MAX_PAGE_SIZE
    assert int(default_of("api_page_size")) == ASM.RequestLimits.DEFAULT_PAGE_SIZE
    assert default_of("skip_updated_incidents") == str(ASM.FetchSettings().skip_updated_incidents).lower()
    assert int(default_of("dedup_lookback_days")) == ASM.FetchSettings.DEFAULT_DEDUP_LOOKBACK_DAYS
    assert default_of("skip_unchanged_updates") == str(ASM.IncidentPolicy().skip_unchanged_updates).lower()
    # A new instance closes on every status the pack knows how to close on.
    assert set(default_of("close_on_issue_statuses").split(",")) == ASM.IncidentPolicy.CLOSABLE_ISSUE_STATUSES.members
    assert set(default_of("close_on_asset_statuses").split(",")) == ASM.IncidentPolicy.CLOSABLE_ASSET_STATUSES.members
    # A new instance creates every indicator type the pack offers.
    assert set(default_of("create_indicators").split(",")) == set(ASM.IndicatorType)
    # A new instance masks what an instance without the parameter masks.
    assert set(default_of("mask_registrant").split(",")) == ASM.RegistrantMask().kinds
    assert default_of("incident_delivery") == ASM.DeliveryChoice.AUTOMATIC
    assert int(default_of("window_overlap_minutes")) == ASM.FetchSettings.DEFAULT_WINDOW_OVERLAP_MINUTES
    assert default_of("read_feed_head") == str(ASM.FetchSettings().read_feed_head).lower()


def test_the_settings_that_override_a_choice_of_the_pack_are_advanced_optimize_settings():
    """The registrant mask sits beside `Leaked credential rows`, the other setting on what XSOAR may hold."""
    placement = {
        name: (YML_PARAMETERS[name]["section"], YML_PARAMETERS[name].get("advanced"), YML_PARAMETERS[name]["type"])
        for name in ("leak_records_mode", "mask_registrant", "incident_delivery", "window_overlap_minutes", "read_feed_head")
    }
    assert placement == {
        "leak_records_mode": ("Optimize", True, 15),
        "mask_registrant": ("Optimize", True, 16),
        "incident_delivery": ("Optimize", True, 15),
        "window_overlap_minutes": ("Optimize", True, 0),
        "read_feed_head": ("Optimize", True, 8),
    }


def test_the_look_alike_severity_is_a_collect_setting_whose_help_names_every_option():
    setting = YML_PARAMETERS["lookalike_severity"]
    assert (setting["display"], setting["type"], setting["section"], setting.get("advanced")) == (
        "Look-alike domain severity",
        16,
        "Collect",
        True,
    )
    assert setting["options"] == [choice.value for choice in ASM.LookalikeSeverityChoice]
    assert setting["defaultvalue"] == ASM.LookalikeSeverityChoice.AS_OTHER_ASSETS
    assert ASM.LookalikeSeverity.from_setting(setting["defaultvalue"]) == ASM.LookalikeSeverity()
    assert [choice.value for choice in ASM.LookalikeSeverityChoice if f"`{choice}`" not in setting["additionalinfo"]] == []


def test_a_new_instance_gets_the_portal_link_template_the_code_defaults_to():
    assert YML_PARAMETERS["portal_link_template"]["defaultvalue"] == ASM.PortalLink.DEFAULT_TEMPLATE


def _run_main(mocker, command, params=None, args=None):
    params = {
        "url": BASE_URL,
        "credentials": {"identifier": "user@example.com", "password": "API_KEY"},
        "rate_limit_delay": "0",
        **(params or {}),
    }
    mocker.patch.object(ASM.demisto, "params", return_value=params)
    mocker.patch.object(ASM.demisto, "args", return_value=args or {})
    mocker.patch.object(ASM.demisto, "command", return_value=command)
    results = mocker.patch.object(ASM, "return_results")
    errors = mocker.patch.object(ASM, "return_error")
    ASM.main()
    return results, errors


def test_main_runs_the_connection_test(mocker):
    mocker.patch.object(ASM.ASMPoller, "send_request", return_value=COMPANIES_RESPONSE)
    results, errors = _run_main(mocker, "test-module")
    assert results.call_args.args[0] == "ok"
    errors.assert_not_called()


def test_main_dispatches_a_command(mocker):
    mocker.patch.object(ASM.ASMPoller, "get_seed_assets", return_value=COMPANY_SCOPE_RESPONSE)
    results, errors = _run_main(mocker, "gibasm-get-company-assets", args={"company_id": "company-id-1"})
    assert results.call_args.args[0].outputs["company_id"] == "company-id-1"
    errors.assert_not_called()


def test_main_runs_the_fetch(mocker):
    mocker.patch.object(ASM.ASMPoller, "create_update_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    _, errors = _run_main(mocker, "fetch-incidents", params={"companyId": "company-id-1"})
    errors.assert_not_called()
    assert len(emitted.call_args.args[0]) == 3
    assert "company-id-1" in set_last_run.call_args.args[0][ASM.LastRunKey.FEEDS]


def test_main_continues_the_walk_xsoar_stored(mocker):
    stored = _pending_walk("2025-03-01T00:00:00Z", 42)
    generator = mocker.patch.object(ASM.ASMPoller, "create_update_generator", return_value=_portions())
    mocker.patch.object(ASM.demisto, "getLastRun", return_value=stored)
    mocker.patch.object(ASM.demisto, "setLastRun")
    mocker.patch.object(ASM.demisto, "incidents")
    _, errors = _run_main(mocker, "fetch-incidents", params={"companyId": "company-id-1"})
    errors.assert_not_called()
    assert generator.call_args.kwargs["sequpdate"] == 42
    assert generator.call_args.kwargs["request_params"].date_from == "2025-03-01T00:00:00Z"


def test_main_fetches_under_the_instance_disclosure_mode(mocker):
    mocker.patch.object(ASM.ASMPoller, "create_update_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    mocker.patch.object(ASM.demisto, "setLastRun")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    _run_main(mocker, "fetch-incidents", params={"companyId": "company-id-1", "leak_records_mode": "redacted"})
    assert len(emitted.call_args.args[0]) == 3
    assert "user1@example.com" not in json.dumps(emitted.call_args.args[0])


def test_main_fetches_the_issue_flags_the_instance_filters_on(mocker):
    mocker.patch.object(ASM.ASMPoller, "create_update_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    mocker.patch.object(ASM.demisto, "setLastRun")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    _run_main(mocker, "fetch-incidents", params={"companyId": "company-id-1", "only_manual_review": "true"})
    records = [json.loads(incident["rawJSON"]) for incident in emitted.call_args.args[0]]
    assert {(record["manual_review"], record["active_scan"]) for record in records} == {(True, None)}


def test_an_insecure_instance_turns_tls_verification_off():
    client = ASM.Client.from_settings(ASM.ConnectionSettings(base_url=BASE_URL, verify=False))
    assert client.poller._session.verify is False


def test_the_fetch_refuses_leaks_beside_the_leaked_credentials_issues(mocker):
    """The connection test is optional; an instance saved without it must not fetch both feeds."""
    generator = mocker.patch.object(ASM.ASMPoller, "create_update_generator")
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    mocker.patch.object(ASM.demisto, "error")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    params = {"companyId": "company-id-1", "collections_to_fetch": ["issues/updated", "leaks/updated"]}
    _, errors = _run_main(mocker, "fetch-incidents", params=params)
    assert "two incidents per credential leak" in errors.call_args.args[0]
    generator.assert_not_called()
    emitted.assert_not_called()


def test_the_fetch_accepts_leaks_beside_issues_that_leave_leaked_credentials_out(mocker):
    mocker.patch.object(ASM.ASMPoller, "create_update_generator", return_value=_portions())
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    mocker.patch.object(ASM.demisto, "setLastRun")
    mocker.patch.object(ASM.demisto, "incidents")
    params = {
        "companyId": "company-id-1",
        "collections_to_fetch": ["issues/updated", "leaks/updated"],
        "issue_categories": "SSL/TLS Security",
    }
    _, errors = _run_main(mocker, "fetch-incidents", params=params)
    errors.assert_not_called()


def test_every_command_result_opts_out_of_indicator_extraction():
    """A record ID is 32 hex characters, which Cortex XSOAR 8 reads in a War Room entry as an MD5 and turns into a File
    indicator."""
    results = [call for name, call in _integration_calls() if name == "CommandResults"]
    assert len(results) == 30
    for call in results:
        keywords = {keyword.arg: ast.unparse(keyword.value) for keyword in call.keywords}
        assert keywords.get("ignore_auto_extract") == "True", ast.unparse(call)[:120]


def test_main_reports_a_command_failure_through_return_error(mocker):
    mocker.patch.object(ASM.demisto, "error")
    _, errors = _run_main(mocker, "gibasm-get-company-assets", args={})
    assert "Missing required argument" in errors.call_args.args[0]


def test_main_reports_an_unknown_command(mocker):
    mocker.patch.object(ASM.demisto, "error")
    _, errors = _run_main(mocker, "gibasm-no-such-command")
    assert "Unexpected error" in errors.call_args.args[0]


def test_main_logs_a_refusal_without_a_traceback_and_a_failure_with_one(mocker):
    """A refusal is answered in the War Room; the server log keeps its tracebacks for what the integration did not expect."""
    error = mocker.patch.object(ASM.demisto, "error")
    debug = mocker.patch.object(ASM.demisto, "debug")
    _, errors = _run_main(mocker, "gibasm-get-company-assets", args={})
    assert errors.call_args.args[0].endswith("Error: Missing required argument(s): company_id.")
    error.assert_not_called()
    assert "[GIBASM][gibasm-get-company-assets] refused: Missing required argument(s): company_id." in [
        call.args[0] for call in debug.call_args_list
    ]

    _run_main(mocker, "gibasm-no-such-command")
    assert error.call_args.args[0].startswith("[GIBASM][gibasm-no-such-command] Traceback")


@pytest.mark.parametrize(
    "status,logged_as",
    [(400, "debug"), (403, "debug"), (404, "debug"), (401, "error"), (500, "error")],
)
def test_main_logs_an_api_answer_that_refuses_the_request_without_a_traceback(mocker, status, logged_as):
    """A 400, 403 or 404 refuses the request as made: a body the API does not take, an ID the key does not reach or an
    unknown record. A 401 or a 5xx is a failure to look into."""
    error = mocker.patch.object(ASM.demisto, "error")
    debug = mocker.patch.object(ASM.demisto, "debug")
    mocker.patch.object(ASM.ASMPoller, "send_request", side_effect=ASM.ConnectionException(f"HTTP {status}: nope"))
    _, errors = _run_main(mocker, "gibasm-list-companies")
    assert f"HTTP {status}: nope" in errors.call_args.args[0]
    refusals = [
        call.args[0] for call in debug.call_args_list if call.args[0].startswith("[GIBASM][gibasm-list-companies] refused: ")
    ]
    if logged_as == "debug":
        error.assert_not_called()
        assert refusals == [f"[GIBASM][gibasm-list-companies] refused: ASM GET api/v1/companies failed: HTTP {status}: nope"]
    else:
        assert error.call_args.args[0].startswith("[GIBASM][gibasm-list-companies] Traceback")
        assert refusals == []


def test_main_logs_a_refused_write_and_a_company_the_key_does_not_reach_without_a_traceback(mocker):
    error = mocker.patch.object(ASM.demisto, "error")
    debug = mocker.patch.object(ASM.demisto, "debug")
    mocker.patch.object(
        ASM.ASMPoller, "send_request", return_value={"error": "Client Example reach limit of 5 active companies."}
    )
    _, errors = _run_main(
        mocker,
        "gibasm-create-company",
        args={"client_id": "c1", "root": "example.com", "name": "Acme", "acknowledge_license_impact": "true"},
    )
    assert "ASM refused POST api/v1/companies/create" in errors.call_args.args[0]
    mocker.patch.object(ASM.ASMPoller, "get_company", side_effect=ASM.ConnectionException("HTTP 404: no such company"))
    _, errors = _run_main(mocker, "gibasm-get-company", args={"company_id": "company-x"})
    assert errors.call_args.args[0].endswith("check it against `!gibasm-list-companies`.")
    error.assert_not_called()
    logged = [call.args[0] for call in debug.call_args_list]
    assert (
        "[GIBASM][gibasm-create-company] refused: "
        "ASM refused POST api/v1/companies/create: Client Example reach limit of 5 active companies."
    ) in logged
    assert [line for line in logged if line.startswith("[GIBASM][gibasm-get-company] refused: ")] == [
        "[GIBASM][gibasm-get-company] refused: Company company-x was not found or is not accessible with this API key; "
        "check it against `!gibasm-list-companies`."
    ]


def test_main_reports_an_invalid_argument_value_as_an_ordinary_error(mocker):
    """A value the validators refuse is the operator's input, not an unexpected failure."""
    mocker.patch.object(ASM.demisto, "error")
    _, errors = _run_main(mocker, "gibasm-list-issues", args={"company_id": "company-id-1", "severity": "critical"})
    message = errors.call_args.args[0]
    assert "Error: Unknown severity value(s): critical" in message
    assert "Unexpected error" not in message


def test_main_reports_a_value_error_as_an_ordinary_error(mocker):
    """CommonServerPython's argument helpers and the SDK's request model refuse an operator's input with a ValueError."""
    mocker.patch.object(ASM.demisto, "error")
    mocker.patch.object(ASM.CommandRouter, "route", side_effect=ValueError('"x" is not a valid number'))
    _, errors = _run_main(mocker, "gibasm-list-companies")
    assert errors.call_args.args[0] == 'Failed to execute gibasm-list-companies. Error: "x" is not a valid number'


def test_main_reports_an_invalid_instance_setting_as_an_ordinary_error(mocker):
    mocker.patch.object(ASM.demisto, "error")
    _, errors = _run_main(mocker, "gibasm-list-companies", params={"severity_mapping": "medium"})
    message = errors.call_args.args[0]
    assert "Error: Invalid severity mapping entry" in message
    assert "Unexpected error" not in message


def test_main_closes_the_session_even_when_a_command_fails(mocker):
    mocker.patch.object(ASM.demisto, "error")
    close = mocker.patch.object(ASM.ASMPoller, "close_session")
    _run_main(mocker, "gibasm-get-company-assets", args={})
    close.assert_called_once()


def test_closing_the_session_never_masks_the_real_error(mocker):
    mocker.patch.object(ASM.demisto, "error")
    debug = mocker.patch.object(ASM.demisto, "debug")
    mocker.patch.object(ASM.ASMPoller, "close_session", side_effect=RuntimeError("already closed"))
    _, errors = _run_main(mocker, "gibasm-get-company-assets", args={})
    errors.assert_called_once_with(
        "Failed to execute gibasm-get-company-assets. Error: Missing required argument(s): company_id."
    )
    assert "[GIBASM] closing the poller session failed: already closed" in [call.args[0] for call in debug.call_args_list]


def test_a_negative_delay_fails_a_command_before_any_request(mocker):
    send = mocker.patch.object(ASM.ASMPoller, "send_request")
    mocker.patch.object(ASM.demisto, "error")
    _, errors = _run_main(mocker, "gibasm-list-issues", params={"rate_limit_delay": "-1"}, args={"company_id": "a,b"})
    assert errors.call_args.args[0] == (
        "Failed to execute gibasm-list-issues. Error: `Delay between API requests (seconds)` must be 0..60; got -1."
    )
    send.assert_not_called()


@pytest.mark.parametrize("template", ["{cloud_info[provider]}", "{asset.name}", "{0}", "{asset"])
def test_a_template_that_cannot_be_rendered_falls_back(template, options):
    parsed = ASM.IssueParser.parse(_issue_record(), options)
    assert ASM.NameTemplate(template).render(parsed, fallback="fallback") == "fallback"


def test_a_record_parsed_under_a_portal_template_that_cannot_be_rendered_has_no_link():
    broken = ASM.ParseOptions(portal=ASM.PortalLink(base_url=BASE_URL, template="{base.host}/{id}"))
    assert ASM.IssueParser.parse(_issue_record(), broken)["portal_link"] == ""


@pytest.mark.parametrize(
    "parser,record,kind",
    [
        (ASM.IssueParser, _issue_record(), "issue"),
        (ASM.AssetParser, _flat_asset_record("ip"), "asset"),
        (ASM.LeakParser, _leak_record(), "leak"),
    ],
    ids=["issue", "asset", "leak"],
)
def test_a_name_that_renders_empty_falls_back_to_the_record_kind_and_id(parser, record, kind):
    options = _options(name_templates={parser.COLLECTION: "{nothing} - "})
    parsed = parser.parse(record, options)
    assert parsed["title"] == f"ASM {kind} {parsed['id']}"


def test_the_page_size_ceiling_cannot_be_raised_past_the_api_cap():
    assert ASM.RequestLimits.page_size_limit_from({"api_page_size_limit": "10000"}) == ASM.RequestLimits.MAX_PAGE_SIZE
    with pytest.raises(ASM.DemistoException, match="1..5000"):
        ASM.FetchSettings.from_params({"api_page_size": "6000", "api_page_size_limit": "10000"})


def test_a_filter_the_sdk_refuses_is_reported_in_the_integration_s_terms(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    settings = _settings(filters=ASM.FetchFilters(issue_severities=["critical"]))
    with pytest.raises(ASM.DemistoException, match="invalid setting"):
        _fetcher(ASM.IssueFetcher, client, settings=settings).fetch()


def test_the_request_body_carries_an_end_date_on_its_own():
    body = ASM.FeedQuery(company_id="c", date_to="2025-04-30").to_body()
    assert body == {"companyId": "c", "dateTo": "2025-04-30"}


def test_a_stray_comma_in_company_ids_is_not_a_company(client, mocker):
    assert _cycle(client, {"companyId": "company-a, ,"}).companies() == ["company-a"]
    set_last_run, emitted = _run_fetch_incidents(client, mocker, {"companyId": "company-a,"})
    assert set(set_last_run.call_args.args[0][ASM.LastRunKey.FEEDS]) == {"company-a"}
    assert len(emitted.call_args.args[0]) == 2


def test_one_failing_target_is_not_every_target(client, mocker):
    """A quiet iteration with one broken collection must not report a total failure."""
    mocker.patch.object(ASM.demisto, "error")

    def generator(collection_name, request_params, sequpdate):
        if collection_name == ASM.Collection.ASSETS:
            raise ASM.DemistoException("assets are down")
        return _portions()

    set_last_run, emitted = _run_fetch_incidents(
        client,
        mocker,
        {"companyId": "company-id-1", "collections_to_fetch": ["issues/updated", "assets/updated"]},
        generator=generator,
    )
    assert emitted.call_args.args[0] == []
    set_last_run.assert_called_once()


def test_a_failed_fetcher_does_not_spend_the_shared_budget(client, mocker):
    budget = ASM.FetchBudget(3)
    mocker.patch.object(client, "create_collection_generator", return_value=_failing_after(ISSUES_RESPONSE))
    fetcher = _fetcher(ASM.IssueFetcher, client, budget=budget, settings=_settings(max_requests=3))
    with pytest.raises(RuntimeError):
        fetcher.fetch()
    assert budget.spent == 0

    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    _fetcher(ASM.IssueFetcher, client, budget=budget).fetch()
    assert budget.spent == 2


def test_a_record_seen_again_restarts_the_age_of_its_cache_entry(client, mocker):
    old_day = TODAY - 80
    last_run = {ASM.IssueParser.SEEN_CACHE_KEY: _seen("company-id-1", _fetched(ASM.IssueParser, _issue_record()), day=old_day)}
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_RESPONSE))
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, last_run=last_run).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-2"]
    assert next_run[ASM.IssueParser.SEEN_CACHE_KEY]["company-id-1"]["issue-id-1"].endswith(f":{TODAY}")


def test_a_record_dated_ahead_of_the_clock_does_not_push_the_watermark_into_the_future(client, mocker):
    page = {
        "count": "1 of 1",
        "items": [{"id": "issue-x", "status": "Detected", "lastSeen": "2030-01-01T00:00:00+00:00"}],
        "seqUpdate": 9,
    }
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    next_run, _ = _fetcher(ASM.IssueFetcher, client, settings=_settings(max_requests=3)).fetch()
    assert _feed_state(next_run)["watermark"] == ASM.FeedDate.format(datetime.fromtimestamp(NOW, tz=UTC))


@pytest.mark.parametrize("second_cursor", ["CURSOR-1", None, ""])
def test_a_page_without_a_new_cursor_abandons_the_walk_and_promotes_nothing(client, mocker, second_cursor):
    """The records behind such a page in the window were never read."""
    logged = mocker.patch.object(ASM.demisto, "error")
    stuck = dict(ISSUES_RESPONSE, seqUpdate=second_cursor)
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(stuck))
    last_run = _pending_walk("2025-03-01T00:00:00Z", "CURSOR-1")
    last_run[ASM.LastRunKey.FEEDS]["company-id-1"][ASM.Collection.ISSUES]["watermark"] = "2025-03-10T00:00:00Z"
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, last_run=last_run).fetch()

    state = _feed_state(next_run)
    assert state["walk"] is None
    assert state["watermark"] == "2025-03-10T00:00:00Z"
    assert "last_full_walk" not in state
    # The records that were read still reach XSOAR; deduplication absorbs the re-read.
    assert len(incidents) == 2
    assert "without a new cursor" in str(logged.call_args)


def test_targets_are_taken_in_rotation_when_the_budget_cuts_an_iteration(client, mocker):
    """The first company must not starve the last one under a saturated budget."""
    calls: list[str] = []

    def generator(collection_name, request_params, sequpdate):
        calls.append(request_params.company_id)
        return _portions(ISSUES_RESPONSE)

    params = {"companyId": "company-a,company-b,company-c", "max_incidents_per_fetch": "1", "rate_limit_delay": "0"}
    mocker.patch.object(client, "create_collection_generator", side_effect=generator)
    mocker.patch.object(ASM.demisto, "incidents")
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    _run_fetch_cycle(client, params)
    first = set_last_run.call_args.args[0]
    assert calls == ["company-a"]
    assert first[ASM.LastRunKey.TARGET_OFFSET] == 1

    mocker.patch.object(ASM.demisto, "getLastRun", return_value=first)
    _run_fetch_cycle(client, params)
    assert calls == ["company-a", "company-b"]
    assert set_last_run.call_args.args[0][ASM.LastRunKey.TARGET_OFFSET] == 2


def _monotonic(mocker, *readings):
    """A monotonic clock that reads `readings` in turn and then stays at the last one."""
    remaining = list(readings)
    return mocker.patch.object(
        ASM.time, "monotonic", side_effect=lambda: remaining.pop(0) if len(remaining) > 1 else remaining[0]
    )


def test_no_target_is_started_after_the_time_allowance(client, mocker):
    # The clock reads 0 when the fetch starts and before the first target, and past the allowance before the second.
    _monotonic(mocker, 0.0, 0.0, ASM.FetchCycle.TIME_ALLOWANCE_SECONDS + 1.0)
    set_last_run, emitted = _run_fetch_incidents(client, mocker, {"companyId": "company-a,company-b"})
    assert len(emitted.call_args.args[0]) == 2
    assert set_last_run.call_args.args[0][ASM.LastRunKey.TARGET_OFFSET] == 1


def test_a_walk_stops_between_pages_once_the_time_allowance_is_spent(client, mocker):
    """The allowance is checked after a page, so the first page is read although the allowance is already spent."""
    _monotonic(mocker, ASM.FetchCycle.TIME_ALLOWANCE_SECONDS + 1.0)
    second_page = dict(ISSUES_RESPONSE, seqUpdate="SECOND")
    generator = _portions(ISSUES_RESPONSE, second_page)
    mocker.patch.object(client, "create_collection_generator", return_value=generator)
    fetcher = _fetcher(
        ASM.IssueFetcher, client, settings=_settings(max_requests=6), deadline=ASM.FetchCycle.TIME_ALLOWANCE_SECONDS
    )
    next_run, incidents = fetcher.fetch()
    assert len(incidents) == 2
    assert _feed_state(next_run)["walk"]["cursor"] == ISSUES_RESPONSE["seqUpdate"]
    assert next(generator).raw_dict == second_page


def test_targets_are_paced_even_when_each_reads_a_single_page(client, mocker):
    sleep = mocker.patch.object(ASM.time, "sleep")
    _run_fetch_incidents(
        client, mocker, {"companyId": "company-a,company-b,company-c", "rate_limit_delay": "1", "max_fetch": "1"}
    )
    assert sleep.call_args_list == [mocker.call(1.0), mocker.call(1.0)]


def test_the_fetch_logs_the_companies_it_discovered_and_where_the_budget_cut_it(client, mocker):
    debug = mocker.patch.object(ASM.demisto, "debug")
    mocker.patch.object(client, "list_companies", return_value=[{"id": "company-a"}, {"id": "company-b"}])
    _run_fetch_incidents(client, mocker, {"fetch_all_companies": "true", "max_incidents_per_fetch": "1"})
    logged = [call.args[0] for call in debug.call_args_list]
    assert "[GIBASM][fetch-incidents] discovered companies: ['company-a', 'company-b']" in logged
    assert "[GIBASM][fetch-incidents] incident budget reached before company-b/issues/updated; it goes first next time" in logged


def test_an_unusable_template_is_logged_once_per_record(mocker):
    debug = mocker.patch.object(ASM.demisto, "debug")
    assert ASM.NameTemplate("{asset").render({"asset": "x"}, fallback="fallback") == "fallback"
    assert debug.call_count == 1
    assert debug.call_args.args[0].startswith("[GIBASM] incident name template '{asset' is invalid: ")
    assert ASM.PortalLink(template="{base.host}").link(ASM.IssueParser.PORTAL, "issue-1", "company-1") == ""
    assert debug.call_args.args[0].startswith("[GIBASM] portal link template '{base.host}' is invalid: ")


def test_a_company_discovery_counts_as_the_first_request(client, mocker):
    sleep = mocker.patch.object(ASM.time, "sleep")
    mocker.patch.object(client, "list_companies", return_value=[{"id": "company-a"}])
    _run_fetch_incidents(client, mocker, {"fetch_all_companies": "true", "rate_limit_delay": "1"})
    assert sleep.call_args_list == [mocker.call(1.0)]


def test_a_cleared_portal_template_stays_empty_and_an_absent_one_takes_the_default():
    assert ASM.ParseOptions.from_params({"portal_link_template": ""}, BASE_URL).portal.template == ""
    assert ASM.ParseOptions.from_params({}, BASE_URL).portal.template == ASM.PortalLink.DEFAULT_TEMPLATE


def test_a_cursor_cannot_be_shared_between_companies(issue_commands, mocker):
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    with pytest.raises(ASM.DemistoException, match="single `company_id`"):
        issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-a,company-b", "seq_update": "1712"}))


def test_list_commands_refuse_an_unreadable_date(issue_commands, mocker):
    page = mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_RESPONSE)
    with pytest.raises(ASM.DemistoException, match="date_to"):
        issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-id-1", "date_to": "30-04-2025"}))
    page.assert_not_called()


def test_a_bulk_entry_with_null_flags_is_created_with_them_off(provisioning_commands, mocker):
    create = mocker.patch.object(provisioning_commands.client, "create_companies_bulk", return_value={"status": "Ok"})
    spec = {"client_id": "c1", "root": "example.com", "name": "Example", "active_scan": None, "sub_as_root": None}
    provisioning_commands.create_companies_bulk(
        ASM.CommandArgs({"companies": json.dumps([spec]), "acknowledge_license_impact": "true"})
    )
    body = create.call_args.args[0]["companies"][0]
    assert body["activeScan"] is False
    assert body["subAsRoot"] is False


def test_bulk_evidence_keyed_by_issue_id_is_read_too(issue_commands, mocker):
    keyed = {
        "count": 1,
        "items": {"issue-id-9": {"category": "SSL/TLS Security", "testName": "Invalid certificate", "items": [{"name": "x"}]}},
    }
    mocker.patch.object(issue_commands.client.poller, "get_issues_evidence_bulk", return_value=keyed)
    result = issue_commands.get_issue_evidence_bulk(ASM.CommandArgs({"issue_ids": "issue-id-9"}))
    assert result.outputs[0]["issue_id"] == "issue-id-9"
    assert result.outputs[0]["count"] == 1


def test_dashboard_scores_accept_nulls_in_the_payload(report_commands, mocker):
    from ciaops import ASMDashboardScores

    payload = {
        "overallScore": {"previous": None, "current": 6.4, "change": None},
        "categoriesScores": {
            "charts": [{"name": "SSL/TLS Security", "lastScore": None}, {"name": "Vulnerabilities", "lastScore": 8.0}]
        },
    }
    mocker.patch.object(report_commands.client, "get_dashboard_scores", return_value=ASMDashboardScores(raw_response=payload))
    result = report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-id-1"}))
    # No change figure, no trend: the SDK reads a missing change as 0.0 and calls it stable, and fails on a null one.
    assert result.outputs["score_trend"] is None
    assert result.outputs["current_score"] == 6.4
    assert result.outputs["lowest_scoring_category"] == "Vulnerabilities"


@pytest.mark.parametrize(
    "overall,charts,lowest",
    [
        (
            {"current": 6.4, "change": 0.4},
            [{"name": "SSL/TLS Security", "lastScore": 2.0}, {"name": "Vulnerabilities", "lastScore": 8.0}],
            "SSL/TLS Security",
        ),
        (
            {"current": 6.4, "change": None},
            [{"name": "SSL/TLS Security", "lastScore": 2.0}, {"name": "Vulnerabilities", "lastScore": 8.0}],
            "SSL/TLS Security",
        ),
        (
            {"current": 6.4, "change": 0.4},
            [{"name": "SSL/TLS Security", "lastScore": None}, {"name": "Vulnerabilities", "lastScore": 8.0}],
            "Vulnerabilities",
        ),
        (
            {"current": 6.4, "change": 0.4},
            [{"name": "SSL/TLS Security"}, {"lastScore": 1.0}, {"name": "Vulnerabilities", "lastScore": True}],
            None,
        ),
        ({"current": 6.4, "change": 0.4}, [{"lastScore": 1.0}, {"name": "Vulnerabilities", "lastScore": 8.0}], "Vulnerabilities"),
        ({"current": 6.4, "change": 0.4}, [None, {"name": "Vulnerabilities", "lastScore": 8.0}], "Vulnerabilities"),
        ({"current": 6.4, "change": 0.4}, None, None),
    ],
    ids=["scored", "null-change", "null-score", "nothing-ranked", "unnamed-lowest", "null-chart", "null-charts"],
)
def test_the_lowest_scoring_category_is_the_named_category_with_the_lowest_score(
    report_commands, mocker, overall, charts, lowest
):
    """A category without a name or a numeric score is not ranked; a null change elsewhere in the payload changes nothing."""
    from ciaops import ASMDashboardScores

    payload = {"overallScore": overall, "categoriesScores": {"charts": charts}}
    mocker.patch.object(report_commands.client, "get_dashboard_scores", return_value=ASMDashboardScores(raw_response=payload))
    result = report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert result.outputs["lowest_scoring_category"] == lowest


def test_the_paging_entry_says_what_the_page_held(issue_commands, mocker):
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_FLAT_RESPONSE)
    _, paging = issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert paging.readable_output == "issues/updated for company company-id-1: 3 of 3 record(s) on this page."


def test_sdk_warnings_reach_the_integration_log(client, mocker):
    info = mocker.patch.object(ASM.demisto, "info")
    error = mocker.patch.object(ASM.demisto, "error")
    forwarders = [handler for handler in logging.getLogger("ciaops").handlers if isinstance(handler, ASM.SdkLogForwarder)]
    assert len(forwarders) == 1, "one forwarder however many clients were built"
    forwarders[0].emit(
        logging.LogRecord("ciaops.generators.asm", logging.WARNING, __file__, 1, "page %s yielded no records", (3,), None)
    )
    forwarders[0].emit(logging.LogRecord("ciaops.pollers.base", logging.ERROR, __file__, 1, "request failed", (), None))
    assert info.call_args.args[0] == "[GIBASM][sdk] page 3 yielded no records"
    assert error.call_args.args[0] == "[GIBASM][sdk] request failed"


def test_a_feed_page_the_sdk_cannot_decode_reaches_the_integration_log_without_its_body(client, mocker, caplog):
    """The SDK logs a preview of an answer it could not decode; a cut-off feed page carries credential rows."""
    error = mocker.patch.object(ASM.demisto, "error")
    cut_off = b'{"count": "1 of 1", "items": [{"id": "issue-id-1", "leaks": [{"domain": "service.example", "login": "user1@ex'
    _answering(mocker, client, 200, cut_off)
    with pytest.raises(ASM.ApiError):
        client.list_collection_page("issues/updated", {"count": 1})
    [forwarded] = [call.args[0] for call in error.call_args_list]
    assert forwarded.startswith("[GIBASM][sdk] JSON decode error for ")
    assert "status=200" in forwarded
    assert "login" not in forwarded
    assert "user1@ex" not in forwarded
    # The SDK's own record keeps the preview; only what the integration log receives leaves it out.
    assert "body_preview=" in caplog.records[-1].getMessage()
    caplog.clear()


def _arguments_a_command_refuses_to_run_without(router, command):
    """Run the command with no arguments, then with each argument it names as missing, and collect the names."""
    given, named = {}, []
    for _ in range(5):
        try:
            router.route(command, dict(given))
        except ASM.ConfigurationError as exc:
            found = re.match(r"^(?:Missing required argument\(s\): |A company needs )(.+)\.$", str(exc))
            if found is None:
                break
            missing = [name.strip() for name in found.group(1).split(",")]
            named += missing
            given.update({name: "x" for name in missing})
        except Exception:  # noqa: BLE001 - any other failure ends the probe
            break
        else:
            break
    return named


@pytest.mark.parametrize("command", sorted(YML_COMMANDS))
def test_an_argument_a_command_cannot_run_without_is_required_in_the_yaml(client, mocker, command):
    mocker.patch.object(client, "poller")
    router = ASM.CommandRouter(client, DEFAULT_OPTIONS, UNPACED)
    for argument in _arguments_a_command_refuses_to_run_without(router, command):
        assert _yaml_argument(command, argument).get("required") is True, argument


@pytest.mark.parametrize(
    "command,arguments,missing",
    [
        ("gibasm-list-issues", {}, "company_id"),
        ("gibasm-list-assets", {}, "company_id"),
        ("gibasm-list-leaks", {}, "company_id"),
        ("gibasm-get-issue", {"company_id": "company-id-1"}, "issue_id"),
        ("gibasm-get-issue", {"issue_id": "issue-id-1"}, "company_id"),
        ("gibasm-extract-issue-iocs", {"company_id": "company-id-1"}, "issue_id"),
        ("gibasm-extract-issue-iocs", {"issue_id": "issue-id-1"}, "company_id"),
        ("gibasm-add-assets", {}, "company_id"),
        ("gibasm-remove-assets", {}, "company_id"),
        ("gibasm-create-company", {"root": "example.com", "name": "A", "acknowledge_license_impact": "true"}, "client_id"),
        ("gibasm-create-company", {"client_id": "c1", "name": "A", "acknowledge_license_impact": "true"}, "root"),
        ("gibasm-create-company", {"client_id": "c1", "root": "example.com", "acknowledge_license_impact": "true"}, "name"),
    ],
)
def test_an_argument_a_helper_requires_is_required_in_the_yaml(client, options, mocker, command, arguments, missing):
    send = mocker.patch.object(client.poller, "send_request")
    with pytest.raises(ASM.ConfigurationError, match=missing):
        ASM.CommandRouter(client, options, UNPACED).route(command, arguments)
    send.assert_not_called()
    assert _yaml_argument(command, missing).get("required") is True


@pytest.mark.parametrize("command", sorted(ASM.ProvisioningCommands(None, DEFAULT_OPTIONS, UNPACED).routes()))
def test_a_command_that_changes_what_the_license_counts_requires_the_acknowledgment(command):
    assert _yaml_argument(command, "acknowledge_license_impact").get("required") is True


CLOSE_EVERYTHING = ASM.IncidentPolicy(
    close_issue_statuses=ASM.IncidentPolicy.CLOSABLE_ISSUE_STATUSES.members,
    close_asset_statuses=ASM.IncidentPolicy.CLOSABLE_ASSET_STATUSES.members,
)


@pytest.mark.parametrize(
    "collection,status,expected",
    [
        (ASM.Collection.ISSUES, "Solved", "Resolved"),
        (ASM.Collection.ISSUES, "Manually solved", "Resolved"),
        (ASM.Collection.ISSUES, "False positive", "False Positive"),
        (ASM.Collection.ISSUES, "Ignored", "Other"),
        (ASM.Collection.ISSUES, "Detected", ""),
        (ASM.Collection.ISSUES, "Under review", ""),
        (ASM.Collection.ISSUES, None, ""),
        (ASM.Collection.LEAKS, "Solved", "Resolved"),
        (ASM.Collection.ASSETS, "confirmed", "Resolved"),
        (ASM.Collection.ASSETS, "false", "False Positive"),
        (ASM.Collection.ASSETS, "new", ""),
        # An asset status is not an issue status, and the other way round.
        (ASM.Collection.ASSETS, "solved", ""),
        (ASM.Collection.ISSUES, "confirmed", ""),
    ],
)
def test_the_close_reason_follows_the_status_and_the_kind_of_record(collection, status, expected):
    assert CLOSE_EVERYTHING.close_reason(collection, status) == expected


def test_a_status_the_instance_did_not_select_closes_nothing():
    policy = ASM.IncidentPolicy(close_issue_statuses=frozenset({"solved"}))
    assert policy.close_reason(ASM.Collection.ISSUES, "Solved") == "Resolved"
    assert policy.close_reason(ASM.Collection.ISSUES, "Ignored") == ""
    assert policy.close_reason(ASM.Collection.ASSETS, "confirmed") == ""
    assert ASM.IncidentPolicy().close_reason(ASM.Collection.ISSUES, "Solved") == ""


def test_every_fetched_record_carries_the_policy(client, mocker):
    """The pre-processing script reads no instance parameter; the policy reaches it on the record, through the mapper."""
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    policy = ASM.IncidentPolicy(close_issue_statuses=frozenset({"solved"}), skip_unchanged_updates=False)
    _, incidents = _fetcher(ASM.IssueFetcher, client, settings=_settings(policy=policy)).fetch()
    records = [json.loads(incident["rawJSON"]) for incident in incidents]
    assert [(record["status"], record["close_reason"]) for record in records] == [
        ("Detected", ""),
        ("Detected", ""),
        ("Solved", "Resolved"),
    ]
    assert {record["skip_unchanged_updates"] for record in records} == {False}


def test_a_command_output_carries_no_policy(issue_commands, mocker):
    """The policy is the fetch's message to the pre-processing rule, not a property of a record."""
    mocker.patch.object(issue_commands.client, "list_collection_page", return_value=ISSUES_FLAT_RESPONSE)
    main, _ = issue_commands.list_issues(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert all("close_reason" not in item and "skip_unchanged_updates" not in item for item in main.outputs)


def test_selecting_a_status_re_emits_the_records_already_in_it(client, mocker):
    """An issue solved before the setting was turned on must still close its open incident."""
    before = ASM.IncidentPolicy()
    cache = _seen("company-id-1", *(_fetched(ASM.IssueParser, record, before) for record in ISSUES_FLAT_RESPONSE["items"]))
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    policy = ASM.IncidentPolicy(close_issue_statuses=frozenset({"solved"}))
    _, incidents = _fetcher(
        ASM.IssueFetcher, client, last_run={ASM.IssueParser.SEEN_CACHE_KEY: cache}, settings=_settings(policy=policy)
    ).fetch()
    # Only the solved record comes back; the two detected ones stay suppressed.
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-2"]
    assert json.loads(incidents[0]["rawJSON"])["close_reason"] == "Resolved"


def test_changing_how_duplicates_are_written_re_emits_nothing(client, mocker):
    """The setting is the same on every record; hashing it would re-emit the whole estate at once."""
    cache = _seen("company-id-1", *(_fetched(ASM.IssueParser, record) for record in ISSUES_FLAT_RESPONSE["items"]))
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    policy = ASM.IncidentPolicy(skip_unchanged_updates=False)
    _, incidents = _fetcher(
        ASM.IssueFetcher, client, last_run={ASM.IssueParser.SEEN_CACHE_KEY: cache}, settings=_settings(policy=policy)
    ).fetch()
    assert incidents == []


@pytest.mark.parametrize(
    "options",
    [
        _options(name_templates={ASM.Collection.ISSUES: "{severity_label}: {asset}"}),
        ASM.ParseOptions(portal=ASM.PortalLink(base_url="https://portal.example.com")),
    ],
    ids=["name-template", "portal-url"],
)
def test_a_setting_that_changes_only_what_is_derived_re_emits_nothing(client, mocker, options):
    """The name and the portal link follow from hashed fields; a new template or portal would re-emit every record at once."""
    cache = _seen("company-id-1", *(_fetched(ASM.IssueParser, record) for record in ISSUES_FLAT_RESPONSE["items"]))
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    _, incidents = _fetcher(ASM.IssueFetcher, client, last_run={ASM.IssueParser.SEEN_CACHE_KEY: cache}, options=options).fetch()
    assert incidents == []


@pytest.mark.parametrize(
    "fetcher_cls,record,seen_again",
    [
        (
            ASM.IssueFetcher,
            _issue_record(),
            {
                "lastSeen": "2025-04-17T09:00:00+00:00",
                "body": {**_issue_record()["body"], "lastSeen": "2025-04-17T09:00:00+00:00"},
            },
        ),
        (ASM.AssetFetcher, _flat_asset_record("ip"), {"lastScan": "2025-04-17T09:00:00+00:00"}),
        (
            ASM.AssetFetcher,
            {key: value for key, value in _flat_asset_record("typosq").items() if key != "detectionDate"},
            {"lastSeen": "2025-04-17T09:00:00+00:00"},
        ),
        (ASM.LeakFetcher, _leak_record(), {"alertLifetime": 999}),
    ],
    ids=["issue-scanner-last-seen", "asset-last-scan", "asset-without-detection-date", "leak-alert-lifetime"],
)
def test_a_record_only_seen_again_by_a_later_scan_is_not_emitted_again(client, mocker, fetcher_cls, record, seen_again):
    """Recency moves on every scan; hashing it would re-emit the whole estate at every full re-walk."""
    cache = _seen("company-id-1", _fetched(fetcher_cls.parser, record))
    page = {"count": "1 of 1", "items": [dict(record, **seen_again)], "seqUpdate": 7}
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    _, incidents = _fetcher(
        fetcher_cls, client, last_run={fetcher_cls.parser.SEEN_CACHE_KEY: cache}, settings=_settings(max_requests=3)
    ).fetch()
    assert incidents == []


def test_changing_the_severity_mapping_re_emits_the_records_whose_severity_it_moves(client, mocker):
    cache = _seen("company-id-1", *(_fetched(ASM.IssueParser, record) for record in ISSUES_FLAT_RESPONSE["items"]))
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    options = _options(severity_map=ASM.SeverityMap.parse("medium=low"))
    _, incidents = _fetcher(ASM.IssueFetcher, client, last_run={ASM.IssueParser.SEEN_CACHE_KEY: cache}, options=options).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-1", "issue-id-3"]


def test_a_credential_row_that_changed_re_emits_its_record(client, mocker):
    """A row can change while the accounts and hosts it names stay the same: a new masked password for the same login."""
    record = _leak_issue_record()
    cache = _seen("company-id-1", _fetched(ASM.IssueParser, record))
    changed = json.loads(json.dumps(record))
    changed["body"]["leaks"][0]["password"] = "z********9"
    mocker.patch.object(
        client, "create_collection_generator", return_value=_portions({"count": "1 of 1", "items": [changed], "seqUpdate": 7})
    )
    _, incidents = _fetcher(ASM.IssueFetcher, client, last_run={ASM.IssueParser.SEEN_CACHE_KEY: cache}).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-3"]


def test_the_policy_is_read_from_the_instance_parameters():
    policy = ASM.FetchSettings.from_params(
        {
            "close_on_issue_statuses": ["solved", "false positive"],
            "close_on_asset_statuses": "confirmed",
            "skip_unchanged_updates": "false",
        }
    ).policy
    assert policy.close_issue_statuses == {"solved", "false positive"}
    assert policy.close_asset_statuses == {"confirmed"}
    assert policy.skip_unchanged_updates is False
    # An instance that selected nothing closes nothing; the YAML default is what selects.
    empty = ASM.FetchSettings.from_params({"close_on_issue_statuses": [], "close_on_asset_statuses": ""}).policy
    assert not empty.close_issue_statuses
    assert not empty.close_asset_statuses
    assert empty.skip_unchanged_updates is True
    with pytest.raises(ASM.ConfigurationError, match="Unknown `Close the incident when the issue is` value"):
        ASM.FetchSettings.from_params({"close_on_issue_statuses": "detected"})


@pytest.mark.parametrize(
    "fetcher_cls,params,expected",
    [
        (
            ASM.IssueFetcher,
            {"issue_statuses": ["detected"], "close_on_issue_statuses": ["solved", "ignored"]},
            ["detected", "ignored", "solved"],
        ),
        (
            ASM.LeakFetcher,
            {"leak_statuses": ["detected"], "close_on_issue_statuses": ["false positive"]},
            ["detected", "false positive"],
        ),
        (
            ASM.AssetFetcher,
            {"asset_status": ["new"], "close_on_asset_statuses": ["confirmed", "false"]},
            ["confirmed", "false", "new"],
        ),
        # A status named by both is asked for once.
        (
            ASM.IssueFetcher,
            {"issue_statuses": ["detected", "solved"], "close_on_issue_statuses": ["solved"]},
            ["detected", "solved"],
        ),
        # Nothing closes an incident: the filter is sent as chosen.
        (ASM.IssueFetcher, {"issue_statuses": ["detected"]}, ["detected"]),
        (ASM.AssetFetcher, {"asset_status": ["new"]}, ["new"]),
        # No filter already selects every status.
        (ASM.IssueFetcher, {"close_on_issue_statuses": ["solved"]}, None),
        (ASM.LeakFetcher, {"close_on_issue_statuses": ["solved"]}, None),
        (ASM.AssetFetcher, {"close_on_asset_statuses": ["confirmed"]}, None),
    ],
)
def test_a_status_filter_also_asks_for_the_statuses_that_close_an_incident(client, fetcher_cls, params, expected):
    """A record that moved into a status the filter leaves out is never served again, and its incident would stay open."""
    settings = ASM.FetchSettings.from_params({"rate_limit_delay": "0", **params})
    request = _fetcher(fetcher_cls, client, settings=settings).build_request_params("2026-01-01", None)
    assert request.status == expected


def test_the_asset_status_filter_of_the_issue_feed_is_sent_as_chosen(client):
    """On the issue feed it selects by the asset an issue sits on, which closes nothing."""
    settings = ASM.FetchSettings.from_params(
        {"rate_limit_delay": "0", "issue_asset_status": ["new"], "close_on_asset_statuses": ["confirmed", "false"]}
    )
    request = _fetcher(ASM.IssueFetcher, client, settings=settings).build_request_params("2026-01-01", None)
    assert request.asset_status == ["new"]


def test_the_two_asset_status_filters_are_set_apart(client):
    settings = ASM.FetchSettings.from_params(
        {"rate_limit_delay": "0", "asset_status": ["new"], "issue_asset_status": ["confirmed"]}
    )
    assert _fetcher(ASM.IssueFetcher, client, settings=settings).build_request_params("2026-01-01", None).asset_status == [
        "confirmed"
    ]
    assert _fetcher(ASM.AssetFetcher, client, settings=settings).build_request_params("2026-01-01", None).status == ["new"]


# Every issue filter: the parameter, a typed value, the `ASMRequestParams` field and the value sent, and whether the full
# re-walk leaves it off (`IssueVolatileFilters`). The switches stay on: the record carries no flag to judge it by.
ISSUE_FETCH_FILTERS = [
    ("issue_statuses", "detected", "status", ["detected"], False),
    ("issue_severities", "crit,high", "severity", ["crit", "high"], True),
    ("issue_categories", "Vulnerabilities, ssl/tls security", "category", ["Vulnerabilities", "SSL/TLS Security"], False),
    ("issue_test_names", "CVE vulnerability", "test_name", ["CVE vulnerability"], False),
    ("issue_filter_string", " 203.0.113.10 ", "filter_string", "203.0.113.10", False),
    ("asset_discovered", "auto,manual", "asset_discovered", ["auto", "manual"], True),
    ("issue_asset_status", "new", "asset_status", ["new"], True),
    ("only_manual_review", "true", "manual_review", True, False),
    ("only_active_scan", "true", "active_scan", True, False),
    ("only_manual_severity", "true", "manual_severity", True, False),
    ("only_cloud_issue", "true", "cloud_issue", True, False),
    ("only_exceeded_asset", "true", "exceeded_asset", True, False),
]
ISSUE_REQUEST_FILTERS = frozenset(field for _, _, field, _, _ in ISSUE_FETCH_FILTERS)
# The asset filters, the same way; `type` carries the six inventory types when the instance names none.
ASSET_FETCH_FILTERS = [
    ("asset_status", "new", "status", ["new"], False),
    ("asset_types", "domain,typosq", "type", ["domain", "typosq"], False),
    ("asset_discover", "auto", "discover", ["auto"], True),
    ("asset_has_issues", "crit,high", "has_issues", ["crit", "high"], True),
]
ASSET_REQUEST_FILTERS = frozenset(field for _, _, field, _, _ in ASSET_FETCH_FILTERS)
FULL_REWALK_DUE = NOW - 25 * SECONDS_IN_AN_HOUR


def _request_of(client, mocker, fetcher_cls, params, last_full_walk):
    """The request the walk of company-id-1 sends under the instance `params`, its last full walk ended at `last_full_walk`."""
    collection = fetcher_cls.parser.COLLECTION
    page = ASSETS_FLAT_RESPONSE if collection == ASM.Collection.ASSETS else ISSUES_FLAT_RESPONSE
    generator = mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    state = {"watermark": "2025-04-16T04:13:30Z", "floor": "2025-01-01T00:00:00Z", "last_full_walk": last_full_walk}
    settings = ASM.FetchSettings.from_params({"rate_limit_delay": "0", **params})
    last_run = {ASM.LastRunKey.FEEDS: {"company-id-1": {collection: state}}}
    _fetcher(fetcher_cls, client, last_run=last_run, settings=settings).fetch()
    return generator.call_args.kwargs["request_params"]


@pytest.mark.parametrize("param,typed,field,sent,volatile", ISSUE_FETCH_FILTERS, ids=[row[0] for row in ISSUE_FETCH_FILTERS])
def test_every_issue_filter_reaches_the_request_of_an_incremental_walk_and_no_other_does(
    client, mocker, param, typed, field, sent, volatile
):
    """A dropped category opens a leak incident and an issue incident for every credential leak; a dropped switch
    fetches every issue and stamps it with the switch's flag."""
    request = _request_of(client, mocker, ASM.IssueFetcher, {param: typed}, NOW)
    assert getattr(request, field) == sent
    assert {other: getattr(request, other) for other in ISSUE_REQUEST_FILTERS - {field}} == dict.fromkeys(
        ISSUE_REQUEST_FILTERS - {field}
    )


@pytest.mark.parametrize("param,typed,field,sent,volatile", ISSUE_FETCH_FILTERS, ids=[row[0] for row in ISSUE_FETCH_FILTERS])
def test_the_full_rewalk_of_issues_asks_without_the_filters_on_values_that_change_and_with_the_rest(
    client, mocker, param, typed, field, sent, volatile
):
    """The record carries its severity and its asset's status and source; the stable filters, the switches and the free
    text, which the record cannot settle, and the status filter stay on the request."""
    request = _request_of(client, mocker, ASM.IssueFetcher, {param: typed}, FULL_REWALK_DUE)
    assert request.date_from == "2025-01-01T00:00:00Z"
    assert getattr(request, field) == (None if volatile else sent)


@pytest.mark.parametrize("param,typed,field,sent,volatile", ASSET_FETCH_FILTERS, ids=[row[0] for row in ASSET_FETCH_FILTERS])
def test_the_full_rewalk_of_assets_asks_without_the_health_and_the_discovery_source_and_with_the_rest(
    client, mocker, param, typed, field, sent, volatile
):
    """ASM rolls an asset's findings up into its health and relabels an asset a company list adds; the asset type and the
    status filter stay on the request, and an incremental walk asks with every filter."""
    incremental = _request_of(client, mocker, ASM.AssetFetcher, {param: typed}, NOW)
    assert getattr(incremental, field) == sent
    rewalk = _request_of(client, mocker, ASM.AssetFetcher, {param: typed}, FULL_REWALK_DUE)
    assert rewalk.date_from == "2025-01-01T00:00:00Z"
    assert getattr(rewalk, field) == (None if volatile else sent)


@pytest.mark.parametrize(
    "fetcher_cls,params",
    [
        (ASM.IssueFetcher, {"issue_severities": "crit,high", "only_manual_review": "true", "skip_updated_incidents": "false"}),
        (ASM.AssetFetcher, {"asset_has_issues": "crit,high", "asset_discover": "auto", "dedup_lookback_days": "0"}),
    ],
    ids=["issues", "assets"],
)
def test_without_deduplication_the_full_rewalk_keeps_every_filter_on_its_request(client, mocker, fetcher_cls, params):
    """Without the cache nothing tells which records the instance took in, so a record outside the filters is skipped,
    and ASM is asked not to serve it."""
    request = _request_of(client, mocker, fetcher_cls, params, FULL_REWALK_DUE)
    if fetcher_cls is ASM.IssueFetcher:
        assert (request.severity, request.manual_review) == (["crit", "high"], True)
    else:
        assert (request.has_issues, request.discover) == (["crit", "high"], ["auto"])


def _issue(record_id, severity="High severity", status="Detected", **body):
    """A network issue as the feed serves it, with the given ID, severity label, status and body keys."""
    record = json.loads(json.dumps(ISSUES_FLAT_RESPONSE["items"][0]))
    record.update(id=record_id, status=status)
    record["body"].update(status=severity, **body)
    return record


def _asset(record_id, health="High severity", status="new", **keys):
    """An address asset as the feed serves it, with the given ID, health, status and keys."""
    return {**json.loads(json.dumps(_flat_asset_record("ip"))), "id": record_id, "hasIssues": health, "status": status, **keys}


def _fetched_by_a_full_rewalk(client, mocker, first, rewalk, params, collection=ASM.Collection.ISSUES):
    """Fetch `first`, then re-walk `rewalk`: the re-walk's records, `lastRun` and request, and the first `lastRun`."""
    _, last_run = _fetch_from(client, mocker, {}, first, params)
    before = json.loads(json.dumps(last_run))
    last_run[ASM.LastRunKey.FEEDS]["company-id-1"][collection]["last_full_walk"] = FULL_REWALK_DUE
    page = {"count": f"{len(rewalk)} of {len(rewalk)}", "items": rewalk, "seqUpdate": 7}
    generator = mocker.patch.object(client, "create_collection_generator", side_effect=lambda **_: _portions(page))
    mocker.patch.object(ASM.demisto, "getLastRun", return_value=last_run)
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    _run_fetch_cycle(client, {"companyId": "company-id-1", "rate_limit_delay": "0", "max_fetch": "3", **params})
    return _emitted_records(emitted), set_last_run.call_args.args[0], generator.call_args.kwargs["request_params"], before


SEVERITY_FILTERED = {"issue_severities": "crit,high", "close_on_issue_statuses": "solved"}


def test_a_full_rewalk_emits_an_issue_that_left_the_severity_filter_and_skips_a_new_one_outside_it(client, mocker):
    """ASM lowers a CVE issue's severity a few days after it is found; the issue then leaves a `crit, high` filter. A
    new issue outside the filter is not cached, so it opens an incident once it enters the filter."""
    first = [_issue("issue-left"), _issue("issue-kept")]
    rewalk = [
        _issue("issue-left", "Medium severity", status="Solved"),
        _issue("issue-kept"),
        _issue("issue-new-medium", "Medium severity"),
        _issue("issue-new-critical", "Critical severity"),
    ]
    records, stored, request, before = _fetched_by_a_full_rewalk(client, mocker, first, rewalk, SEVERITY_FILTERED)
    assert (request.severity, request.status) == (None, None)
    assert [(record["id"], record["close_reason"], record["outside_filters"]) for record in records] == [
        ("issue-left", "Resolved", True),
        ("issue-new-critical", "", False),
    ]
    assert set(stored[SEEN_ISSUES]["company-id-1"]) == {"issue-left", "issue-kept", "issue-new-critical"}


def test_a_widened_rewalk_leaves_the_watermark_where_the_walks_that_keep_the_filters_left_it(client, mocker):
    """A widened re-walk judges records by what they carry, not by what the server's filters select; the next walk asks
    with the filters from where the regular walks left off and reads again what the re-walk passed over."""
    first = [dict(_issue("issue-kept"), lastSeen="2025-04-16T04:13:30+00:00")]
    rewalk = [dict(_issue("issue-new-medium", "Medium severity"), lastSeen="2025-04-17T11:00:00+00:00"), *first]
    records, stored, request, before = _fetched_by_a_full_rewalk(client, mocker, first, rewalk, SEVERITY_FILTERED)
    assert (request.severity, records) == (None, [])
    state = _feed_state(stored)
    assert (state["walk"], state["watermark"], state["last_full_walk"]) == (None, _feed_state(before)["watermark"], NOW)
    assert set(stored[SEEN_ISSUES]["company-id-1"]) == {"issue-kept"}


ALL_SWITCHES = {
    "only_manual_review": "true",
    "only_active_scan": "true",
    "only_manual_severity": "true",
    "only_cloud_issue": "true",
    "only_exceeded_asset": "true",
}


def test_a_widened_rewalk_keeps_every_issue_switch_on_its_request(client, mocker):
    """The record carries no switch flag, so a record whose flag cleared is not served again and its incident keeps its
    last state; the re-walk leaves off the severity only."""
    request = _request_of(client, mocker, ASM.IssueFetcher, {**SEVERITY_FILTERED, **ALL_SWITCHES}, FULL_REWALK_DUE)
    assert request.severity is None
    assert (request.manual_review, request.active_scan, request.manual_severity, request.cloud_issue, request.exceeded_asset) == (
        True,
        True,
        True,
        True,
        True,
    )


@pytest.mark.parametrize(
    "params,request_filters,widened,watermark",
    [
        ({"issue_severities": "crit,high"}, {"severity": ["crit", "high"]}, True, "2025-04-16T04:13:30Z"),
        ({"issue_categories": "Network Security"}, {"category": ["Network Security"]}, False, "2025-04-17T11:00:00Z"),
    ],
    ids=["widened", "plain"],
)
def test_a_full_rewalk_over_two_fetches_reads_the_head_with_every_filter_and_promotes_the_watermark_only_when_plain(
    client, mocker, params, request_filters, widened, watermark
):
    """The first fetch reads one page of the re-walk; the next reads the head of the feed, then the re-walk's last page.
    A re-walk widens only when a filter on a value that changes is set."""
    newest = dict(_issue("issue-newest"), lastSeen="2025-04-17T11:00:00+00:00")
    on_the_head = dict(_issue("issue-on-the-head"), lastSeen="2025-04-17T11:30:00+00:00")
    # The head takes the records the server selected, one that spells no severity label included.
    del on_the_head["body"]["status"]
    older = dict(_issue("issue-older"), lastSeen="2025-04-10T00:00:00+00:00")
    reads = iter(
        [
            _portions({"count": "1 of 2", "items": [newest], "seqUpdate": 7}),
            _portions({"count": "1 of 1", "items": [on_the_head], "seqUpdate": 9}),
            _portions({"count": "2 of 2", "items": [older], "seqUpdate": 6}),
        ]
    )
    generator = mocker.patch.object(client, "create_collection_generator", side_effect=lambda **_: next(reads))

    def settings(max_fetch):
        return ASM.FetchSettings.from_params({"rate_limit_delay": "0", "max_fetch": max_fetch, **params})

    pending, _ = _fetcher(ASM.IssueFetcher, client, last_run=_settled_state(FULL_REWALK_DUE), settings=settings("1")).fetch()
    assert _feed_state(pending)["walk"]["widened"] is widened
    settled, incidents = _fetcher(ASM.IssueFetcher, client, last_run=pending, settings=settings("3")).fetch()

    walk, head, rest = (call.kwargs["request_params"] for call in generator.call_args_list)
    for name, chosen in request_filters.items():
        assert (getattr(walk, name), getattr(head, name), getattr(rest, name)) == (
            None if widened else chosen,
            chosen,
            getattr(walk, name),
        )
    assert (walk.date_from, head.date_from) == ("2025-01-01T00:00:00Z", "2025-04-17T11:00:01Z")
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-on-the-head", "issue-older"]
    state = _feed_state(settled)
    assert (state["walk"], state["watermark"], state["last_full_walk"]) == (None, watermark, NOW)


def test_a_full_rewalk_emits_an_asset_whose_health_left_the_filter_and_skips_a_new_clean_one(client, mocker):
    """With its last finding solved an asset reads `clean`, which takes it out of a `crit, high` health filter."""
    params = {**ASSET_FEED, "asset_has_issues": "crit,high", "close_on_asset_statuses": "confirmed"}
    first = [_asset("asset-left"), _asset("asset-kept")]
    rewalk = [_asset("asset-left", "clean", "confirmed"), _asset("asset-kept"), _asset("asset-new-clean", "clean")]
    records, stored, request, _ = _fetched_by_a_full_rewalk(client, mocker, first, rewalk, params, ASM.Collection.ASSETS)
    assert (request.has_issues, request.type) == (None, list(ASM.ApiVocabulary.INVENTORY_ASSET_TYPES))
    assert [(record["id"], record["close_reason"], record["outside_filters"]) for record in records] == [
        ("asset-left", "Resolved", True)
    ]
    assert set(stored[ASM.AssetParser.SEEN_CACHE_KEY]["company-id-1"]) == {"asset-left", "asset-kept"}


def test_a_full_rewalk_emits_an_asset_a_list_relabeled_manual_outside_a_discovery_filter(client, mocker):
    params = {**ASSET_FEED, "asset_discover": "auto"}
    first = [_asset("asset-relabeled", discoverBy="auto")]
    rewalk = [_asset("asset-relabeled", discoverBy="manual", status="confirmed"), _asset("asset-new", discoverBy="manual")]
    records, _, request, _ = _fetched_by_a_full_rewalk(client, mocker, first, rewalk, params, ASM.Collection.ASSETS)
    assert request.discover is None
    assert [(record["id"], record["discover_by"], record["outside_filters"]) for record in records] == [
        ("asset-relabeled", "manual", True)
    ]


def test_a_pending_widened_walk_skips_every_record_outside_the_filters_once_deduplication_is_off(client, mocker):
    """With deduplication off no cache counts, not even one an earlier fetch left in `lastRun`; the walk asks as it
    started, and only the filters decide."""
    walk = {"date_from": "2025-01-01T00:00:00Z", "full": True, "widened": True, "cursor": 7, "high": None, "pages": 1}
    state = {"walk": walk, "floor": "2025-01-01T00:00:00Z", "watermark": "2025-04-16T04:13:30Z"}
    left = _seen("company-id-1", _fetched(ASM.IssueParser, _issue("issue-medium")))
    last_run = {ASM.LastRunKey.FEEDS: {"company-id-1": {ASM.Collection.ISSUES: state}}, SEEN_ISSUES: left}
    page = {"count": "2 of 2", "items": [_issue("issue-medium", "Medium severity"), _issue("issue-high")], "seqUpdate": 8}
    generator = mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    settings = ASM.FetchSettings.from_params({"rate_limit_delay": "0", "skip_updated_incidents": "false", **SEVERITY_FILTERED})
    fetcher = _fetcher(ASM.IssueFetcher, client, last_run=last_run, settings=settings)
    _, incidents = fetcher.fetch()
    assert generator.call_args.kwargs["request_params"].severity is None
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-high"]
    assert fetcher.builder.skipped_filters == 1


def test_the_widened_walk_is_kept_with_the_walk_and_a_walk_kept_without_it_asks_with_every_filter(client, mocker):
    """A walk's cursor is a position among the records its request selects, so a pending walk asks as it started."""
    state = ASM.WalkState(date_from="2025-01-01T00:00:00Z", full=True, widened=True)
    assert ASM.WalkState.from_dict(state.as_dict()) == state
    assert ASM.WalkState.from_dict({"date_from": "2025-01-01T00:00:00Z", "full": True}).widened is False
    generator = mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    settings = ASM.FetchSettings.from_params({"rate_limit_delay": "0", **SEVERITY_FILTERED})
    _fetcher(
        ASM.IssueFetcher, client, last_run=_pending_walk("2025-01-01T00:00:00Z", "CURSOR-1", full=True), settings=settings
    ).fetch()
    assert generator.call_args.kwargs["request_params"].severity == ["crit", "high"]


@pytest.mark.parametrize(
    "platform,choice,widened",
    [
        ("xsoar", "Automatic", True),
        ("x2", "Update incidents", False),
        ("x2", "Automatic", False),
        ("unified_platform", "Automatic", False),
        ("xsoar", "One alert per record", False),
    ],
    ids=["xsoar", "xsiam-updating", "xsiam", "platform", "xsoar-one-alert-per-record"],
)
def test_the_full_rewalk_asks_without_the_filters_on_values_that_change_only_where_incidents_are_updated(
    client, mocker, platform, choice, widened
):
    """With one alert per record nothing updates or closes an alert from ASM, so a record that left a filter has nothing
    to reach, and asking without the filter would only cost requests."""
    mocker.patch.object(
        ASM.demisto, "demistoVersion", return_value={"platform": platform, "version": "8.9.0", "buildNumber": "1"}
    )
    params = {**SEVERITY_FILTERED, "incident_delivery": choice}
    request = _request_of(client, mocker, ASM.IssueFetcher, params, FULL_REWALK_DUE)
    assert request.severity == (None if widened else ["crit", "high"])


def test_a_record_the_pack_wrote_a_status_to_is_still_taken_in_by_the_rewalk_after_it_left_the_filters(
    client, issue_commands, mocker
):
    """The write makes the next read a first sighting; the cache still counts the record as one the instance took in."""
    _, last_run = _fetch_from(client, mocker, {}, [_issue("issue-escalated")], SEVERITY_FILTERED)
    _write_issue_status(issue_commands, mocker, "under review", issue_ids="issue-escalated")
    written = _issue("issue-escalated", "Medium severity", status="Under review")
    records, stored = _fetch_from(client, mocker, last_run, [], SEVERITY_FILTERED)
    assert stored[SEEN_ISSUES]["company-id-1"]["issue-escalated"].startswith(
        f"{ASM.SeenCache.FORGOTTEN}:{ASM.SeenCache.FORGOTTEN}:"
    )
    stored[ASM.LastRunKey.FEEDS]["company-id-1"][ASM.Collection.ISSUES]["last_full_walk"] = FULL_REWALK_DUE
    records, _ = _fetch_from(client, mocker, stored, [written], SEVERITY_FILTERED)
    assert [(record["id"], record["source_unchanged"], record["outside_filters"]) for record in records] == [
        ("issue-escalated", False, True)
    ]


@pytest.mark.parametrize(
    "parsed,selected",
    [
        ({"severity_label": "critical", "asset_status": "confirmed", "asset_discovered": "auto"}, True),
        ({"severity_label": "medium", "asset_status": "confirmed", "asset_discovered": "auto"}, False),
        ({"severity_label": "high", "asset_status": "New", "asset_discovered": "auto"}, False),
        ({"severity_label": "high", "asset_status": "Confirmed", "asset_discovered": "Auto"}, True),
        ({"severity_label": "high", "asset_status": "confirmed", "asset_discovered": "manual"}, False),
        ({"severity_label": "", "asset_status": "confirmed", "asset_discovered": "auto"}, False),
        ({"severity_label": "high", "asset_status": "confirmed", "asset_discovered": "unknown"}, False),
    ],
    ids=["matches", "severity-left", "asset-status-left", "any-case", "source-left", "no-severity", "unknown-source"],
)
def test_the_issue_filters_on_values_that_change_judge_a_record_by_what_it_carries(parsed, selected):
    """A record with no value, or with one outside the vocabulary, is outside the filter."""
    filters = ASM.FetchFilters.from_params(
        {
            "issue_severities": "crit,high",
            "issue_asset_status": "confirmed",
            "asset_discovered": "auto",
            "issue_categories": "Vulnerabilities",
        }
    )
    volatile = ASM.IssueVolatileFilters.of(filters)
    assert volatile.selected == {
        "severity": frozenset({"crit", "high"}),
        "asset_status": frozenset({"confirmed"}),
        "asset_discovered": frozenset({"auto"}),
    }
    assert volatile.selects(parsed) is selected


def test_no_issue_switch_is_a_filter_the_full_rewalk_leaves_off():
    """The record carries none of the flags, so no switch settles a record; a cloud issue's is a stable property."""
    assert not ASM.IssueVolatileFilters.of(ASM.FetchFilters.from_params(ALL_SWITCHES))


@pytest.mark.parametrize(
    "health,source,selected",
    [
        ("Critical severity", "auto", True),
        ("clean", "auto", False),
        ("Medium severity", "auto", False),
        ("High severity", "manual", False),
        ("\u2014", "auto", False),
        ("High severity", "", False),
    ],
    ids=["matches", "healed", "lowered", "relabeled", "no-health", "no-source"],
)
def test_the_asset_filters_on_values_that_change_judge_a_record_by_what_it_carries(health, source, selected):
    volatile = ASM.AssetVolatileFilters.of(
        ASM.FetchFilters.from_params({"asset_has_issues": "crit,high", "asset_discover": "auto,integration"})
    )
    assert volatile.selected == {"has_issues": frozenset({"crit", "high"}), "discover": frozenset({"auto", "integration"})}
    parsed = ASM.AssetParser.parse(_asset("asset-1", health, discoverBy=source), DEFAULT_OPTIONS)
    assert volatile.selects(parsed) is selected


def test_a_collection_without_filters_on_values_that_change_judges_no_record():
    every = ASM.FetchFilters.from_params({"leak_statuses": "detected", "issue_severities": "crit", "asset_has_issues": "clean"})
    assert not ASM.LeakFetcher.VOLATILE_FILTERS.of(every)
    assert ASM.LeakFetcher.VOLATILE_FILTERS.of(every).selects(ASM.LeakParser.parse(_leak_record(), DEFAULT_OPTIONS)) is True
    assert not ASM.IssueVolatileFilters.of(
        ASM.FetchFilters.from_params({"issue_categories": "Vulnerabilities", "issue_filter_string": "x"})
    )
    assert (
        ASM.AssetVolatileFilters.of(ASM.FetchFilters.from_params({"asset_types": "domain", "asset_status": "new"})).selected == {}
    )


def _incident_update_script(monkeypatch):
    """The pack's pre-processing script, imported as the rule runs it."""
    monkeypatch.syspath_prepend(os.path.join(PACK_ROOT, "Scripts", "GIBASMIncidentUpdate"))
    import GIBASMIncidentUpdate

    return GIBASMIncidentUpdate


@pytest.mark.parametrize(
    "status,held,closes,writes",
    [
        ("Solved", "open", ["Resolved"], ["77"]),
        ("Detected", "open", [], ["77"]),
        ("Detected", "closed", [], ["77"]),
        ("Detected", "none", [], []),
    ],
    ids=[
        "solved-closes-its-incident",
        "active-updates-its-incident",
        "active-refreshes-its-closed-incident",
        "active-opens-none",
    ],
)
def test_the_rule_updates_closes_or_refreshes_the_incident_of_an_issue_outside_the_filters_and_opens_none(
    client, mocker, monkeypatch, status, held, closes, writes
):
    """The record's severity changed in ASM, so it is not marked unchanged; without the outside-filters mark an active
    record would open an incident although the instance's filters leave it out."""
    script = _incident_update_script(monkeypatch)
    rewalk = [_issue("issue-left", "Medium severity", status=status)]
    records, _, _, _ = _fetched_by_a_full_rewalk(client, mocker, [_issue("issue-left")], rewalk, SEVERITY_FILTERED)
    assert [(record["source_unchanged"], record["outside_filters"]) for record in records] == [(False, True)]
    incoming = _incoming_incident("GIB ASM Issue", records[0])
    held_incident = {"id": "77", "CustomFields": {"gibasmid": "issue-left", "gibasmcompanyid": "company-id-1"}}

    def execute(command, args):
        if command == "getIncidents":
            closed = " and status:Closed" in args["query"]
            data = [held_incident] if args["page"] == 0 and held == ("closed" if closed else "open") else []
            return [{"Type": 1, "Contents": {"data": data, "total": len(data)}}]
        return [{"Type": 1, "Contents": "ok"}]

    executed = mocker.patch.object(ASM.demisto, "executeCommand", side_effect=execute)
    verdict = script.IncomingRecordHandler(script.IncidentStore(), script.FieldComparator(), {}).evaluate(incoming)
    assert verdict.keep is False
    assert [call.args[1]["closeReason"] for call in executed.call_args_list if call.args[0] == "closeInvestigation"] == closes
    assert [call.args[1]["id"] for call in executed.call_args_list if call.args[0] == "setIncident"] == writes


def _emitted_records(emitted):
    return [json.loads(incident["rawJSON"]) for incident in emitted.call_args.args[0]]


def test_a_record_fetched_for_the_first_time_is_not_marked_unchanged_in_asm(client, mocker):
    _, emitted = _run_fetch_incidents(
        client, mocker, {"companyId": "company-id-1", "max_fetch": "3"}, generator=lambda **_: _portions(ISSUES_FLAT_RESPONSE)
    )
    assert [record["source_unchanged"] for record in _emitted_records(emitted)] == [False, False, False]


def _fetch_from(client, mocker, last_run, items, params):
    """One fetch of company-id-1 over `items` from `last_run` under `params`: the records it emitted and its `lastRun`."""
    page = {"count": f"{len(items)} of {len(items)}", "items": items, "seqUpdate": 7}
    mocker.patch.object(client, "create_collection_generator", side_effect=lambda **_: _portions(page))
    mocker.patch.object(ASM.demisto, "getLastRun", return_value=last_run)
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    _run_fetch_cycle(client, {"companyId": "company-id-1", "rate_limit_delay": "0", "max_fetch": "3", **params})
    return _emitted_records(emitted), set_last_run.call_args.args[0]


def _fetched_again(client, mocker, first, second, items, changed_items=None):
    """Fetch `items` under `first`, then `changed_items` or `items` under `second`: the second's records and `lastRun`."""
    _, last_run = _fetch_from(client, mocker, {}, items, first)
    return _fetch_from(client, mocker, last_run, items if changed_items is None else changed_items, second)


ASSET_FEED = {"collections_to_fetch": "assets/updated"}


@pytest.mark.parametrize(
    "first,second,items,re_emitted",
    [
        ({}, {"severity_mapping": "medium=low"}, ISSUES_FLAT_RESPONSE["items"], ["issue-id-1", "issue-id-3"]),
        ({}, {"create_indicators": "CVE"}, [_vulnerability_issue_record("CVE-2099-0001")], ["issue-id-1"]),
        ({}, {"leak_records_mode": "redacted"}, [_leak_issue_record()], ["issue-id-3"]),
        ({"max_credential_rows": "0"}, {"max_credential_rows": "1"}, ISSUES_FLAT_RESPONSE["items"], ["issue-id-3"]),
        ({}, {"only_manual_review": "true"}, ISSUES_FLAT_RESPONSE["items"], ["issue-id-1", "issue-id-3", "issue-id-2"]),
        ({}, {"close_on_issue_statuses": "solved"}, ISSUES_FLAT_RESPONSE["items"], ["issue-id-2"]),
        (
            ASSET_FEED,
            {**ASSET_FEED, "asset_incident_severity": "high"},
            ASSETS_FLAT_RESPONSE["items"],
            ["typosq-id-001", "ip-id-001", "domain-id-001"],
        ),
        (ASSET_FEED, {**ASSET_FEED, "lookalike_severity": "Low"}, ASSETS_FLAT_RESPONSE["items"], ["typosq-id-001"]),
        (
            ASSET_FEED,
            {**ASSET_FEED, "mask_registrant": "Look-alike domains,Own domains"},
            ASSETS_FLAT_RESPONSE["items"],
            ["domain-id-001"],
        ),
        (ASSET_FEED, {**ASSET_FEED, "mask_registrant": ""}, [_registered_look_alike()], ["typosq-id-001"]),
    ],
    ids=[
        "severity-mapping",
        "create-indicators",
        "leaked-credential-rows",
        "credential-row-limit",
        "only-switch",
        "close-selection",
        "asset-severity",
        "look-alike-severity",
        "own-domains-masked",
        "look-alike-domains-shown",
    ],
)
def test_a_setting_that_changes_what_a_record_carries_re_emits_it_marked_unchanged_in_asm(
    client, mocker, first, second, items, re_emitted
):
    """The record comes again only because the instance changed what it carries, so the rule opens no new incident for it."""
    records, _ = _fetched_again(client, mocker, first, second, items)
    assert [(record["id"], record["source_unchanged"]) for record in records] == [(record_id, True) for record_id in re_emitted]


CONTENT_HEAD, SOURCE_HEAD = "c" * 16, "5" * 16


@pytest.mark.parametrize(
    "previous,expected",
    [
        (None, False),
        (f"{CONTENT_HEAD}:{SOURCE_HEAD}:{TODAY - 1}", False),
        (f"{'d' * 16}:{SOURCE_HEAD}:{TODAY - 1}", True),
        (f"{'d' * 16}:{'6' * 16}:{TODAY - 1}", False),
        (f"{'d' * 16}:{TODAY - 1}", True),
    ],
    ids=["first-read", "nothing-changed", "only-what-it-carries-changed", "changed-in-asm", "source-unknown"],
)
def test_a_record_comes_again_unchanged_in_asm_when_its_content_hash_moved_and_its_source_hash_did_not(previous, expected):
    """The source hash is the record's hash under settings no instance chooses, so only a change in ASM moves it."""
    assert ASM.SeenCache.source_unchanged(previous, f"{CONTENT_HEAD}:{SOURCE_HEAD}:{TODAY}") is expected


def test_the_seen_cache_load_reads_both_entry_forms_and_keeps_a_source_head_only_under_its_schema():
    raw = {
        "company-a": {
            "with-source": f"abc:def:{TODAY}",
            "without-source": f"abc:{TODAY}",
            "three-heads": f"abc:def:fed:{TODAY}",
            # Built by a join: a literal head followed by two colons reads as an IPv6 address to the secrets scan.
            "empty-source": ":".join(("abc", "", str(TODAY))),
        }
    }
    loaded = ASM.SeenCache.load(raw, ASM.SECONDS_IN_DAY, now=NOW, schema=ASM.SeenCache.SCHEMA)
    assert loaded.entries == {"company-a": {"with-source": f"abc:def:{TODAY}", "without-source": f"abc:{TODAY}"}}
    for schema in (None, 0, str(ASM.SeenCache.SCHEMA)):
        loaded = ASM.SeenCache.load(raw, ASM.SECONDS_IN_DAY, now=NOW, schema=schema)
        assert loaded.entries == {"company-a": {"with-source": f"abc:{TODAY}", "without-source": f"abc:{TODAY}"}}


def test_without_deduplication_no_record_is_marked_unchanged_in_asm(client, mocker):
    """Nothing records what was emitted, so a record read again reaches the rule as any other does."""
    off = {"skip_updated_incidents": "false"}
    records, stored = _fetched_again(
        client, mocker, off, {**off, "severity_mapping": "medium=low"}, ISSUES_FLAT_RESPONSE["items"]
    )
    assert [record["source_unchanged"] for record in records] == [False, False, False]
    assert SEEN_ISSUES not in stored
    assert ASM.LastRunKey.SEEN_SCHEMA not in stored


def test_on_xsiam_a_record_is_emitted_once_and_never_marked_unchanged_in_asm(client, mocker):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSIAM)
    items = ISSUES_FLAT_RESPONSE["items"]
    fresh = dict(items[0], id="issue-fresh")
    records, _ = _fetched_again(client, mocker, {}, {"severity_mapping": "medium=low"}, items, [*items, fresh])
    assert [(record["id"], record["source_unchanged"]) for record in records] == [("issue-fresh", False)]


@pytest.mark.parametrize("second", [{}, {"severity_mapping": "medium=low"}], ids=["same-settings", "a-setting-changed-too"])
def test_a_record_whose_data_changed_in_asm_is_not_marked_unchanged(client, mocker, second):
    """A change in ASM is a change of the finding, whatever the instance changed meanwhile: the existing rules apply to it."""
    items = ISSUES_FLAT_RESPONSE["items"]
    records, _ = _fetched_again(client, mocker, {}, second, items, _with_a_new_reason(items))
    assert [record["source_unchanged"] for record in records] == [False, False, False]


def _with_a_new_reason(items):
    return [dict(record, body={**record["body"], "reason": "a new finding"}) for record in items]


@pytest.mark.parametrize(
    "entries,schema",
    [
        (
            _seen("company-id-1", *(_fetched(ASM.IssueParser, record) for record in ISSUES_FLAT_RESPONSE["items"])),
            ASM.SeenCache.SCHEMA,
        ),
        (_baseline_entries("company-id-1", ASM.IssueParser, *ISSUES_FLAT_RESPONSE["items"]), None),
        (_baseline_entries("company-id-1", ASM.IssueParser, *ISSUES_FLAT_RESPONSE["items"]), 0),
    ],
    ids=["entries-without-a-source-head", "no-schema-stored", "another-schema"],
)
def test_a_cache_that_does_not_know_the_source_of_a_record_marks_its_change_unchanged_in_asm(client, mocker, entries, schema):
    """A cache without source heads, or under another schema, reads this way once: neither an upgrade that changes what
    the parser emits nor the first change in ASM after it opens an incident."""
    last_run = {SEEN_ISSUES: entries, **({} if schema is None else {ASM.LastRunKey.SEEN_SCHEMA: schema})}
    changed = _with_a_new_reason(ISSUES_FLAT_RESPONSE["items"])
    records, stored = _fetch_from(client, mocker, last_run, changed, {})
    assert [record["source_unchanged"] for record in records] == [True, True, True]
    assert stored[SEEN_ISSUES] == _baseline_entries("company-id-1", ASM.IssueParser, *changed)
    assert stored[ASM.LastRunKey.SEEN_SCHEMA] == ASM.SeenCache.SCHEMA


def test_an_upgrade_that_adds_the_look_alike_registrant_to_every_asset_re_emits_each_as_unchanged_in_asm(client, mocker):
    """Schema 1 entries hashed asset records without `typosquat_owner`; the stored schema marks their sources unknown."""
    items = ASSETS_FLAT_RESPONSE["items"]

    def written_without_the_key(record):
        head = ASM.ContentHash.of(
            {key: value for key, value in _fetched(ASM.AssetParser, record).items() if key != "typosquat_owner"}
        )
        return f"{head[:16]}:{head[:16]}:{TODAY}"

    last_run = {
        ASM.AssetParser.SEEN_CACHE_KEY: {"company-id-1": {record["id"]: written_without_the_key(record) for record in items}},
        ASM.LastRunKey.SEEN_SCHEMA: 1,
    }
    records, stored = _fetch_from(client, mocker, last_run, items, ASSET_FEED)
    assert [(record["id"], record["source_unchanged"]) for record in records] == [(record["id"], True) for record in items]
    assert stored[ASM.LastRunKey.SEEN_SCHEMA] == ASM.SeenCache.SCHEMA


def test_entries_kept_under_another_schema_lose_their_source_heads_whether_or_not_a_target_read_them(client, mocker):
    """The schema stored beside the caches holds for every entry they keep: a collection whose fetch failed included."""
    mocker.patch.object(ASM.demisto, "error")
    mocker.patch.object(client, "create_collection_generator", side_effect=ASM.DemistoException("down"))
    known = f"{'1' * 16}:{'2' * 16}:{TODAY}"
    unknown = f"{'1' * 16}:{TODAY}"
    last_run = {
        SEEN_ISSUES: {"company-id-1": {"issue-1": known}},
        ASM.AssetParser.SEEN_CACHE_KEY: {"company-id-1": {"asset-1": known}},
        ASM.LastRunKey.SEEN_SCHEMA: 0,
    }
    mocker.patch.object(ASM.demisto, "getLastRun", return_value=last_run)
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    mocker.patch.object(ASM.demisto, "incidents")
    with pytest.raises(ASM.AsmError, match="Every ASM fetch target failed"):
        _run_fetch_cycle(client, {"companyId": "company-id-1", "rate_limit_delay": "0"})
    stored = set_last_run.call_args.args[0]
    assert stored[SEEN_ISSUES] == {"company-id-1": {"issue-1": unknown}}
    assert stored[ASM.AssetParser.SEEN_CACHE_KEY] == {"company-id-1": {"asset-1": unknown}}
    assert stored[ASM.LastRunKey.SEEN_SCHEMA] == ASM.SeenCache.SCHEMA


def test_a_fetch_writes_each_entry_with_its_source_head_and_stores_the_schema_beside_the_caches(client, mocker):
    """Under the default settings the source head is the content head of what describes the record, except where a password
    is written as its signature."""
    set_last_run, _ = _run_fetch_incidents(
        client, mocker, {"companyId": "company-id-1", "max_fetch": "3"}, generator=lambda **_: _portions(ISSUES_FLAT_RESPONSE)
    )
    stored = set_last_run.call_args.args[0]
    assert stored[SEEN_ISSUES] == _baseline_entries("company-id-1", ASM.IssueParser, *ISSUES_FLAT_RESPONSE["items"])
    sources = {record_id: entry.split(":")[1] for record_id, entry in stored[SEEN_ISSUES]["company-id-1"].items()}
    described = {
        record["id"]: ASM.ContentHash.of(
            {
                key: value
                for key, value in _fetched(ASM.IssueParser, record).items()
                if key not in ASM.IssueParser.SOURCE_EXCLUDED_FIELDS
            }
        )[:16]
        for record in ISSUES_FLAT_RESPONSE["items"]
    }
    assert {record_id for record_id, source in sources.items() if source != described[record_id]} == {"issue-id-3"}
    assert stored[ASM.LastRunKey.SEEN_SCHEMA] == ASM.SeenCache.SCHEMA


def _every_fixture_record():
    """Every record the fixtures carry, in both envelopes, and the live-shape issues, each with the parser that reads it."""
    issues = ASM.FeedPage.flatten(ISSUES_RESPONSE["items"]) + list(ISSUES_FLAT_RESPONSE["items"]) + _live_shape_issue_records()
    assets = ASM.FeedPage.flatten(ASSETS_RESPONSE["items"]) + list(ASSETS_FLAT_RESPONSE["items"])
    leaks = ASM.FeedPage.flatten(LEAKS_RESPONSE["items"]) + list(LEAKS_FLAT_RESPONSE["items"])
    return [
        *((ASM.IssueParser, record) for record in issues),
        *((ASM.AssetParser, record) for record in assets),
        *((ASM.LeakParser, record) for record in leaks),
    ]


def test_the_source_hash_parses_without_the_raw_evidence_and_hashes_every_fixture_record_as_a_parse_with_it():
    """The content hash leaves the raw evidence out, so the baseline parse need not render it; the keys that do not
    describe the record (`SOURCE_EXCLUDED_FIELDS`) stay out of both."""
    baseline = {
        "disclosure": ASM.LeakDisclosure(ASM.LeakRecordsMode.FULL),
        "registrant": ASM.RegistrantMask(kinds=frozenset()),
        "row_limit": ASM.CredentialRowLimit(0),
    }
    assert ASM.ParseOptions(include_evidence=False, **baseline) == ASM.SourceHash.OPTIONS
    records = _every_fixture_record()
    assert len(records) == 18
    for parser, record in records:
        parsed = parser.parse(record, ASM.ParseOptions(**baseline))
        assert parsed["evidence"]
        with_evidence = ASM.IndicatorSelection().stamp(ASM.IncidentPolicy().stamp(parser.COLLECTION, parsed))
        described = {key: value for key, value in with_evidence.items() if key not in parser.SOURCE_EXCLUDED_FIELDS}
        assert ASM.SourceHash.of(parser, record) == ASM.ContentHash.of(described), (parser.COLLECTION, record.get("id"))


def test_a_registrant_the_asm_record_changes_moves_the_source_hash_whatever_the_mask_selection():
    """The baseline masks no registrant: the source hash follows ASM's data, never the instance's selection."""
    record = dict(_flat_asset_record("typosq"), typosqOwner="Registrant One")
    changed = dict(record, typosqOwner="Registrant Two")
    assert ASM.SourceHash.of(ASM.AssetParser, record) != ASM.SourceHash.of(ASM.AssetParser, changed)
    assert ASM.SourceHash.OPTIONS.registrant == ASM.RegistrantMask(kinds=frozenset())


RENAMED_COMPANY = {"companyName": "Renamed Company Ltd", "companyWebsite": "renamed.example"}


@pytest.mark.parametrize(
    "parser,record,change",
    [
        (ASM.IssueParser, ISSUES_FLAT_RESPONSE["items"][0], {"companyName": RENAMED_COMPANY["companyName"]}),
        (ASM.IssueParser, ISSUES_FLAT_RESPONSE["items"][0], {"companyWebsite": RENAMED_COMPANY["companyWebsite"]}),
        (ASM.LeakParser, LEAKS_FLAT_RESPONSE["items"][0], RENAMED_COMPANY),
        (ASM.AssetParser, _flat_asset_record("typosq"), RENAMED_COMPANY),
        (ASM.AssetParser, _flat_asset_record("ip"), {"clientId": "client-uuid-002"}),
        (ASM.AssetParser, _flat_asset_record("ip"), {"score": 100}),
        (ASM.AssetParser, _flat_asset_record("ip"), {"hasIssues": "High severity"}),
        (ASM.AssetParser, _flat_asset_record("ip_range"), {"hasIssues": "clean"}),
    ],
    ids=[
        "issue-company-name",
        "issue-company-website",
        "leak-company",
        "asset-company",
        "asset-client",
        "asset-score",
        "asset-health-raised",
        "asset-health-cleared",
    ],
)
def test_what_describes_the_company_or_what_asm_recomputes_for_an_asset_moves_the_content_hash_and_not_the_source_hash(
    parser, record, change
):
    """A rename reaches every record of a company, and ASM re-scores an asset and rolls its findings up on its own; none
    of them is a change of the record, so no incident opens."""
    changed = dict(record, **change)
    assert ASM.ContentHash.of(_fetched(parser, record)) != ASM.ContentHash.of(_fetched(parser, changed))
    assert ASM.SourceHash.of(parser, record) == ASM.SourceHash.of(parser, changed)


@pytest.mark.parametrize(
    "parser,record,changed",
    [
        (
            ASM.IssueParser,
            ISSUES_FLAT_RESPONSE["items"][0],
            dict(ISSUES_FLAT_RESPONSE["items"][0], body={**ISSUES_FLAT_RESPONSE["items"][0]["body"], "status": "Low severity"}),
        ),
        (ASM.IssueParser, ISSUES_FLAT_RESPONSE["items"][0], dict(ISSUES_FLAT_RESPONSE["items"][0], status="Solved")),
        (ASM.AssetParser, _flat_asset_record("ip"), dict(_flat_asset_record("ip"), ports="22, 443")),
        (ASM.AssetParser, _flat_asset_record("typosq"), dict(_flat_asset_record("typosq"), typosqDomainStatus=200)),
        (ASM.AssetParser, _flat_asset_record("ip"), dict(_flat_asset_record("ip"), status="confirmed")),
    ],
    ids=["issue-severity", "issue-status", "asset-ports", "look-alike-answers", "asset-status"],
)
def test_a_change_of_the_record_itself_still_moves_the_source_hash(parser, record, changed):
    """The issue's own severity is the finding's, so it stays in the issue's source hash; so does what ASM scanned on an asset."""
    assert ASM.SourceHash.of(parser, record) != ASM.SourceHash.of(parser, changed)


@pytest.mark.parametrize(
    "parser,record,params",
    [
        (ASM.IssueParser, ISSUES_FLAT_RESPONSE["items"][0], {}),
        (ASM.LeakParser, LEAKS_FLAT_RESPONSE["items"][0], {"collections_to_fetch": "leaks/updated"}),
    ],
    ids=["issue", "leak"],
)
def test_confirming_an_asset_re_emits_its_issues_marked_unchanged_in_asm(client, mocker, parser, record, params):
    """The playbook, `gibasm-add-assets` or the portal confirms an asset, and a company list relabels it `manual`; that
    changes the asset, not its issues."""
    new = dict(record, body={**record["body"], "assetStatus": "new", "assetDiscovered": "auto"})
    confirmed = dict(record, body={**record["body"], "assetStatus": "confirmed", "assetDiscovered": "manual"})
    assert ASM.SourceHash.of(parser, new) == ASM.SourceHash.of(parser, confirmed)
    records, _ = _fetched_again(client, mocker, params, params, [new], [confirmed])
    assert [(item["id"], item["asset_status"], item["asset_discovered"], item["source_unchanged"]) for item in records] == [
        (record["id"], "confirmed", "manual", True)
    ]


def test_the_source_hash_leaves_out_per_collection_what_does_not_describe_the_record():
    """The issue's `score` and severity are the finding's own; an asset's are ASM's recomputation and its health rollup,
    and an issue's or a leak's asset status and discovery source describe its asset."""
    company = {"company_name", "company_website", "client_id"}
    recomputed = {"score", "has_issues", "has_issues_label", "severity_label", "severity_xsoar"}
    of_the_asset = {"asset_status", "asset_discovered"}
    assert company | of_the_asset == ASM.IssueParser.SOURCE_EXCLUDED_FIELDS == ASM.LeakParser.SOURCE_EXCLUDED_FIELDS
    assert company | recomputed == ASM.AssetParser.SOURCE_EXCLUDED_FIELDS
    assert not ASM.AssetParser.SOURCE_EXCLUDED_FIELDS & ASM.ContentHash.EXCLUDED_FIELDS


@pytest.mark.parametrize(
    "items,changed_items,params",
    [
        (ISSUES_FLAT_RESPONSE["items"], [dict(record, **RENAMED_COMPANY) for record in ISSUES_FLAT_RESPONSE["items"]], {}),
        (
            ASSETS_FLAT_RESPONSE["items"],
            [dict(record, **RENAMED_COMPANY, score=100) for record in ASSETS_FLAT_RESPONSE["items"]],
            ASSET_FEED,
        ),
    ],
    ids=["issues", "assets"],
)
def test_a_company_rename_or_a_re_score_re_emits_every_record_marked_unchanged_in_asm(
    client, mocker, items, changed_items, params
):
    """`gibasm-update-company` or the portal renames a company; the rule then refreshes the closed incidents and opens none."""
    records, _ = _fetched_again(client, mocker, params, params, items, changed_items)
    assert [(record["id"], record["company_name"], record["source_unchanged"]) for record in records] == [
        (record["id"], RENAMED_COMPANY["companyName"], True) for record in items
    ]


def test_an_upgrade_from_schema_5_re_emits_a_renamed_record_as_unchanged_in_asm(client, mocker):
    """Schema 5 hashed the company and an asset's score and health into the source; the stored schema drops those heads."""
    assert ASM.SeenCache.SCHEMA == 6
    items = ASSETS_FLAT_RESPONSE["items"]

    def written_by_schema_5(record):
        head = ASM.ContentHash.of(_fetched(ASM.AssetParser, record))
        return f"{head[:16]}:{head[:16]}:{TODAY}"

    last_run = {
        ASM.AssetParser.SEEN_CACHE_KEY: {"company-id-1": {record["id"]: written_by_schema_5(record) for record in items}},
        ASM.LastRunKey.SEEN_SCHEMA: 5,
    }
    renamed = [dict(record, **RENAMED_COMPANY) for record in items]
    records, stored = _fetch_from(client, mocker, last_run, renamed, ASSET_FEED)
    assert [(record["id"], record["source_unchanged"]) for record in records] == [(record["id"], True) for record in items]
    assert stored[ASM.LastRunKey.SEEN_SCHEMA] == 6
    assert stored[ASM.AssetParser.SEEN_CACHE_KEY] == _baseline_entries("company-id-1", ASM.AssetParser, *renamed)


def test_the_cache_size_is_written_to_the_debug_log_after_a_fetch_in_debug_mode(client, mocker):
    mocker.patch.object(ASM.demisto, "is_debug", True)
    debug = mocker.patch.object(ASM.demisto, "debug")
    _run_fetch_incidents(client, mocker, {"companyId": "company-id-1"})
    lines = [str(call.args[0]) for call in debug.call_args_list if "deduplication cache for" in str(call.args[0])]
    assert len(lines) == 1
    assert lines[0].startswith("[GIBASM][fetch-incidents] deduplication cache for issues/updated: 2 record(s) of 1 company(ies)")
    assert lines[0].endswith("bytes")


def test_the_cache_is_not_measured_outside_debug_mode(client, mocker):
    """Measuring a cache serializes the whole of it, every record of every company, for a line nobody reads."""
    debug = mocker.patch.object(ASM.demisto, "debug")
    measured = mocker.patch.object(ASM.SeenCache, "describe", return_value="measured")
    _run_fetch_incidents(client, mocker, {"companyId": "company-id-1"})
    measured.assert_not_called()
    assert not [call for call in debug.call_args_list if "deduplication cache for" in str(call.args[0])]


def test_turning_deduplication_off_drops_the_cache_and_its_log_line(client, mocker):
    mocker.patch.object(ASM.demisto, "is_debug", True)
    debug = mocker.patch.object(ASM.demisto, "debug")
    stored = {ASM.IssueParser.SEEN_CACHE_KEY: {"company-id-1": {"issue-id-1": f"0000000000000000:{TODAY}"}}}
    mocker.patch.object(client, "create_collection_generator", side_effect=lambda **_: _portions(ISSUES_RESPONSE))
    mocker.patch.object(ASM.demisto, "getLastRun", return_value=stored)
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    mocker.patch.object(ASM.demisto, "incidents")
    _run_fetch_cycle(client, {"companyId": "company-id-1", "skip_updated_incidents": "false", "rate_limit_delay": "0"})
    assert ASM.IssueParser.SEEN_CACHE_KEY not in set_last_run.call_args.args[0]
    assert not [call for call in debug.call_args_list if "deduplication cache for" in str(call.args[0])]


def test_every_expected_failure_is_a_demisto_exception():
    """`main` reports a DemistoException as an `Error`."""
    for error in (ASM.ConfigurationError, ASM.ApiError, ASM.ApiRefusal):
        assert issubclass(error, ASM.AsmError)
    assert issubclass(ASM.AsmError, ASM.DemistoException)
    assert issubclass(ASM.ApiRefusal, ASM.ApiError)
    assert str(ASM.ConfigurationError("a message")) == "a message"


def test_a_vocabulary_refuses_a_value_that_is_neither_a_list_nor_text():
    with pytest.raises(ASM.ConfigurationError, match="status must be a list or comma-separated string"):
        ASM.ApiVocabulary.ISSUE_STATUSES.select(5, "status")


def test_a_single_choice_is_matched_case_insensitively_and_refused_with_the_whole_vocabulary():
    assert ASM.Vocabulary.of(ASM.CompanyStatus).choose(" Deleted", "company status") == "deleted"
    with pytest.raises(ASM.ConfigurationError) as refused:
        ASM.Vocabulary.of(ASM.AccessType).choose("tenant", "access type")
    assert str(refused.value) == "Unknown access type: 'tenant'. Supported: client, partner."


def test_a_vocabulary_built_from_an_enum_holds_its_wire_values():
    assert ASM.Vocabulary.of(ASM.LeakRecordsMode).members == frozenset({"full", "signature", "redacted", "omit"})
    assert all(type(member) is str for member in ASM.Vocabulary.of(ASM.Collection).members)


def test_categories_keep_the_order_given_and_name_each_once():
    assert ASM.IssueCategory.select(["vulnerabilities", "Email Security", "VULNERABILITIES"], "category") == [
        "Vulnerabilities",
        "Email Security",
    ]


def test_the_page_size_of_a_command_stays_inside_its_bounds():
    assert ASM.CommandArgs({}).page_size(5000) == ASM.RequestLimits.DEFAULT_PAGE_SIZE
    assert ASM.CommandArgs({"count": "7000"}).page_size(5000) == 5000
    assert ASM.CommandArgs({"count": "40"}).page_size(25) == 25
    for count in ("0", "-3"):
        with pytest.raises(ASM.ConfigurationError, match=f"`count` must be 1 or greater; got {count}."):
            ASM.CommandArgs({"count": count}).page_size(5000)


def test_company_ids_made_only_of_separators_are_missing():
    with pytest.raises(ASM.ConfigurationError, match=r"Missing required argument\(s\): company_id\."):
        ASM.CommandArgs({"company_id": " , "}).company_ids()
    assert ASM.CommandArgs({"company_id": "a, ,b"}).company_ids() == ["a", "b"]


def test_a_json_argument_xsoar_already_decoded_is_passed_through():
    specs = [{"client_id": "c1"}]
    assert ASM.CommandArgs({"companies": specs}).json("companies") is specs
    assert ASM.CommandArgs({"companies": '[{"client_id": "c1"}]'}).json("companies") == specs


def test_request_limits_are_read_from_the_instance():
    limits = ASM.RequestLimits.from_params({"api_page_size_limit": "250", "rate_limit_delay": "0.5"})
    assert (limits.page_size_limit, limits.request_delay) == (250, 0.5)
    assert ASM.RequestLimits.from_params({}) == ASM.RequestLimits()


def test_the_discovery_switch_is_not_read_when_company_ids_are_typed():
    """Typed IDs win; without them, a switch that is neither `true` nor `false` is refused."""
    scope = ASM.CompanyScope.from_params({"companyId": "a", "fetch_all_companies": "maybe"})
    assert scope == ASM.CompanyScope(explicit=("a",), discover_all=False)
    with pytest.raises(ASM.ConfigurationError, match="^`Fetch every available company` must be `true` or `false`; got 'maybe'.$"):
        ASM.CompanyScope.from_params({"fetch_all_companies": "maybe"})


def test_an_attribution_path_reads_only_node_objects():
    path = ASM.AttributionPath.of(
        [
            {"name": "203.0.113.10", "type": "IP", "degree": 2, "edge": "HAS_A_RECORD", "last_seen": "—"},
            "not a node",
            {"name": "example.com", "type": "subdomain"},
            {"name": "example.com", "type": "domain"},
            {"name": "unknown kind", "type": "asn"},
        ]
    )
    assert path.iocs() == {"ips": ["203.0.113.10"], "domains": ["example.com"], "certificates": []}
    assert path.graph()[0] == {"name": "203.0.113.10", "type": "IP"}
    assert len(path.graph()) == 4
    assert ASM.AttributionPath.of({"nodes": []}) == ASM.AttributionPath()


def test_the_seen_cache_publishes_a_company_only_when_it_staged_something():
    cache = ASM.SeenCache({"company-a": {"record-1": f"aaaa:{TODAY}"}})
    cache.merge("company-b", {})
    assert cache.entries == {"company-a": {"record-1": f"aaaa:{TODAY}"}}
    cache.merge("company-a", {"record-2": f"bbbb:{TODAY}"})
    assert cache.lookup("company-a", "record-2") == f"bbbb:{TODAY}"
    assert cache.lookup("company-a", "record-1") == f"aaaa:{TODAY}"
    assert cache.lookup("company-b", "record-1") is None


@pytest.mark.parametrize(
    "collection,chosen,expected",
    [
        (ASM.Collection.ISSUES, ["detected"], ["detected", "solved"]),
        (ASM.Collection.LEAKS, ["detected"], ["detected", "solved"]),
        (ASM.Collection.ASSETS, ["new"], ["confirmed", "new"]),
        (ASM.Collection.ISSUES, [], []),
        (ASM.Collection.ISSUES, None, None),
    ],
)
def test_a_status_filter_is_widened_by_the_closing_statuses_of_its_collection(collection, chosen, expected):
    policy = ASM.IncidentPolicy(close_issue_statuses=frozenset({"solved"}), close_asset_statuses=frozenset({"confirmed"}))
    assert policy.with_closing_statuses(collection, chosen) == expected


def test_an_administration_write_reports_the_acknowledged_record_under_id():
    answer = ASM.AdminWriteResponse({"status": "OK", "result": {"userId": "u1", "clientId": "c1"}})
    assert answer.record("userId") == {"userId": "u1", "clientId": "c1", "id": "u1", "response_status": "OK"}
    assert ASM.AdminWriteResponse(["not", "an", "object"]).record() == {}
    assert ASM.AdminWriteResponse({"status": "OK"}).refusal() is None


def test_a_portal_link_needs_a_record_id_and_an_empty_name_template_falls_back():
    assert ASM.PortalLink().link(ASM.IssueParser.PORTAL, "", "company-1") == ""
    assert ASM.PortalLink().link(ASM.IssueParser.PORTAL, "issue-1", "company-1") == (
        "https://asm.group-ib.com/issues?companyId=company-1&issueId=issue-1"
    )
    assert ASM.NameTemplate("").render({"id": "1"}, fallback="fallback") == "fallback"


def test_the_feed_state_keys_are_the_ones_last_run_carries():
    """A stored lastRun must still load, so the keys are wire values, not names."""
    assert [key.value for key in ASM.LastRunKey] == [
        "feeds",
        "companies_last_resolved",
        "next_target",
        "gib_asm_seen_schema",
        "rule_checked",
        "rule_state",
    ]
    assert [key.value for key in ASM.FeedStateKey] == ["watermark", "floor", "walk", "last_full_walk"]
    assert json.dumps({ASM.LastRunKey.FEEDS: {ASM.FeedStateKey.WALK: None}}) == '{"feeds": {"walk": null}}'


def test_a_pacer_waits_before_every_request_but_the_first(mocker):
    sleep = mocker.patch.object(ASM.time, "sleep")
    pacer = ASM.RequestLimits(request_delay=0.5).pacer()
    for _ in range(3):
        pacer.before_request()
    assert sleep.call_args_list == [mocker.call(0.5), mocker.call(0.5)]


def test_a_pacer_without_a_delay_never_waits(mocker):
    sleep = mocker.patch.object(ASM.time, "sleep")
    pacer = ASM.RequestPacer(0.0)
    pacer.before_request()
    pacer.before_request()
    sleep.assert_not_called()


def test_an_issue_search_paces_its_pages_across_companies(client, options, mocker):
    """One pacer spans the search, so the first page of the second company waits too."""
    sleep = mocker.patch.object(ASM.time, "sleep")
    mocker.patch.object(client, "list_collection_page", return_value=ISSUES_RESPONSE)
    commands = ASM.IssueCommands(client, options, ASM.RequestLimits(request_delay=1.0))
    commands.get_issue(ASM.CommandArgs({"company_id": "company-a,company-b", "issue_id": "absent", "max_pages": "1"}))
    assert sleep.call_args_list == [mocker.call(1.0)]


def test_the_connection_settings_are_read_from_the_instance():
    settings = ASM.ConnectionSettings.from_params(
        {
            "url": "https://asm.example.com/",
            "credentials": {"identifier": "user@example.com", "password": "API_KEY"},
            "proxy": "true",
            "insecure": True,
        }
    )
    assert settings == ASM.ConnectionSettings(
        base_url="https://asm.example.com", username="user@example.com", api_key="API_KEY", proxy=True, verify=False
    )
    assert "API_KEY" not in repr(settings)
    assert ASM.ConnectionSettings.from_params({}) == ASM.ConnectionSettings()


def test_the_client_is_built_from_the_connection_settings():
    client = ASM.Client.from_settings(ASM.ConnectionSettings(base_url=BASE_URL, username="user@example.com", api_key="KEY"))
    assert client._base_url == BASE_URL
    assert client._auth == ("user@example.com", "KEY")
    assert client._verify is True
    assert client.poller._session.verify is True


def test_command_arguments_read_as_a_mapping():
    args = ASM.CommandArgs({"company_id": "company-id-1", "as_file": "true"})
    assert args["company_id"] == "company-id-1"
    assert args.get("date_from") is None
    assert dict(args) == {"company_id": "company-id-1", "as_file": "true"}
    assert len(args) == 2
    assert args.flag("as_file") is True
    assert args.flag("acknowledge_license_impact") is False
    with pytest.raises(ASM.ConfigurationError, match="^`as_file` must be `true` or `false`; got 'maybe'.$"):
        ASM.CommandArgs({"as_file": "maybe"}).flag("as_file")


@pytest.mark.parametrize("raw,expected", [(None, 100), ("", 100), ("7", 7), (7, 7)])
def test_a_count_argument_falls_back_to_its_default(raw, expected):
    assert ASM.CommandArgs({"limit": raw}).positive_count("limit", 100) == expected


@pytest.mark.parametrize(
    "raw,message",
    [
        ("0", "`limit` must be 1 or greater; got 0."),
        ("-3", "`limit` must be 1 or greater; got -3."),
        ("1.5", "`limit` must be a whole number; got '1.5'."),
        ("many", "`limit` must be a whole number; got 'many'."),
    ],
)
def test_a_count_argument_below_one_or_not_whole_is_refused(raw, message):
    with pytest.raises(ASM.ConfigurationError, match=re.escape(message)):
        ASM.CommandArgs({"limit": raw}).positive_count("limit", 100)


def test_issue_evidence_keeps_what_was_served_and_caps_what_it_shows():
    many = dict(EVIDENCE_RESPONSE, items=EVIDENCE_RESPONSE["items"] * 3)
    evidence = ASM.IssueEvidence.of_issue("issue-id-1", many, ASM.RawPayloadFilter(ASM.LeakDisclosure(ASM.LeakRecordsMode.OMIT)))
    assert (len(evidence.served), evidence.rows, evidence.withheld) == (3, [], 3)
    full = ASM.IssueEvidence.of_issue("issue-id-1", many, ASM.RawPayloadFilter())
    output = full.output(limit=2)
    assert set(output) == {"issue_id", "category", "test_name", "supported", "count", "truncated", "items"}
    assert (output["count"], output["truncated"], len(output["items"])) == (3, True, 2)
    assert full.output(limit=3)["truncated"] is False


def test_bulk_evidence_reads_listed_and_keyed_entries_and_skips_the_rest():
    listed = ASM.IssueEvidence.of_bulk(EVIDENCE_BULK_RESPONSE, ASM.RawPayloadFilter())
    assert [(entry.issue_id, entry.supported) for entry in listed] == [("issue-id-1", True), ("issue-id-2", False)]
    assert (listed[1].category, listed[1].test_name, listed[1].served) == ("", "", [])
    keyed = {"items": {"issue-id-9": {"category": "Vulnerabilities", "items": "not a list"}, "issue-id-8": "not an entry"}}
    [entry] = ASM.IssueEvidence.of_bulk(keyed, ASM.RawPayloadFilter())
    assert (entry.issue_id, entry.category, entry.served) == ("issue-id-9", "Vulnerabilities", [])


def test_a_bulk_create_answer_lists_what_was_created_and_what_was_refused():
    answer = ASM.AdminWriteResponse(
        {
            "status": "Ok",
            "result": [{"status": "Ok", "result": {"companyId": "new-1"}}, {"companyId": "new-2"}, "not an entry"],
            "errors": [{"name": "Two", "error": "duplicate"}, "not an entry"],
        }
    )
    assert answer.created() == [{"companyId": "new-1"}, {"companyId": "new-2"}]
    assert answer.entry_errors() == [{"name": "Two", "error": "duplicate"}]
    assert ASM.AdminWriteResponse("not an object").envelope == {}


def test_the_router_runs_the_named_command_and_refuses_an_unknown_one(client, options, mocker):
    router = ASM.CommandRouter(client, options, UNPACED)
    mocker.patch.object(client.poller, "get_seed_assets", return_value=COMPANY_SCOPE_RESPONSE)
    result = router.route("gibasm-get-company-assets", {"company_id": "company-id-1"})
    assert result.outputs_prefix == "GIBASM.CompanyScope"
    with pytest.raises(NotImplementedError, match="^Command not implemented: gibasm-no-such-command$"):
        router.route("gibasm-no-such-command", {})


def test_no_command_is_claimed_by_two_groups(client, options):
    declared = [name for group in ASM.CommandRouter.GROUPS for name in group(client, options, UNPACED).routes()]
    assert len(declared) == len(set(declared)) == 31


def test_the_connection_test_refuses_discovery_when_the_key_sees_no_company(client, mocker):
    mocker.patch.object(client, "list_companies", return_value=[])
    page = mocker.patch.object(client, "list_collection_page", return_value=ISSUES_FLAT_RESPONSE)
    discovering = {"isFetch": "true", "fetch_all_companies": "true", "rate_limit_delay": "0", "preprocess_rule_script": "Off"}
    with pytest.raises(ASM.ConfigurationError, match="has access to no active company"):
        ASM.ConnectionTest(client, discovering).run()
    page.assert_not_called()
    mocker.patch.object(client, "list_companies", return_value=COMPANIES_RESPONSE["items"])
    assert ASM.ConnectionTest(client, discovering).run() == "ok"
    # The feed read goes to the first company the discovery would fetch.
    assert page.call_args.args == ("issues/updated", {"companyId": COMPANIES_RESPONSE["items"][0]["id"], "count": 1})


def test_an_unusable_request_delay_fails_the_connection_test_even_without_fetch(mocker):
    mocker.patch.object(ASM.ASMPoller, "send_request", return_value=COMPANIES_RESPONSE)
    mocker.patch.object(ASM.demisto, "error")
    results, errors = _run_main(mocker, "test-module", params={"rate_limit_delay": "soon"})
    refusal = "Failed to execute test-module. Error: `Delay between API requests (seconds)` must be a number; got 'soon'."
    assert errors.call_args.args[0] == refusal
    results.assert_not_called()


@pytest.mark.parametrize(
    "parameter,display_name", [("proxy", "Use system proxy settings"), ("insecure", "Trust any certificate (not secure)")]
)
def test_main_reports_an_unusable_transport_switch_by_its_name(mocker, parameter, display_name):
    mocker.patch.object(ASM.demisto, "error")
    results, errors = _run_main(mocker, "gibasm-list-companies", params={parameter: "maybe"})
    errors.assert_called_once_with(
        f"Failed to execute gibasm-list-companies. Error: `{display_name}` must be `true` or `false`; got 'maybe'."
    )
    results.assert_not_called()


@pytest.mark.parametrize("companies", ["{}", "[]", "[1]", '[{"client_id": "c1"}, "x"]'])
def test_a_bulk_create_takes_only_a_non_empty_array_of_objects(provisioning_commands, mocker, companies):
    create = mocker.patch.object(provisioning_commands.client, "create_companies_bulk")
    with pytest.raises(ASM.ConfigurationError, match="must be a JSON array of objects"):
        provisioning_commands.create_companies_bulk(
            ASM.CommandArgs({"companies": companies, "acknowledge_license_impact": "true"})
        )
    create.assert_not_called()


def test_a_report_served_as_text_is_saved_as_its_bytes(report_commands, mocker):
    mocker.patch.object(report_commands.client.poller, "send_request", return_value='{"score": 8.9}')
    file_entry = mocker.patch.object(ASM, "fileResult", return_value={"Type": 3})
    report_commands.get_report_by_id(ASM.CommandArgs({"report_id": "report-1", "as_file": "true"}))
    assert file_entry.call_args.args == ("GIB_ASM_report_report-1.json", b'{"score": 8.9}')


PLAN_REFUSALS = pytest.mark.parametrize(
    "params,message",
    [
        (
            {"rate_limit_delay": "soon", "collections_to_fetch": "nope", "fetch_all_companies": "maybe"},
            "Delay between API requests",
        ),
        ({"collections_to_fetch": "nope", "fetch_all_companies": "maybe"}, "Collections to fetch"),
        (
            {"collections_to_fetch": ["issues/updated", "leaks/updated"], "fetch_all_companies": "maybe"},
            "two incidents per credential leak",
        ),
        ({"fetch_all_companies": "maybe"}, "`Fetch every available company` must be `true` or `false`"),
    ],
    ids=["setting", "collections", "double-count", "discovery-switch"],
)


@PLAN_REFUSALS
def test_the_fetch_plan_reports_a_setting_then_the_collections_then_the_scope(params, message):
    with pytest.raises(ASM.ConfigurationError, match=message):
        ASM.FetchPlan.from_params(params)


@PLAN_REFUSALS
def test_the_connection_test_refuses_a_plan_as_the_fetch_does(client, mocker, params, message):
    """Both build the same plan, so the connection test names the setting the fetch would refuse first."""
    test, request = _connection_test(client, mocker, params)
    with pytest.raises(ASM.ConfigurationError, match=message):
        test.run()
    request.assert_not_called()


def test_the_fetch_plan_holds_what_the_instance_fetches():
    plan = ASM.FetchPlan.from_params({"companyId": "a, b", "collections_to_fetch": "assets/updated,issues/updated"})
    assert plan.collections == (ASM.Collection.ASSETS, ASM.Collection.ISSUES)
    assert plan.scope == ASM.CompanyScope(explicit=("a", "b"))
    assert plan.settings == ASM.FetchSettings.from_params({})


@pytest.mark.parametrize(
    "stored,expected_first,resume_at_second",
    [(None, "a/1", 1), (3, "b/2", 0), (-1, "b/2", 0), (5, "a/2", 2), (True, "a/1", 1), ("1", "a/1", 1)],
)
def test_targets_rotate_from_the_offset_the_last_fetch_stored(stored, expected_first, resume_at_second):
    """Only an integer is an offset; any other stored value starts at the first target."""
    rotation = ASM.TargetRotation.of(["a", "b"], ["1", "2"], stored)
    order = rotation.in_order()
    assert [str(target) for target in order[:1]] == [expected_first]
    assert sorted(map(str, order)) == ["a/1", "a/2", "b/1", "b/2"]
    assert rotation.offset_of(1) == resume_at_second


def test_a_cache_batch_reaches_the_shared_cache_only_when_published():
    shared = ASM.SeenCache({"company-a": {"record-1": f"aaaa:{TODAY - 1}"}})
    batch = ASM.SeenCacheBatch(shared, "company-a")
    assert batch.stage("record-1", f"bbbb:{TODAY}") == f"aaaa:{TODAY - 1}"
    assert batch.stage("record-1", f"cccc:{TODAY}") == f"bbbb:{TODAY}"
    assert batch.stage("record-2", f"dddd:{TODAY}") is None
    assert shared.entries == {"company-a": {"record-1": f"aaaa:{TODAY - 1}"}}
    batch.publish()
    assert shared.entries == {"company-a": {"record-1": f"cccc:{TODAY}", "record-2": f"dddd:{TODAY}"}}


def _incident_builder(cache, skip_updated_incidents):
    settings = _settings(skip_updated_incidents=skip_updated_incidents)
    return ASM.IncidentBuilder(ASM.IssueParser, DEFAULT_OPTIONS, settings, ASM.SeenCacheBatch(cache, "company-id-1"), TODAY)


def test_the_incident_builder_counts_a_record_without_an_id_apart_from_a_duplicate():
    """A duplicate is routine; a record without an ID means the response shape changed."""
    shared = ASM.SeenCache()
    builder = _incident_builder(shared, skip_updated_incidents=True)
    record = _issue_record()
    incident = builder.incident_for(record)
    assert set(incident) == {"name", "details", "labels", "severity", "rawJSON", "dbotMirrorId", "occurred"}
    assert json.loads(incident["rawJSON"]) == _fetched(ASM.IssueParser, record)
    assert builder.incident_for(record) is None
    assert builder.incident_for({**record, "id": "—"}) is None
    assert (builder.skipped_dedup, builder.skipped_no_id) == (1, 1)
    assert shared.entries == {}


def test_the_incident_builder_emits_every_record_when_deduplication_is_off():
    builder = _incident_builder(ASM.SeenCache(), skip_updated_incidents=False)
    assert builder.incident_for(_issue_record()) == builder.incident_for(_issue_record())
    assert builder.staged.entries == {}


def test_a_walk_advances_onto_the_cursor_a_page_hands_on():
    walk = ASM.WalkState(date_from="2025-01-01T00:00:00Z", full=False, cursor=1, pages=2)
    walk.advance(2, datetime(2025, 4, 16, 4, 13, 30, 500, tzinfo=UTC))
    assert (walk.cursor, walk.pages, walk.high) == (2, 3, "2025-04-16T04:13:30Z")
    walk.advance(3, None)
    assert (walk.cursor, walk.pages, walk.high) == (3, 4, None)


def test_the_progress_of_a_walk_keeps_the_newest_instant_capped_at_the_clock():
    walk = ASM.WalkState(date_from="2025-01-01T00:00:00Z", full=True, high="2025-04-01T00:00:00Z")
    progress = ASM.WalkProgress.of(walk, NOW)
    assert progress.high == datetime(2025, 4, 1, tzinfo=UTC)
    progress.observe(None)
    progress.observe(datetime(2025, 3, 1, tzinfo=UTC))
    assert progress.high == datetime(2025, 4, 1, tzinfo=UTC)
    progress.observe(datetime(2030, 1, 1, tzinfo=UTC))
    assert progress.high == progress.clock == datetime.fromtimestamp(NOW, tz=UTC)
    progress.advance("NEXT")
    assert (walk.cursor, walk.pages, walk.high) == ("NEXT", 1, ASM.FeedDate.format(progress.clock))


def test_a_company_discovery_is_paced_like_any_other_request(client, mocker):
    mocker.patch.object(client, "list_companies", return_value=[{"id": "company-a"}])
    last_run = {}
    discovering = _cycle(client, {"fetch_all_companies": "true"}, last_run)
    discovering.companies()
    assert discovering.pacer.sent == 1
    # The cached list and typed IDs cost no request.
    cached = _cycle(client, {"fetch_all_companies": "true"}, last_run)
    cached.companies()
    typed = _cycle(client, {"companyId": "company-b"}, last_run)
    typed.companies()
    assert (cached.pacer.sent, typed.pacer.sent) == (0, 0)


def test_the_fetch_paces_with_the_instance_delay(client):
    plan = ASM.FetchPlan.from_params({"rate_limit_delay": "2.5", "companyId": "a"})
    assert ASM.FetchCycle(client, plan, DEFAULT_OPTIONS, {}).pacer.delay == 2.5


def test_a_fetch_in_which_every_target_failed_still_hands_over_its_state(client, mocker):
    """The failure is reported last, after `lastRun` and the incidents are handed over."""
    mocker.patch.object(ASM.demisto, "error")
    mocker.patch.object(client, "create_collection_generator", side_effect=ASM.DemistoException("down"))
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={"kept": 1})
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    with pytest.raises(ASM.AsmError, match="^Every ASM fetch target failed in this iteration: company-a/issues/updated: down; "):
        _run_fetch_cycle(client, {"companyId": "company-a,company-b", "rate_limit_delay": "0"})
    set_last_run.assert_called_once_with({"kept": 1, ASM.LastRunKey.TARGET_OFFSET: 0})
    emitted.assert_called_once_with([])


def test_a_failed_fetch_leaves_its_position_to_the_next_one(client, mocker):
    """XSOAR keeps no `lastRun` of a fetch that fails; a target that fails slowly must not starve the one after it."""
    mocker.patch.object(ASM.demisto, "error")
    calls: list[str] = []

    def generator(collection_name, request_params, sequpdate):
        calls.append(request_params.company_id)
        if request_params.company_id == "company-a":
            raise ASM.DemistoException("hung")
        return _portions(ISSUES_RESPONSE)

    mocker.patch.object(client, "create_collection_generator", side_effect=generator)
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    mocker.patch.object(ASM.demisto, "setLastRun")
    mocker.patch.object(ASM.demisto, "incidents")
    params = {"companyId": "company-a,company-b", "rate_limit_delay": "0"}
    _monotonic(mocker, 0.0, 0.0, ASM.FetchCycle.TIME_ALLOWANCE_SECONDS + 1.0)
    with pytest.raises(ASM.AsmError, match="^Every ASM fetch target failed") as failed:
        _run_fetch_cycle(client, params)
    assert calls == ["company-a"]
    ASM.FetchStateStore.note_failure(f"Error: {failed.value}", NOW)

    _monotonic(mocker, 0.0)
    _run_fetch_cycle(client, params)
    assert calls == ["company-a", "company-b", "company-a"]
    assert "failed" not in ASM.FetchStateStore.load()


def test_the_position_in_last_run_applies_when_the_fetch_state_cannot_be_read(client, mocker):
    logged = mocker.patch.object(ASM.demisto, "error")
    mocker.patch.object(ASM.FetchStateStore, "load", side_effect=ValueError("no context"))
    cycle = _cycle(client, {"companyId": "company-a,company-b"}, {ASM.LastRunKey.TARGET_OFFSET: 1})
    assert cycle._stored_offset() == 1
    assert "the fetch state could not be read for the next target: no context" in logged.call_args.args[0]


@pytest.mark.parametrize(
    "state,expected", [({"next_offset": 1}, 0), ({"next_offset": 1, "failed": NOW}, 1), ({"failed": NOW}, 0)]
)
def test_the_position_in_the_fetch_state_applies_only_after_a_failed_fetch(client, integration_context, state, expected):
    integration_context[ASM.FetchStateStore.CONTEXT_KEY] = json.dumps(state)
    cycle = _cycle(client, {"companyId": "company-a,company-b"}, {ASM.LastRunKey.TARGET_OFFSET: 0})
    assert cycle._stored_offset() == expected


def test_a_fetch_that_started_no_target_does_not_fail(client, mocker):
    _monotonic(mocker, 0.0, ASM.FetchCycle.TIME_ALLOWANCE_SECONDS)
    debug = mocker.patch.object(ASM.demisto, "debug")
    set_last_run, emitted = _run_fetch_incidents(client, mocker, {"companyId": "company-a"})
    assert emitted.call_args.args[0] == []
    assert set_last_run.call_args.args[0] == {ASM.LastRunKey.TARGET_OFFSET: 0}
    logged = [call.args[0] for call in debug.call_args_list]
    assert "[GIBASM][fetch-incidents] time allowance reached before company-a/issues/updated; it goes first next time" in logged


@pytest.mark.parametrize(
    "pages,overrides,expected",
    [
        (
            [ISSUES_RESPONSE],
            {"max_requests": 3},
            "emitted=2 deduplicated=0 missing_id=0 filtered=0 budget_reached=False requests=1 full_walk=True "
            "completed=True stalled=False date_from=2025-01-01T00:00:00Z watermark=2025-04-16T04:13:30Z",
        ),
        (
            [ISSUES_RESPONSE, dict(ISSUES_RESPONSE, seqUpdate="SECOND")],
            {"max_requests": 1},
            "emitted=2 deduplicated=0 missing_id=0 filtered=0 budget_reached=False requests=1 full_walk=True "
            "completed=False stalled=False date_from=2025-01-01T00:00:00Z watermark=None",
        ),
        (
            [ISSUES_RESPONSE, dict(ISSUES_RESPONSE, seqUpdate="SECOND")],
            {"max_requests": 3, "max_incidents_per_fetch": 1},
            "emitted=2 deduplicated=0 missing_id=0 filtered=0 budget_reached=True requests=1 full_walk=True "
            "completed=False stalled=False date_from=2025-01-01T00:00:00Z watermark=None",
        ),
        (
            [ISSUES_RESPONSE, ISSUES_RESPONSE],
            {"max_requests": 3},
            "emitted=2 deduplicated=2 missing_id=0 filtered=0 budget_reached=False requests=2 full_walk=True "
            "completed=False stalled=True date_from=2025-01-01T00:00:00Z watermark=None",
        ),
    ],
    ids=["completed", "request-limit", "budget", "stalled"],
)
def test_the_summary_line_says_how_the_walk_stopped(client, mocker, pages, overrides, expected):
    debug = mocker.patch.object(ASM.demisto, "debug")
    mocker.patch.object(ASM.demisto, "error")
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(*pages))
    budget = ASM.FetchBudget(overrides.pop("max_incidents_per_fetch", 200))
    _fetcher(ASM.IssueFetcher, client, budget=budget, settings=_settings(first_fetch_time="2025-01-01", **overrides)).fetch()
    assert debug.call_args.args[0] == f"[GIBASM][fetch-incidents][company-id-1/issues/updated] {expected}"


def test_fetch_incidents_fails_when_every_target_failed(client, mocker):
    mocker.patch.object(ASM.demisto, "error")

    def generator(collection_name, request_params, sequpdate):
        raise ASM.DemistoException("down")

    with pytest.raises(ASM.DemistoException, match="Every ASM fetch target failed"):
        _run_fetch_incidents(client, mocker, {"companyId": "company-id-1"}, generator=generator)


def test_walk_state_round_trips_and_ignores_junk():
    walk = ASM.WalkState(
        date_from="2025-01-01T00:00:00Z", full=True, cursor=5, high="2025-04-16T04:13:30Z", pages=2, total=9, served=4
    )
    assert ASM.WalkState.from_dict(walk.as_dict()) == walk
    assert walk.truncated is True
    # A stored walk without a served count is not cut short.
    assert ASM.WalkState.from_dict({"date_from": "2025-01-01T00:00:00Z", "total": 9}).truncated is False
    assert ASM.WalkState.from_dict(None) is None
    assert ASM.WalkState.from_dict({"cursor": 1}) is None
    assert ASM.WalkState.from_dict({"date_from": "2025-01-01T00:00:00Z", "total": True}).total is None


XSOAR_6 = {"platform": "xsoar", "version": "6.10.0", "buildNumber": "1"}
XSOAR_8 = {"platform": "xsoar", "version": "8.9.0", "buildNumber": "1"}
XSIAM = {"platform": "x2", "version": "8.9.0", "buildNumber": "1"}
PLATFORM_XSIAM = {"platform": "unified_platform", "module": "x3", "version": "8.10.0", "buildNumber": "1"}
PLATFORM_AGENTIX = {"platform": "unified_platform", "module": "agentix", "version": "8.10.0", "buildNumber": "1"}
SEEN_ISSUES = ASM.IssueParser.SEEN_CACHE_KEY


def _once(**overrides):
    """Fetch settings with one alert per record, the delivery on Cortex XSIAM."""
    return _settings(delivery=ASM.IncidentDelivery.ONCE, **overrides)


@pytest.mark.parametrize(
    "version,expected",
    [
        (XSOAR_6, ASM.IncidentDelivery.UPDATES),
        (XSOAR_8, ASM.IncidentDelivery.UPDATES),
        (XSIAM, ASM.IncidentDelivery.ONCE),
        (PLATFORM_XSIAM, ASM.IncidentDelivery.ONCE),
        (PLATFORM_AGENTIX, ASM.IncidentDelivery.ONCE),
    ],
    ids=["xsoar-6", "xsoar-8", "xsiam", "platform-xsiam", "platform-agentix"],
)
def test_the_delivery_follows_the_platform(mocker, version, expected):
    """The pre-processing rule installs on Cortex XSOAR only."""
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=version)
    assert ASM.FetchSettings.from_params({}).delivery is expected


def test_the_delivery_on_a_hosted_cortex_xsoar_is_updates(mocker):
    """`xsoar_hosted` is a Cortex XSOAR (CommonServerPython `is_xsoar_hosted`), so the pre-processing rule runs there."""
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value={"platform": "xsoar_hosted", "version": "6.13.0"})
    assert ASM.FetchSettings.from_params({}).delivery is ASM.IncidentDelivery.UPDATES


def test_the_platform_is_read_without_the_platform_helpers_of_a_recent_base_pack(mocker, monkeypatch):
    """`is_platform` and the module-aware `is_xsiam` exist only in a recent CommonServerPython."""
    monkeypatch.delattr(ASM, "is_platform", raising=False)
    monkeypatch.delattr(ASM, "is_xsiam", raising=False)
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=PLATFORM_XSIAM)
    assert ASM.IncidentDelivery.of_platform() is ASM.IncidentDelivery.ONCE


@pytest.mark.parametrize(
    "version,by_the_platform",
    [
        (XSOAR_6, ASM.IncidentDelivery.UPDATES),
        (XSOAR_8, ASM.IncidentDelivery.UPDATES),
        ({"platform": "xsoar_hosted", "version": "6.13.0"}, ASM.IncidentDelivery.UPDATES),
        ({"version": "6.5.0", "buildNumber": "1"}, ASM.IncidentDelivery.UPDATES),
        (XSIAM, ASM.IncidentDelivery.ONCE),
        (PLATFORM_XSIAM, ASM.IncidentDelivery.ONCE),
        (PLATFORM_AGENTIX, ASM.IncidentDelivery.ONCE),
    ],
    ids=["xsoar-6", "xsoar-8", "xsoar-hosted", "no-platform", "xsiam", "platform-xsiam", "platform-agentix"],
)
@pytest.mark.parametrize(
    "setting,named",
    [
        (None, None),
        ("Automatic", None),
        ("Update incidents", ASM.IncidentDelivery.UPDATES),
        ("one alert per record", ASM.IncidentDelivery.ONCE),
    ],
    ids=["absent", "automatic", "update-incidents", "one-alert-per-record"],
)
def test_the_incident_delivery_setting_names_the_delivery_or_leaves_it_to_the_platform(
    mocker, version, by_the_platform, setting, named
):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=version)
    params = {} if setting is None else {"incident_delivery": setting}
    delivery = ASM.FetchSettings.from_params(params).delivery
    assert delivery is (named or by_the_platform)


@pytest.mark.parametrize("version", [XSOAR_8, XSIAM], ids=["xsoar", "xsiam"])
def test_one_alert_per_record_needs_a_lookback_on_every_platform_and_says_which_setting_asks_for_it(mocker, version):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=version)
    message = (
        "`Deduplication lookback (days)` must be 1 or greater with `Incident delivery` set to `One alert per record`, "
        "where the deduplication cache keeps each record to one alert; got 0."
    )
    with pytest.raises(ASM.ConfigurationError, match=f"^{re.escape(message)}$"):
        ASM.FetchSettings.from_params({"incident_delivery": "One alert per record", "dedup_lookback_days": "0"})


def test_updating_incidents_on_cortex_xsiam_lets_a_lookback_of_zero_turn_deduplication_off(mocker):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSIAM)
    settings = ASM.FetchSettings.from_params({"incident_delivery": "Update incidents", "dedup_lookback_days": "0"})
    assert (settings.delivery, settings.dedup_enabled) == (ASM.IncidentDelivery.UPDATES, False)


def test_one_alert_per_record_on_cortex_xsoar_keeps_the_cache_and_withholds_a_record_in_a_closing_status(client, mocker):
    """One alert per record behaves the same whether the setting or the platform chose it."""
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    params = {
        "companyId": "company-id-1",
        "max_fetch": "3",
        "incident_delivery": "One alert per record",
        "skip_updated_incidents": "false",
        "close_on_issue_statuses": "solved",
    }
    set_last_run, emitted = _run_fetch_incidents(client, mocker, params, generator=lambda **_: _portions(ISSUES_FLAT_RESPONSE))
    assert [incident["dbotMirrorId"] for incident in emitted.call_args.args[0]] == ["issue-id-1", "issue-id-3"]
    assert set(set_last_run.call_args.args[0][SEEN_ISSUES]["company-id-1"]) == {"issue-id-1", "issue-id-3"}


@pytest.mark.parametrize(
    "version,setting,line",
    [
        (XSOAR_8, "One alert per record", "platform=xsoar delivery=once"),
        (XSIAM, "Update incidents", "platform=x2 delivery=updates"),
    ],
    ids=["xsoar-one-alert-per-record", "xsiam-update-incidents"],
)
def test_the_fetch_logs_the_delivery_the_setting_names_beside_the_platform(client, mocker, version, setting, line):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=version)
    debug = mocker.patch.object(ASM.demisto, "debug")
    _run_fetch_incidents(client, mocker, {"companyId": "company-id-1", "incident_delivery": setting})
    assert f"[GIBASM][fetch-incidents] {line}" in [call.args[0] for call in debug.call_args_list]


def test_an_unknown_incident_delivery_is_refused_by_name_by_the_fetch_settings_and_the_connection_test(mocker):
    refusal = "Unknown `Incident delivery`: 'Sometimes'. Supported: automatic, one alert per record, update incidents."
    with pytest.raises(ASM.ConfigurationError, match=f"^{re.escape(refusal)}$"):
        ASM.FetchSettings.from_params({"incident_delivery": "Sometimes"})
    mocker.patch.object(ASM.ASMPoller, "send_request", return_value=COMPANIES_RESPONSE)
    mocker.patch.object(ASM.demisto, "error")
    params = {"companyId": "company-id-1", "isFetch": True, "incident_delivery": "Sometimes"}
    _, errors = _run_main(mocker, "test-module", params=params)
    assert refusal in errors.call_args.args[0]


@pytest.mark.parametrize(
    "version,line",
    [
        ({"version": "6.5.0", "buildNumber": "1"}, "platform=- delivery=updates"),
        (XSOAR_8, "platform=xsoar delivery=updates"),
        (XSIAM, "platform=x2 delivery=once"),
        (PLATFORM_XSIAM, "platform=unified_platform delivery=once"),
    ],
    ids=["no-platform", "xsoar-8", "xsiam", "platform-xsiam"],
)
def test_every_fetch_logs_the_platform_the_server_named_and_the_delivery_it_chose(client, mocker, version, line):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=version)
    debug = mocker.patch.object(ASM.demisto, "debug")
    _run_fetch_incidents(client, mocker, {"companyId": "company-id-1"})
    assert f"[GIBASM][fetch-incidents] {line}" in [call.args[0] for call in debug.call_args_list]


def test_on_xsiam_the_cache_is_used_whatever_skip_updated_incidents_says():
    assert _once(skip_updated_incidents=False).dedup_enabled is True
    assert _once(skip_updated_incidents=True).dedup_enabled is True


def test_on_xsiam_a_record_is_emitted_once_even_when_its_content_changes(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    settings = _once(skip_updated_incidents=False, max_requests=3)
    first_run, first = _fetcher(ASM.IssueFetcher, client, settings=settings).fetch()
    assert [incident["dbotMirrorId"] for incident in first] == ["issue-id-1", "issue-id-3", "issue-id-2"]
    assert set(first_run[SEEN_ISSUES]["company-id-1"]) == {"issue-id-1", "issue-id-3", "issue-id-2"}

    changed = [dict(record, body={**record["body"], "reason": "a new finding"}) for record in ISSUES_FLAT_RESPONSE["items"]]
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(dict(ISSUES_FLAT_RESPONSE, items=changed)))
    _, again = _fetcher(ASM.IssueFetcher, client, last_run=first_run, settings=settings).fetch()
    assert again == []


def test_on_xsiam_a_record_read_again_refreshes_its_entry(client, mocker):
    """A record that stays in the feed must never age out of the cache."""
    stale = {"company-id-1": {record["id"]: f"0000000000000000:{TODAY - 5}" for record in ISSUES_FLAT_RESPONSE["items"]}}
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, last_run={SEEN_ISSUES: stale}, settings=_once()).fetch()
    assert incidents == []
    assert next_run[SEEN_ISSUES] == _baseline_entries("company-id-1", ASM.IssueParser, *ISSUES_FLAT_RESPONSE["items"])


def test_on_xsiam_a_record_first_read_in_a_closing_status_is_neither_emitted_nor_cached(client, mocker):
    """On Cortex XSOAR the pre-processing rule drops such a record; here the fetch does."""
    settings = _once(policy=ASM.IncidentPolicy(close_issue_statuses=frozenset({"solved"})), max_requests=3)
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, settings=settings).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-1", "issue-id-3"]
    assert set(next_run[SEEN_ISSUES]["company-id-1"]) == {"issue-id-1", "issue-id-3"}

    reopened = [dict(record, status="Detected") for record in ISSUES_FLAT_RESPONSE["items"] if record["id"] == "issue-id-2"]
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(dict(ISSUES_FLAT_RESPONSE, items=reopened)))
    _, again = _fetcher(ASM.IssueFetcher, client, last_run=next_run, settings=settings).fetch()
    assert [incident["dbotMirrorId"] for incident in again] == ["issue-id-2"]


def test_on_xsiam_a_record_that_moved_into_a_closing_status_leaves_the_cache_and_alerts_again_when_active(client, mocker):
    """A solved finding that returns raises a new alert, as a new incident follows a closed one on Cortex XSOAR."""
    settings = _once(policy=ASM.IncidentPolicy(close_issue_statuses=frozenset({"solved"})), max_requests=3)
    cache = {"company-id-1": {"issue-id-2": f"0000000000000000:{TODAY - 5}", "issue-id-1": f"0000000000000000:{TODAY - 5}"}}
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    next_run, incidents = _fetcher(ASM.IssueFetcher, client, last_run={SEEN_ISSUES: cache}, settings=settings).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-3"]
    assert set(next_run[SEEN_ISSUES]["company-id-1"]) == {"issue-id-1", "issue-id-3"}

    reopened = [dict(record, status="Detected") for record in ISSUES_FLAT_RESPONSE["items"] if record["id"] == "issue-id-2"]
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(dict(ISSUES_FLAT_RESPONSE, items=reopened)))
    _, again = _fetcher(ASM.IssueFetcher, client, last_run=next_run, settings=settings).fetch()
    assert [incident["dbotMirrorId"] for incident in again] == ["issue-id-2"]


def test_a_released_entry_leaves_the_shared_cache_only_when_the_company_fetch_publishes():
    cache = ASM.SeenCache({"company-id-1": {"issue-id-1": "a:1", "issue-id-2": "b:1"}, "company-id-2": {"issue-id-1": "c:1"}})
    batch = ASM.SeenCacheBatch(cache, "company-id-1")
    batch.release("issue-id-1")
    assert batch.lookup("issue-id-1") is None
    assert cache.lookup("company-id-1", "issue-id-1") == "a:1"
    batch.publish()
    assert cache.entries == {"company-id-1": {"issue-id-2": "b:1"}, "company-id-2": {"issue-id-1": "c:1"}}

    batch = ASM.SeenCacheBatch(cache, "company-id-1")
    batch.release("issue-id-2")
    assert batch.stage("issue-id-2", "d:2") is None
    batch.publish()
    assert cache.entries["company-id-1"] == {"issue-id-2": "d:2"}

    batch = ASM.SeenCacheBatch(cache, "company-id-1")
    batch.release("issue-id-2")
    batch.publish()
    assert cache.entries == {"company-id-2": {"issue-id-1": "c:1"}}


def test_on_xsoar_a_record_first_read_in_a_closing_status_is_emitted_for_the_rule(client, mocker):
    settings = _settings(policy=ASM.IncidentPolicy(close_issue_statuses=frozenset({"solved"})))
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    _, incidents = _fetcher(ASM.IssueFetcher, client, settings=settings).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == ["issue-id-1", "issue-id-3", "issue-id-2"]


def test_on_xsiam_the_summary_line_counts_a_withheld_record_with_the_duplicates(client, mocker):
    debug = mocker.patch.object(ASM.demisto, "debug")
    settings = _once(first_fetch_time="2025-01-01", policy=ASM.IncidentPolicy(close_issue_statuses=frozenset({"solved"})))
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    _fetcher(ASM.IssueFetcher, client, settings=settings).fetch()
    assert debug.call_args.args[0].startswith(
        "[GIBASM][fetch-incidents][company-id-1/issues/updated] emitted=2 deduplicated=1 missing_id=0 filtered=0 "
        "budget_reached=False"
    )


@pytest.mark.parametrize("version", [XSIAM, PLATFORM_XSIAM, PLATFORM_AGENTIX], ids=["xsiam", "platform-xsiam", "agentix"])
def test_on_xsiam_a_lookback_of_zero_is_refused(mocker, version):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=version)
    message = r"^`Deduplication lookback \(days\)` must be 1 or greater on Cortex XSIAM and Cortex Platform, .*; got 0\.$"
    with pytest.raises(ASM.ConfigurationError, match=message):
        ASM.FetchSettings.from_params({"dedup_lookback_days": "0"})
    assert ASM.FetchSettings.from_params({"dedup_lookback_days": "3"}).dedup_lookback_days == 3


def test_on_xsoar_a_lookback_of_zero_turns_deduplication_off(mocker):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    assert ASM.FetchSettings.from_params({"dedup_lookback_days": "0"}).dedup_enabled is False


def test_on_xsiam_the_connection_test_and_the_fetch_refuse_a_lookback_of_zero(mocker):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSIAM)
    mocker.patch.object(ASM.ASMPoller, "send_request", return_value=COMPANIES_RESPONSE)
    mocker.patch.object(ASM.demisto, "error")
    params = {"companyId": "company-id-1", "dedup_lookback_days": "0"}
    _, errors = _run_main(mocker, "test-module", params={**params, "isFetch": True})
    assert "`Deduplication lookback (days)` must be 1 or greater on Cortex XSIAM" in errors.call_args.args[0]

    generator = mocker.patch.object(ASM.ASMPoller, "create_update_generator")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    _, errors = _run_main(mocker, "fetch-incidents", params=params)
    assert "`Deduplication lookback (days)` must be 1 or greater on Cortex XSIAM" in errors.call_args.args[0]
    generator.assert_not_called()
    emitted.assert_not_called()


def test_on_xsiam_the_fetch_keeps_the_cache_in_last_run(mocker):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSIAM)
    mocker.patch.object(ASM.ASMPoller, "create_update_generator", return_value=_portions(ISSUES_FLAT_RESPONSE))
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    emitted = mocker.patch.object(ASM.demisto, "incidents")
    _, errors = _run_main(mocker, "fetch-incidents", params={"companyId": "company-id-1", "skip_updated_incidents": "false"})
    errors.assert_not_called()
    assert len(emitted.call_args.args[0]) == 3
    assert set(set_last_run.call_args.args[0][SEEN_ISSUES]["company-id-1"]) == {"issue-id-1", "issue-id-3", "issue-id-2"}


@pytest.mark.parametrize(
    "value,expected",
    [
        ("CVE-2099-0001", ["CVE-2099-0001"]),
        ("cve-2099-0001", ["CVE-2099-0001"]),
        ("cve-2099-0001, CVE-2099-0003", ["CVE-2099-0001", "CVE-2099-0003"]),
        ("cve-2099-0001\ncve-2099-0001", ["CVE-2099-0001"]),
        (["CVE-2099-0002", "cve-2099-0001"], ["CVE-2099-0002", "CVE-2099-0001"]),
        ("\u2014", []),
        ("", []),
        (None, []),
        ("no identifier", []),
        ("CVE-20-1", []),
    ],
)
def test_cve_ids_are_read_in_the_form_the_cve_program_assigns(value, expected):
    assert ASM.RecordParser.render_cves(value) == expected


def test_a_vulnerability_issue_names_its_cves(options):
    assert ASM.IssueParser.parse(_vulnerability_issue_record("cve-2099-0001"), options)["cves"] == ["CVE-2099-0001"]
    assert ASM.IssueParser.parse(_issue_record(), options)["cves"] == []


def test_a_software_asset_names_the_cves_attributed_to_it(options):
    parsed = ASM.AssetParser.parse(_software_asset_record("cve-2099-0001, cve-2099-0002"), options)
    assert parsed["cves"] == ["CVE-2099-0001", "CVE-2099-0002"]
    assert parsed["software_vulnerabilities"] == "cve-2099-0001, cve-2099-0002"
    assert ASM.AssetParser.parse(_software_asset_record("\u2014"), options)["cves"] == []


def test_a_look_alike_domain_asset_names_its_domain(options):
    assert ASM.AssetParser.parse(_flat_asset_record("typosq"), options)["lookalike_domain"] == "example-anon1.example"
    for asset_type in ("ip", "ip_range", "domain"):
        assert ASM.AssetParser.parse(_flat_asset_record(asset_type), options)["lookalike_domain"] == ""


def test_a_leak_names_no_indicator_source(options):
    parsed = ASM.LeakParser.parse(_leak_issue_record(), options)
    assert "cves" not in parsed
    assert "lookalike_domain" not in parsed


def test_the_indicator_selection_is_read_from_the_instance():
    every = ASM.IndicatorSelection.from_params({"create_indicators": ["CVE", "Look-alike domain"]})
    assert every == _all_indicators()
    assert ASM.IndicatorSelection.from_params({"create_indicators": "cve"}).types == {ASM.IndicatorType.CVE}
    # An absent selection creates nothing; the YAML default is what selects.
    assert ASM.IndicatorSelection.from_params({}).types == frozenset()
    assert ASM.IndicatorSelection.from_params({"create_indicators": []}).types == frozenset()
    assert ASM.FetchSettings.from_params({"create_indicators": "Look-alike domain"}).extraction.types == {
        ASM.IndicatorType.LOOKALIKE_DOMAIN
    }
    with pytest.raises(ASM.ConfigurationError, match="Unknown `Create indicators` value"):
        ASM.IndicatorSelection.from_params({"create_indicators": "IP"})


@pytest.mark.parametrize(
    "types,cves,domain",
    [
        (set(ASM.IndicatorType), "CVE-2099-0001, CVE-2099-0002", "example-anon1.example"),
        ({ASM.IndicatorType.CVE}, "CVE-2099-0001, CVE-2099-0002", ""),
        ({ASM.IndicatorType.LOOKALIKE_DOMAIN}, "", "example-anon1.example"),
        (set(), "", ""),
    ],
    ids=["both", "cve", "look-alike-domain", "none"],
)
def test_the_fetch_stamps_the_indicator_sources_of_the_selected_types(client, mocker, types, cves, domain):
    """The CVE IDs are joined in sorted order, so a reordering by the API is not a change."""
    software = _software_asset_record("cve-2099-0002, cve-2099-0001")
    page = dict(ASSETS_FLAT_RESPONSE, items=[software, _flat_asset_record("typosq")])
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    settings = _settings(extraction=ASM.IndicatorSelection(frozenset(types)))
    _, incidents = _fetcher(ASM.AssetFetcher, client, settings=settings).fetch()
    records = {record["id"]: record for record in (json.loads(incident["rawJSON"]) for incident in incidents)}
    software, typosq = records["software-id-001"], records["typosq-id-001"]
    assert (software["indicator_cves"], software["indicator_lookalike_domain"]) == (cves, "")
    assert (typosq["indicator_cves"], typosq["indicator_lookalike_domain"]) == ("", domain)


def test_an_issue_carries_the_cve_stamp_and_a_leak_none(client, mocker):
    page = dict(ISSUES_FLAT_RESPONSE, items=[_vulnerability_issue_record("cve-2099-0001")])
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    _, issues = _fetcher(ASM.IssueFetcher, client, settings=_settings(extraction=_all_indicators())).fetch()
    issue = json.loads(issues[0]["rawJSON"])
    assert issue["indicator_cves"] == "CVE-2099-0001"
    assert "indicator_lookalike_domain" not in issue

    mocker.patch.object(client, "create_collection_generator", return_value=_portions(LEAKS_FLAT_RESPONSE))
    _, leaks = _fetcher(ASM.LeakFetcher, client, settings=_settings(extraction=_all_indicators())).fetch()
    assert leaks
    assert all("indicator_cves" not in json.loads(leak["rawJSON"]) for leak in leaks)


def test_a_command_output_carries_the_indicator_sources_not_the_stamps(asset_commands, mocker):
    page = dict(ASSETS_FLAT_RESPONSE, items=[_software_asset_record("cve-2099-0001"), _flat_asset_record("typosq")])
    mocker.patch.object(asset_commands.client, "list_collection_page", return_value=page)
    main, _ = asset_commands.list_assets(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert [(item["cves"], item["lookalike_domain"]) for item in main.outputs] == [
        (["CVE-2099-0001"], ""),
        ([], "example-anon1.example"),
    ]
    assert all("indicator_cves" not in item and "indicator_lookalike_domain" not in item for item in main.outputs)


def test_selecting_an_indicator_type_re_emits_the_records_that_carry_one(client, mocker):
    """The pre-processing rule then writes the new stamp to the record's open incident."""
    page = dict(ASSETS_FLAT_RESPONSE, items=[_software_asset_record("cve-2099-0001"), _flat_asset_record("ip")])
    cache = _seen("company-id-1", *(_fetched(ASM.AssetParser, record) for record in page["items"]))
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    _, incidents = _fetcher(
        ASM.AssetFetcher,
        client,
        last_run={ASM.AssetParser.SEEN_CACHE_KEY: cache},
        settings=_settings(extraction=_all_indicators()),
    ).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == ["software-id-001"]


def test_selecting_look_alike_domains_re_emits_the_look_alike_assets(client, mocker):
    page = dict(ASSETS_FLAT_RESPONSE, items=[_flat_asset_record("typosq"), _flat_asset_record("ip")])
    cache = _seen("company-id-1", *(_fetched(ASM.AssetParser, record) for record in page["items"]))
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    settings = _settings(extraction=ASM.IndicatorSelection(frozenset({ASM.IndicatorType.LOOKALIKE_DOMAIN})))
    _, incidents = _fetcher(ASM.AssetFetcher, client, last_run={ASM.AssetParser.SEEN_CACHE_KEY: cache}, settings=settings).fetch()
    assert [incident["dbotMirrorId"] for incident in incidents] == ["typosq-id-001"]


def test_the_command_outputs_declare_the_indicator_sources():
    def paths(command):
        return {output["contextPath"] for output in YML_COMMANDS[command]["outputs"]}

    assert "GIBASM.Issue.cves" in paths("gibasm-list-issues") & paths("gibasm-get-issue")
    assert {"GIBASM.Asset.cves", "GIBASM.Asset.lookalike_domain"} <= paths("gibasm-list-assets")


def _incident_types():
    directory = os.path.join(PACK_ROOT, "IncidentTypes")
    documents = (_load_pack_json(os.path.join("IncidentTypes", name)) for name in os.listdir(directory) if name.endswith(".json"))
    return {doc["name"]: doc for doc in documents}


CVE_EXTRACTION = {"extractAsIsIndicatorTypeId": "", "extractIndicatorTypesIDs": ["CVE"], "isExtractingAllIndicatorTypes": False}
DOMAIN_AS_IS = {"extractAsIsIndicatorTypeId": "Domain", "extractIndicatorTypesIDs": [], "isExtractingAllIndicatorTypes": False}


def test_the_incident_types_extract_cves_and_look_alike_domains_and_nothing_else():
    """Every other value a record names is the organization's own attack surface."""
    expected = {
        "GIB ASM Issue": {"gibasmcve": CVE_EXTRACTION},
        "GIB ASM Asset": {"gibasmcve": CVE_EXTRACTION, "gibasmlookalikedomain": DOMAIN_AS_IS},
        "GIB ASM Leak": {},
    }
    types = _incident_types()
    assert set(types) == set(expected)
    for name, doc in types.items():
        assert doc["extractSettings"] == {"fieldCliNameToExtractSettings": expected[name], "mode": "Specific"}, name


def test_a_field_an_incident_type_extracts_is_mapped_for_it_from_an_indicator_stamp_and_no_other_field_is():
    fields = _incident_fields()
    name_of = {doc["cliName"]: name for name, doc in fields.items()}
    stamps = {target for _, target in ASM.IndicatorSelection.STAMPS.values()}
    for incident_type, doc in _incident_types().items():
        mapping = _mapper()["mapping"][incident_type]["internalMapping"]
        extracted = {name_of[cli_name] for cli_name in doc["extractSettings"]["fieldCliNameToExtractSettings"]}
        stamped = {target for target, rule in mapping.items() if rule["simple"] in stamps}
        assert extracted == stamped, incident_type


def test_the_indicator_fields_of_an_asset_are_filled_by_a_software_asset_and_a_look_alike_domain():
    mapping = _mapper()["mapping"]["GIB ASM Asset"]["internalMapping"]
    software = _fetched(ASM.AssetParser, _software_asset_record("cve-2099-0001"), extraction=_all_indicators())
    typosq = _fetched(ASM.AssetParser, _flat_asset_record("typosq"), extraction=_all_indicators())
    assert software[mapping["GIB ASM CVE"]["simple"]] == "CVE-2099-0001"
    assert typosq[mapping["GIB ASM Look-alike Domain"]["simple"]] == "example-anon1.example"


def test_the_indicator_fields_are_short_text_and_kept_out_of_search():
    fields = _incident_fields()
    for name in ("GIB ASM CVE", "GIB ASM Look-alike Domain"):
        assert (fields[name]["type"], fields[name]["unsearchable"]) == ("shortText", True), name


def test_a_url_node_on_an_attribution_path_yields_no_identifier():
    path = ASM.AttributionPath.of([{"name": "https://portal.example.com", "type": "URL"}, {"name": "203.0.113.10", "type": "IP"}])
    assert path.iocs() == {"ips": ["203.0.113.10"], "domains": [], "certificates": []}


def test_no_command_or_playbook_output_is_a_url_list():
    outputs = {output["contextPath"] for command in YML_COMMANDS.values() for output in command.get("outputs") or []}
    assert not {path for path in outputs if path.endswith("urls")}
    for playbook in _playbooks().values():
        assert not {output["contextPath"] for output in playbook.get("outputs") or [] if output["contextPath"].endswith("urls")}


NONE_SELECTIONS = pytest.mark.parametrize(
    "parameter,display_name,read,other",
    [
        (
            "mask_registrant",
            "`Mask registrant data`",
            lambda params: ASM.RegistrantMask.from_setting(params.get("mask_registrant")).kinds,
            "Own domains",
        ),
        ("create_indicators", "`Create indicators`", lambda params: ASM.IndicatorSelection.from_params(params).types, "CVE"),
        (
            "close_on_issue_statuses",
            "`Close the incident when the issue is`",
            lambda params: ASM.IncidentPolicy.from_params(params).close_issue_statuses,
            "solved",
        ),
        (
            "close_on_asset_statuses",
            "`Close the incident when the asset is`",
            lambda params: ASM.IncidentPolicy.from_params(params).close_asset_statuses,
            "confirmed",
        ),
    ],
    ids=["mask-registrant", "create-indicators", "close-on-issue", "close-on-asset"],
)


@NONE_SELECTIONS
def test_none_alone_selects_nothing(parameter, display_name, read, other):
    """The server gives a cleared multi-select its default back, so `None` is how an instance selects nothing."""
    for selected in ("None", ["None"], "none"):
        assert read({parameter: selected}) == frozenset(), selected


@NONE_SELECTIONS
def test_none_beside_another_value_is_refused_by_the_name_of_the_setting(parameter, display_name, read, other):
    refusal = f"{display_name}: `None` selects nothing and cannot be combined with other values; got None, {other}."
    with pytest.raises(ASM.ConfigurationError, match=re.escape(refusal)):
        read({parameter: ["None", other]})


@NONE_SELECTIONS
def test_the_instance_offers_none_beside_the_values_of_the_setting(parameter, display_name, read, other):
    assert "None" in YML_PARAMETERS[parameter]["options"]
    assert "None" not in YML_PARAMETERS[parameter]["defaultvalue"].split(",")


def test_an_absent_registrant_selection_still_masks_the_look_alike_registrant_and_none_masks_nothing():
    assert ASM.RegistrantMask.from_setting(None).kinds == {LOOK_ALIKE_DOMAINS}
    assert ASM.ParseOptions.from_params({"mask_registrant": "None"}, BASE_URL).registrant.kinds == frozenset()


def test_the_connection_test_refuses_none_beside_another_value(mocker):
    send = mocker.patch.object(ASM.ASMPoller, "send_request", return_value=COMPANIES_RESPONSE)
    mocker.patch.object(ASM.demisto, "error")
    _, errors = _run_main(mocker, "test-module", params={"create_indicators": ["None", "CVE"]})
    assert "`Create indicators`: `None` selects nothing" in errors.call_args.args[0]
    send.assert_not_called()


def _connection_test(client, mocker, params):
    """The connection test of an instance with `params`, and a `Client.request` mock answering with the companies."""
    request = mocker.patch.object(client, "request", return_value=COMPANIES_RESPONSE)
    return ASM.ConnectionTest(client, params), request


@pytest.mark.parametrize("label", sorted(ASM.SeverityMap.RECORD_LABELS))
def test_every_severity_a_record_carries_can_be_overridden(label):
    assert ASM.SeverityMap.parse(f"{label}=informational").severity(label) == ASM.IncidentSeverity.INFO


def test_the_severity_labels_the_parsers_give_are_the_ones_an_override_may_name():
    labels = {record["severity_label"] for records in _fixture_records_by_incident_type().values() for record in records}
    labels |= {ASM.AssetParser.health_label(value) for value in ("clean", "has issues", "Low severity", "Critical severity")}
    assert labels <= ASM.SeverityMap.RECORD_LABELS


def test_an_override_may_name_a_severity_as_the_record_renders_it():
    assert ASM.SeverityMap.parse("Critical severity=high").severity("critical") == ASM.IncidentSeverity.HIGH


@pytest.mark.parametrize("override", ["informational=low", "serious=high", "unknown=1", "medium=low, info=low"])
def test_an_override_of_a_severity_no_record_carries_is_refused(client, mocker, override):
    label = override.rpartition(",")[2].partition("=")[0].strip()
    refusal = f"Invalid severity mapping entry: {label!r} is no severity an ASM record carries"
    with pytest.raises(ASM.ConfigurationError, match=re.escape(refusal)):
        ASM.SeverityMap.parse(override)
    test, request = _connection_test(client, mocker, {"severity_mapping": override})
    with pytest.raises(ASM.ConfigurationError, match=re.escape(refusal)):
        test.run()
    request.assert_not_called()


@pytest.mark.parametrize(
    "parameter,display_name,template",
    [
        ("issue_name_template", "Issue incident name template", "{title"),
        ("asset_name_template", "Asset incident name template", "{asset.missing}"),
        ("leak_name_template", "Leak incident name template", "{0} credentials"),
        ("portal_link_template", "Portal link template", "{base}/{nowhere}?id={id}"),
        ("portal_link_template", "Portal link template", "{base}/{section"),
    ],
)
def test_the_connection_test_refuses_a_template_that_cannot_be_rendered(client, mocker, parameter, display_name, template):
    """A fetch falls back to the built-in name, or to no link, without saying why."""
    assert YML_PARAMETERS[parameter]["display"] == display_name
    test, request = _connection_test(client, mocker, {parameter: template})
    with pytest.raises(ASM.ConfigurationError, match=re.escape(f"`{display_name}` cannot be rendered: ")):
        test.run()
    request.assert_not_called()


@pytest.mark.parametrize(
    "parameter,display_name,template,placeholder",
    [
        ("issue_name_template", "Issue incident name template", "{nosuchfield} on {asset}", "nosuchfield"),
        ("asset_name_template", "Asset incident name template", "{asset} {nosuch.name}", "nosuch"),
        ("leak_name_template", "Leak incident name template", "{nosuch[0]} {asset} {other}", "nosuch"),
    ],
)
def test_the_connection_test_refuses_a_name_template_that_names_no_field_of_the_record(
    client, mocker, parameter, display_name, template, placeholder
):
    """Such a placeholder would render empty on every record."""
    test, request = _connection_test(client, mocker, {parameter: template})
    with pytest.raises(ASM.ConfigurationError) as raised:
        test.run()
    assert str(raised.value) == f"`{display_name}` cannot be rendered: {{{placeholder}}} is not a placeholder."
    request.assert_not_called()


@pytest.mark.parametrize(
    "parser,items",
    [
        (ASM.IssueParser, ISSUES_FLAT_RESPONSE["items"] + ASM.FeedPage.flatten(ISSUES_RESPONSE["items"])),
        (ASM.AssetParser, ASSETS_FLAT_RESPONSE["items"] + ASM.FeedPage.flatten(ASSETS_RESPONSE["items"])),
        (ASM.LeakParser, LEAKS_FLAT_RESPONSE["items"] + ASM.FeedPage.flatten(LEAKS_RESPONSE["items"])),
    ],
    ids=["issues", "assets", "leaks"],
)
def test_a_name_template_may_name_every_field_a_record_of_its_collection_carries(parser, items):
    """The connection test checks a name template against the parser's sample record."""
    keys = {key for item in items for key in parser.parse(item, DEFAULT_OPTIONS)} - ASM.RecordParser.SET_AFTER_NAME
    assert keys <= set(parser.sample())
    ASM.NameTemplate(" ".join(f"{{{key}}}" for key in sorted(keys))).check(parser.NAME_DISPLAY, parser.sample())


@pytest.mark.parametrize("parser", ASM.PARSERS, ids=lambda parser: parser.COLLECTION)
@pytest.mark.parametrize("field", sorted(ASM.RecordParser.SET_AFTER_NAME))
def test_a_name_template_cannot_name_a_field_set_after_the_name(parser, field):
    """The name and the summary do not exist yet when the name is rendered."""
    with pytest.raises(ASM.ConfigurationError, match=rf"\{{{field}\}} is not a placeholder"):
        ASM.NameTemplate(f"{{{field}}} - {{asset}}").check(parser.NAME_DISPLAY, parser.sample())


def test_a_name_template_is_checked_by_the_root_of_an_attribute_or_an_index():
    sample = ASM.IssueParser.sample()
    ASM.NameTemplate("{id[0]} {company_id[0]}").check("`Issue incident name template`", sample)
    with pytest.raises(ASM.ConfigurationError) as raised:
        ASM.NameTemplate("{asset.x}").check("`Issue incident name template`", sample)
    assert str(raised.value) == "`Issue incident name template` cannot be rendered: {asset.x} is not a placeholder."


@pytest.mark.parametrize(
    "template,reason",
    [
        ("{asset.name}", "{asset.name} is not a placeholder"),
        ("{asset[0]} on {id}", "{asset[0]} is not a placeholder"),
        ("{cloud_info[provider]}", "{cloud_info[provider]} is not a placeholder"),
        ("{0} credentials", "{0} is not a placeholder"),
        ("{} credentials", "{} is not a placeholder"),
        ("{asset:d}", "{asset:d} is not a placeholder"),
        ("{asset!x}", "{asset!x} is not a placeholder"),
        ("{nosuch.name} {asset}", "{nosuch} is not a placeholder"),
        ("{title", "a `{` or `}` is unpaired"),
        ("asset}", "a `{` or `}` is unpaired"),
        ("{as{set}", "a `{` or `}` is unpaired"),
    ],
)
def test_a_template_that_cannot_be_rendered_is_refused_in_the_terms_of_the_setting_never_in_python_s(template, reason):
    """`string index out of range` or `'str' object has no attribute 'name'` says nothing to whoever typed the template."""
    with pytest.raises(ASM.ConfigurationError) as raised:
        ASM.NameTemplate(template).check("`Issue incident name template`", ASM.IssueParser.sample())
    assert str(raised.value) == f"`Issue incident name template` cannot be rendered: {reason}."
    for python_s_words in ("object has no attribute", "out of range", "expected '}'", "encountered", "Unknown", "indices"):
        assert python_s_words not in str(raised.value)


@pytest.mark.parametrize(
    "template,reason",
    [
        ("{base}/{nowhere}?id={id}", "{nowhere} is not a placeholder"),
        ("{base.host}/{id}", "{base.host} is not a placeholder"),
        ("{base}/{section", "a `{` or `}` is unpaired"),
    ],
)
def test_a_portal_link_template_that_cannot_be_rendered_is_refused_in_the_same_terms(template, reason):
    with pytest.raises(ASM.ConfigurationError) as raised:
        ASM.PortalLink(base_url=BASE_URL, template=template).check()
    assert str(raised.value) == f"`Portal link template` cannot be rendered: {reason}."
    ASM.PortalLink(base_url=BASE_URL, template="").check()
    ASM.PortalLink(base_url=BASE_URL).check()


@pytest.mark.parametrize(
    "parameter,template",
    [
        ("issue_name_template", "{severity_label} | {category} | {asset} ({company_name})"),
        ("asset_name_template", "{company_name}: new {type} {asset}"),
        ("leak_name_template", "{count} credentials leaked - {asset}"),
        ("portal_link_template", ASM.PortalLink.DEFAULT_TEMPLATE),
        ("portal_link_template", ""),
    ],
)
def test_the_connection_test_accepts_the_templates_the_settings_suggest(client, mocker, parameter, template):
    test, _ = _connection_test(client, mocker, {parameter: template})
    assert test.run() == "ok"


@pytest.mark.parametrize("parameter", sorted(name for name, spec in YML_PARAMETERS.items() if spec["type"] == 8))
def test_the_connection_test_refuses_a_switch_that_is_neither_true_nor_false(client, mocker, parameter):
    params = {parameter: "maybe", "companyId": "company-id-1"}
    test, request = _connection_test(client, mocker, params)
    with pytest.raises(
        ASM.ConfigurationError,
        match=re.escape(f"`{YML_PARAMETERS[parameter]['display']}` must be `true` or `false`; got 'maybe'."),
    ):
        test.run()
    request.assert_not_called()


def test_the_requests_per_fetch_are_the_values_the_instance_offers():
    offered = YML_PARAMETERS["max_fetch"]["options"]
    assert offered == [str(number) for number in range(1, ASM.FetchSettings.MAX_REQUESTS_PER_FETCH + 1)]
    for value in offered:
        assert ASM.FetchSettings.from_params({"max_fetch": value}).max_requests == int(value)


@pytest.mark.parametrize("value", ["7", "100"])
def test_requests_per_fetch_above_what_the_instance_offers_are_refused_even_without_fetch(client, mocker, value):
    refusal = f"`Number of API requests per fetch` must be 1..6; got {value}."
    with pytest.raises(ASM.ConfigurationError, match=re.escape(refusal)):
        ASM.FetchSettings.from_params({"max_fetch": value})
    test, request = _connection_test(client, mocker, {"max_fetch": value})
    with pytest.raises(ASM.ConfigurationError, match=re.escape(refusal)):
        test.run()
    request.assert_not_called()


@pytest.mark.parametrize("url", ["http://asm.group-ib.com", "asm.group-ib.com", "ftp://asm.group-ib.com/api/v1"])
def test_a_url_that_is_not_https_is_refused_before_any_request(mocker, url):
    """The API key travels with every request; `Trust any certificate (not secure)` relaxes only the certificate check."""
    refusal = f"`GIB ASM URL` must be an https:// URL; got {url!r}."
    with pytest.raises(ASM.ConfigurationError, match=re.escape(refusal)):
        ASM.ConnectionSettings.from_params({"url": url, "insecure": True})
    send = mocker.patch.object(ASM.ASMPoller, "send_request", return_value=COMPANIES_RESPONSE)
    mocker.patch.object(ASM.demisto, "error")
    _, errors = _run_main(mocker, "test-module", params={"url": url})
    assert refusal in errors.call_args.args[0]
    send.assert_not_called()


def test_an_https_url_in_any_letter_case_is_accepted():
    assert ASM.ConnectionSettings.from_params({"url": "HTTPS://asm.group-ib.com/api/v1"}).base_url == "HTTPS://asm.group-ib.com"


def test_the_connection_test_reads_one_record_of_the_first_target_of_a_fetching_instance(client, mocker):
    """A key that lists the companies but reaches no feed fails the test, not the first fetch."""
    send = mocker.patch.object(client.poller, "send_request", side_effect=[COMPANIES_RESPONSE, ASSETS_FLAT_RESPONSE])
    reachable, second = (company["id"] for company in COMPANIES_RESPONSE["items"][:2])
    params = {
        "isFetch": "true",
        "companyId": f"{reachable}, {second}",
        "rate_limit_delay": "0",
        "preprocess_rule_script": "Off",
    }
    assert ASM.ConnectionTest(client, {**params, "collections_to_fetch": ["assets/updated", "issues/updated"]}).run() == "ok"
    assert send.call_count == 2
    assert send.call_args.kwargs["endpoint"] == "api/v1/assets/updated"
    assert send.call_args.kwargs["json"] == {"companyId": reachable, "count": 1}

    send = mocker.patch.object(client.poller, "send_request", return_value=COMPANIES_RESPONSE)
    assert ASM.ConnectionTest(client, {"companyId": reachable}).run() == "ok"
    assert send.call_count == 1


def test_the_connection_test_paces_its_two_requests(client, mocker):
    """The API allows one request per second."""
    sleep = mocker.patch.object(ASM.time, "sleep")
    mocker.patch.object(client.poller, "send_request", side_effect=[COMPANIES_RESPONSE, ISSUES_FLAT_RESPONSE])
    reachable = COMPANIES_RESPONSE["items"][0]["id"]
    params = {"isFetch": "true", "companyId": reachable, "rate_limit_delay": "2.5", "preprocess_rule_script": "Off"}
    assert ASM.ConnectionTest(client, params).run() == "ok"
    assert sleep.call_args_list == [mocker.call(2.5)]


def test_the_connection_test_fails_when_the_key_cannot_read_the_feed_it_would_fetch(client, mocker):
    forbidden = ASM.ConnectionException("HTTP 403: Something is wrong with your account.")
    mocker.patch.object(client.poller, "send_request", side_effect=[COMPANIES_RESPONSE, forbidden])
    server = mocker.patch.object(ASM.demisto, "internalHttpRequest")
    reachable = COMPANIES_RESPONSE["items"][0]["id"]
    with pytest.raises(ASM.ApiError) as raised:
        ASM.ConnectionTest(client, {"isFetch": "true", "companyId": reachable, "rate_limit_delay": "0"}).run()
    assert str(raised.value).startswith(
        f"The API key lists the companies but cannot read `issues/updated` for company {reachable}, the first target of "
        "the fetch: ASM POST api/v1/issues/updated failed: HTTP 403: Something is wrong with your account. On the ASM API "
        "a 403 usually means a company ID this account cannot see"
    )
    # The rule is checked only once the feed is known to be readable.
    server.assert_not_called()


RULE_SCRIPT_ID = "script-uuid-1"
FOUND_SCRIPT = (200, {"scripts": [{"id": RULE_SCRIPT_ID, "name": "GIBASMIncidentUpdate"}]})
SAVED = (200, [])
RULES_NOT_READ = (
    "The pre-processing rules could not be read (GET /preprocess/rules{status}); press Test as a user who may read the "
    "Pre-Process Rules settings, check the rule `GIB ASM Rule All Types` by hand, or set `Pre-processing rule script` to `Off`."
)


ABSENT = object()


def _installed_rule(**changes):
    """The pack's rule as the server lists it after an installation left its script ID empty; `ABSENT` drops a key."""
    directory = os.path.join(PACK_ROOT, "PreProcessRules")
    [filename] = os.listdir(directory)
    rule = {**_load_pack_json(os.path.join("PreProcessRules", filename)), "scriptID": "", **changes}
    return {key: value for key, value in rule.items() if value is not ABSENT}


def _fetching(**params):
    """Parameters of an instance that fetches one reachable company with no request delay."""
    return {"isFetch": "true", "companyId": COMPANIES_RESPONSE["items"][0]["id"], "rate_limit_delay": "0", **params}


def _rules_answering(*rules):
    return (200, [{"name": "Another rule", "action": "drop", "enabled": True}, *rules])


def _server(mocker, answers):
    """`demisto.internalHttpRequest` answering each (method, uri) with a status and a body; anything else with a 404."""

    def request(method, uri, body=None):
        status, answer = answers.get((method, uri), (404, "not found"))
        if isinstance(answer, Exception):
            raise answer
        return {"statusCode": status, "body": answer if isinstance(answer, str) else json.dumps(answer)}

    return mocker.Mock(side_effect=request)


def _requests(server):
    return [(call.args[0], call.args[1], json.loads(call.args[2]) if call.args[2] else None) for call in server.call_args_list]


def _rule_check(mocker, answers, choice=ASM.RuleScriptChoice.FILL_IN, version=XSOAR_8):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=version)
    server = _server(mocker, answers)
    return ASM.PreProcessRuleCheck(choice, server), server


@pytest.mark.parametrize("script_id", ["", None, ABSENT], ids=["empty", "null", "absent"])
def test_the_connection_test_selects_the_script_of_the_rule_an_installation_left_without_it(client, mocker, script_id):
    """The server lists a rule without its script with an empty, a null or no `scriptID`."""
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    server = mocker.patch.object(
        ASM.demisto,
        "internalHttpRequest",
        new=_server(
            mocker,
            {
                ("GET", "/preprocess/rules"): _rules_answering(_installed_rule(scriptID=script_id)),
                ("POST", "/automation/search"): FOUND_SCRIPT,
                ("POST", "/preprocess/rule"): SAVED,
            },
        ),
    )
    debug = mocker.patch.object(ASM.demisto, "debug")
    test, _ = _connection_test(client, mocker, _fetching(preprocess_rule_script="Fill in"))
    assert test.run() == "ok"
    assert _requests(server) == [
        ("GET", "/preprocess/rules", None),
        ("POST", "/automation/search", {"page": 0, "size": 1, "query": 'id:"GIBASMIncidentUpdate"'}),
        ("POST", "/preprocess/rule", {**_installed_rule(scriptID=script_id), "scriptID": RULE_SCRIPT_ID, "version": -1}),
    ]
    debug.assert_any_call(
        "[GIBASM][test-module] selected GIBASMIncidentUpdate as the script of the pre-processing rule `GIB ASM Rule All Types`"
    )


@pytest.mark.parametrize("params", [{}, {"preprocess_rule_script": "Report"}], ids=["default", "report"])
def test_the_connection_test_only_reports_the_rule_without_its_script_unless_asked_to_fill_it_in(client, mocker, params):
    rules = {("GET", "/preprocess/rules"): _rules_answering(_installed_rule())}
    server = mocker.patch.object(ASM.demisto, "internalHttpRequest", new=_server(mocker, rules))
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    test, _ = _connection_test(client, mocker, _fetching(**params))
    with pytest.raises(ASM.ConfigurationError) as raised:
        test.run()
    assert str(raised.value) == (
        "The pre-processing rule `GIB ASM Rule All Types` has no script, so it drops no duplicate. Open the rule in the "
        "Pre-Process Rules settings and select `GIBASMIncidentUpdate`, or set `Pre-processing rule script` to `Fill in`."
    )
    assert [method for method, _, _ in _requests(server)] == ["GET"]


def test_the_test_of_an_instance_that_does_not_fetch_fills_the_script_in_so_that_fetch_can_be_enabled_later(client, mocker):
    answers = {
        ("GET", "/preprocess/rules"): _rules_answering(_installed_rule()),
        ("POST", "/automation/search"): FOUND_SCRIPT,
        ("POST", "/preprocess/rule"): SAVED,
    }
    server = mocker.patch.object(ASM.demisto, "internalHttpRequest", new=_server(mocker, answers))
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    test, _ = _connection_test(client, mocker, {"preprocess_rule_script": "Fill in"})
    assert test.run() == "ok"
    assert [(method, uri) for method, uri, _ in _requests(server)] == [
        ("GET", "/preprocess/rules"),
        ("POST", "/automation/search"),
        ("POST", "/preprocess/rule"),
    ]


@pytest.mark.parametrize("fetches", [True, False], ids=["fetching", "commands-only"])
@pytest.mark.parametrize("script_id", ["", RULE_SCRIPT_ID], ids=["no-script", "has-its-script"])
def test_with_the_default_setting_nothing_writes_to_the_pre_processing_rule(
    client, mocker, integration_context, fetches, script_id
):
    """The server would let every write through here; the connection test, the command and the fetch send none."""
    answers = {
        ("GET", "/preprocess/rules"): _rules_answering(_installed_rule(scriptID=script_id)),
        ("POST", "/automation/search"): FOUND_SCRIPT,
        ("POST", "/preprocess/rule"): SAVED,
    }
    server = mocker.patch.object(ASM.demisto, "internalHttpRequest", new=_server(mocker, answers))
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    mocker.patch.object(ASM.demisto, "debug")
    mocker.patch.object(ASM.demisto, "error")
    params = _fetching() if fetches else {}
    test, _ = _connection_test(client, mocker, params)
    if fetches and not script_id:
        with pytest.raises(ASM.ConfigurationError):
            test.run()
    else:
        assert test.run() == "ok"
    _run_main(mocker, RULE_COMMAND, params=params)
    check = ASM.PreProcessRuleCheck.from_params(params, log_tag=FETCH_TAG)
    if script_id:
        check.at_fetch({}, NOW)
    else:
        with pytest.raises(ASM.ConfigurationError):
            check.at_fetch({}, NOW)
    sent = [(method, uri) for method, uri, _ in _requests(server)]
    assert sent.count(("GET", "/preprocess/rules")) == 3
    assert ("POST", "/preprocess/rule") not in sent


@pytest.mark.parametrize(
    "choice,answers",
    [
        ("Fill in", {}),
        ("Fill in", {("GET", "/preprocess/rules"): _rules_answering(_installed_rule())}),
        ("Report", {("GET", "/preprocess/rules"): _rules_answering(_installed_rule())}),
    ],
    ids=["rules-not-read", "script-not-found", "report"],
)
def test_the_test_of_an_instance_that_does_not_fetch_passes_whatever_the_rule_check_finds(client, mocker, choice, answers):
    """A commands-only instance needs no rule; its fetch checks the rule again once fetch is enabled."""
    mocker.patch.object(ASM.demisto, "internalHttpRequest", new=_server(mocker, answers))
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    debug = mocker.patch.object(ASM.demisto, "debug")
    test, _ = _connection_test(client, mocker, {"preprocess_rule_script": choice})
    assert test.run() == "ok"
    assert any(
        call.args[0].startswith("[GIBASM][test-module] the instance does not fetch, so the test goes on: ")
        for call in debug.call_args_list
    )


def test_the_test_of_an_instance_that_does_not_fetch_leaves_the_rule_alone_where_each_record_raises_one_alert(client, mocker):
    server = mocker.patch.object(ASM.demisto, "internalHttpRequest", new=_server(mocker, {}))
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    test, _ = _connection_test(client, mocker, {"incident_delivery": "One alert per record"})
    assert test.run() == "ok"
    server.assert_not_called()


FETCH_TAG = "[GIBASM][fetch-incidents]"


def _fetch_rule_check(mocker, answers, choice=ASM.RuleScriptChoice.FILL_IN):
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    server = _server(mocker, answers)
    return ASM.PreProcessRuleCheck(choice, server, log_tag=FETCH_TAG), server


def test_a_fetch_selects_the_script_of_a_rule_left_without_it_and_looks_again_on_its_next_run(mocker):
    answers = {
        ("GET", "/preprocess/rules"): _rules_answering(_installed_rule()),
        ("POST", "/automation/search"): FOUND_SCRIPT,
        ("POST", "/preprocess/rule"): SAVED,
    }
    check, server = _fetch_rule_check(mocker, answers)
    debug = mocker.patch.object(ASM.demisto, "debug")
    last_run: dict = {}
    check.at_fetch(last_run, NOW)
    assert [method for method, _, _ in _requests(server)] == ["GET", "POST", "POST"]
    assert last_run == {ASM.LastRunKey.RULE_CHECKED: NOW, ASM.LastRunKey.RULE_STATE: "checked"}
    debug.assert_any_call(
        f"{FETCH_TAG} selected GIBASMIncidentUpdate as the script of the pre-processing rule `GIB ASM Rule All Types`"
    )
    check.at_fetch(last_run, NOW + 60)
    assert len(server.call_args_list) == 6
    assert last_run[ASM.LastRunKey.RULE_CHECKED] == NOW + 60


@pytest.mark.parametrize(
    "choice,answers,message",
    [
        (
            ASM.RuleScriptChoice.FILL_IN,
            {("GET", "/preprocess/rules"): _rules_answering(_installed_rule())},
            "The pre-processing rule `GIB ASM Rule All Types` has no script, so it drops no duplicate, and the fetch could not "
            "select `GIBASMIncidentUpdate` in it. Press Test on the instance, or open the rule in the Pre-Process Rules "
            "settings and select the script. No incident is fetched until the rule has its script.",
        ),
        (
            ASM.RuleScriptChoice.FILL_IN,
            {
                ("GET", "/preprocess/rules"): _rules_answering(_installed_rule()),
                ("POST", "/automation/search"): FOUND_SCRIPT,
                ("POST", "/preprocess/rule"): (403, "forbidden"),
            },
            "The pre-processing rule `GIB ASM Rule All Types` has no script, so it drops no duplicate, and the fetch could not "
            "select `GIBASMIncidentUpdate` in it. Press Test on the instance, or open the rule in the Pre-Process Rules "
            "settings and select the script. No incident is fetched until the rule has its script.",
        ),
        (
            ASM.RuleScriptChoice.REPORT,
            {("GET", "/preprocess/rules"): _rules_answering(_installed_rule())},
            "The pre-processing rule `GIB ASM Rule All Types` has no script, so it drops no duplicate. Open the rule in the "
            "Pre-Process Rules settings and select `GIBASMIncidentUpdate`, or set `Pre-processing rule script` to `Fill in`. "
            "No incident is fetched until the rule has its script.",
        ),
    ],
    ids=["script-not-found", "rule-not-saved", "report"],
)
def test_a_fetch_stops_while_the_rule_has_no_script_and_checks_again_at_the_next_fetch(mocker, choice, answers, message):
    check, server = _fetch_rule_check(mocker, answers, choice)
    last_run: dict = {}
    with pytest.raises(ASM.ConfigurationError) as raised:
        check.at_fetch(last_run, NOW)
    assert str(raised.value) == message
    assert last_run == {}


UNREADABLE_RULES = [
    ({}, ", HTTP 404"),
    ({("GET", "/preprocess/rules"): (403, "forbidden")}, ", HTTP 403"),
    ({("GET", "/preprocess/rules"): RuntimeError("no user")}, ""),
]


def _command_checked_the_rule(integration_context, version=ASM.PACK_VERSION, at=NOW - 600):
    integration_context[ASM.PreProcessRuleCheck.CONFIRMED_KEY] = json.dumps({"version": version, "at": at})


@pytest.mark.parametrize("answers,status", UNREADABLE_RULES, ids=["not-found", "forbidden", "call-fails"])
def test_a_fetch_that_cannot_read_the_rules_stops_until_the_rule_command_has_checked_the_rule(mocker, answers, status):
    """A fetch runs without a user, and the server may not let it read the rules; nobody then knows that the rule
    has its script."""
    check, server = _fetch_rule_check(mocker, answers)
    mocker.patch.object(ASM.demisto, "debug")
    last_run: dict = {}
    for _ in range(2):
        with pytest.raises(ASM.ConfigurationError) as raised:
            check.at_fetch(last_run, NOW)
    assert str(raised.value) == (
        f"The fetch could not read the pre-processing rules (GET /preprocess/rules{status}), and "
        "`gibasm-check-preprocessing-rule` has not checked the rule `GIB ASM Rule All Types` under this version of the "
        "pack; without its script the rule drops no duplicate. Run `!gibasm-check-preprocessing-rule` on this instance in "
        "the War Room, as a user who may read the Pre-Process Rules settings: it checks the rule as the connection test "
        "does and lets the fetch go on. If it cannot read the rules either, check under Pre-Process Rules that the rule has "
        "its script, then set `Pre-processing rule script` to `Off`. No incident is fetched until the rule has its script."
    )
    assert last_run == {}
    assert len(server.call_args_list) == 2


@pytest.mark.parametrize("answers,status", UNREADABLE_RULES, ids=["not-found", "forbidden", "call-fails"])
def test_a_fetch_that_cannot_read_the_rules_goes_on_after_the_rule_command_checked_the_rule_under_this_version(
    mocker, integration_context, answers, status
):
    _command_checked_the_rule(integration_context)
    check, server = _fetch_rule_check(mocker, answers)
    debug = mocker.patch.object(ASM.demisto, "debug")
    error = mocker.patch.object(ASM.demisto, "error")
    last_run: dict = {}
    check.at_fetch(last_run, NOW)
    assert last_run == {
        ASM.LastRunKey.RULE_CHECKED: NOW,
        ASM.LastRunKey.RULE_STATE: "checked by gibasm-check-preprocessing-rule",
    }
    debug.assert_any_call(
        f"{FETCH_TAG} the pre-processing rules could not be read (GET /preprocess/rules{status}); "
        "gibasm-check-preprocessing-rule checked the rule under this version"
    )
    error.assert_not_called()
    check.at_fetch(last_run, NOW + 60)
    assert len(server.call_args_list) == 2
    assert last_run[ASM.LastRunKey.RULE_CHECKED] == NOW + 60


@pytest.mark.parametrize(
    "kept",
    [
        json.dumps({"version": "0.9.0", "at": NOW}),
        json.dumps({"version": ASM.PACK_VERSION}),
        json.dumps({"version": ASM.PACK_VERSION, "at": True}),
        json.dumps(["not", "a", "note"]),
        "not json",
        7,
    ],
    ids=["another-version", "no-time", "time-not-a-number", "a-list", "not-json", "not-text"],
)
def test_a_check_by_another_version_of_the_pack_or_a_note_of_another_shape_does_not_count(mocker, integration_context, kept):
    """An update of the pack can empty the rule's script, so a test before the update says nothing about it."""
    integration_context[ASM.PreProcessRuleCheck.CONFIRMED_KEY] = kept
    assert ASM.PreProcessRuleCheck.confirmed_at() is None
    check, _ = _fetch_rule_check(mocker, {})
    mocker.patch.object(ASM.demisto, "debug")
    with pytest.raises(ASM.ConfigurationError, match="`gibasm-check-preprocessing-rule` has not checked the rule"):
        check.at_fetch({}, NOW)


def test_the_pack_version_in_the_code_is_at_most_the_pack_s_own():
    """A release bumps both; demisto/content's automatic docker bumps raise `currentVersion` alone."""

    def version(text):
        return tuple(int(part) for part in text.split("."))

    assert version(_load_pack_json("pack_metadata.json")["currentVersion"]) >= version(ASM.PACK_VERSION)


def _script_running_as(run_as):
    return (200, {"scripts": [{"id": RULE_SCRIPT_ID, "name": "GIBASMIncidentUpdate", "runAs": run_as}]})


@pytest.mark.parametrize(
    "run_as,rule,refused",
    [
        ("DBotWeakRole", _installed_rule(scriptID=RULE_SCRIPT_ID), True),
        ("DBotRole", _installed_rule(scriptID=RULE_SCRIPT_ID), False),
        ("CTI-Analyst-L1", _installed_rule(scriptID=RULE_SCRIPT_ID), False),
        (None, _installed_rule(scriptID=RULE_SCRIPT_ID), False),
        ("DBotWeakRole", _installed_rule(scriptID=RULE_SCRIPT_ID, enabled=False), False),
        ("DBotWeakRole", _installed_rule(scriptID="another-script", scriptName="AnotherScript"), False),
    ],
    ids=["limited-user", "dbot-role", "a-role", "not-said", "rule-disabled", "another-script"],
)
@pytest.mark.parametrize("command", ["test-module", "gibasm-check-preprocessing-rule"])
def test_a_rule_script_that_runs_as_limited_user_is_refused_with_the_steps_to_change_it(
    mocker, integration_context, run_as, rule, refused, command
):
    """Limited User does not read incidents that carry roles, so their records open duplicates."""
    answers = {
        ("GET", "/preprocess/rules"): _rules_answering(rule),
        ("POST", "/automation/search"): _script_running_as(run_as),
    }
    mocker.patch.object(ASM.demisto, "internalHttpRequest", new=_server(mocker, answers))
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    mocker.patch.object(ASM.ASMPoller, "send_request", return_value=COMPANIES_RESPONSE)
    mocker.patch.object(ASM.demisto, "debug")
    mocker.patch.object(ASM.demisto, "error")
    results, errors = _run_main(mocker, command, params=_fetching())
    if refused:
        results.assert_not_called()
        assert errors.call_args.args[0] == f"Failed to execute {command}. Error: {ASM.PreProcessRuleCheck.LIMITED_USER}"
    else:
        errors.assert_not_called()


RULE_COMMAND = "gibasm-check-preprocessing-rule"


@pytest.mark.parametrize(
    "params,answers,kept",
    [
        ({}, {("GET", "/preprocess/rules"): _rules_answering(_installed_rule(scriptID=RULE_SCRIPT_ID))}, True),
        ({}, {("GET", "/preprocess/rules"): _rules_answering()}, True),
        (
            {"preprocess_rule_script": "Fill in"},
            {
                ("GET", "/preprocess/rules"): _rules_answering(_installed_rule()),
                ("POST", "/automation/search"): FOUND_SCRIPT,
                ("POST", "/preprocess/rule"): SAVED,
            },
            True,
        ),
        ({"preprocess_rule_script": "Fill in"}, {("GET", "/preprocess/rules"): _rules_answering(_installed_rule())}, False),
        ({}, {}, False),
        ({}, {("GET", "/preprocess/rules"): _rules_answering(_installed_rule())}, False),
    ],
    ids=["has-its-script", "no-such-rule", "script-selected", "script-not-found", "rules-not-read", "report"],
)
def test_the_rule_command_keeps_its_check_for_a_fetch_that_cannot_read_the_rules(
    mocker, integration_context, params, answers, kept
):
    mocker.patch.object(ASM.demisto, "internalHttpRequest", new=_server(mocker, answers))
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    mocker.patch.object(ASM.demisto, "debug")
    mocker.patch.object(ASM.demisto, "error")
    mocker.patch.object(ASM.time, "time", return_value=NOW)
    results, errors = _run_main(mocker, RULE_COMMAND, params=params)
    assert (ASM.PreProcessRuleCheck.confirmed_at() == NOW) is kept
    if kept:
        assert json.loads(integration_context[ASM.PreProcessRuleCheck.CONFIRMED_KEY]) == {"version": ASM.PACK_VERSION, "at": NOW}
        assert results.call_args.args[0].readable_output == ASM.PreProcessRuleCheck.CONFIRMED.format(version=ASM.PACK_VERSION)
        errors.assert_not_called()
    else:
        results.assert_not_called()
        assert errors.call_args.args[0].startswith(f"Failed to execute {RULE_COMMAND}. Error: ")


@pytest.mark.parametrize(
    "params", [{"preprocess_rule_script": "Off"}, {"incident_delivery": "One alert per record"}], ids=["off", "one-alert"]
)
def test_the_rule_command_says_when_the_instance_does_not_check_the_rule(mocker, integration_context, params):
    server = _server(mocker, {("GET", "/preprocess/rules"): _rules_answering()})
    mocker.patch.object(ASM.demisto, "internalHttpRequest", new=server)
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    results, errors = _run_main(mocker, RULE_COMMAND, params=params)
    assert results.call_args.args[0].readable_output == ASM.PreProcessRuleCheck.NOT_APPLIED
    server.assert_not_called()
    assert ASM.PreProcessRuleCheck.confirmed_at() is None


@pytest.mark.parametrize("fetching", [True, False], ids=["fetching", "commands-only"])
def test_a_connection_test_keeps_no_note_of_the_rule(client, mocker, integration_context, fetching):
    """The server does not store the integration context a connection test writes."""
    mocker.patch.object(
        ASM.demisto, "internalHttpRequest", new=_server(mocker, {("GET", "/preprocess/rules"): _rules_answering()})
    )
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    test, _ = _connection_test(client, mocker, _fetching() if fetching else {})
    assert test.run() == "ok"
    assert ASM.PreProcessRuleCheck.CONFIRMED_KEY not in integration_context


def test_the_rule_command_fails_when_it_cannot_keep_its_check(mocker):
    mocker.patch.object(
        ASM.demisto, "internalHttpRequest", new=_server(mocker, {("GET", "/preprocess/rules"): _rules_answering()})
    )
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    mocker.patch.object(ASM, "set_to_integration_context_with_retries", side_effect=RuntimeError("context is locked"))
    mocker.patch.object(ASM.demisto, "error")
    results, errors = _run_main(mocker, RULE_COMMAND)
    results.assert_not_called()
    assert errors.call_args.args[0] == f"Failed to execute {RULE_COMMAND}. Unexpected error: context is locked"


@pytest.mark.parametrize(
    "rule",
    [
        _installed_rule(scriptID=RULE_SCRIPT_ID),
        _installed_rule(enabled=False),
        _installed_rule(scriptName="AnotherScript"),
    ],
    ids=["has-its-script", "disabled", "another-script"],
)
def test_a_fetch_leaves_a_rule_that_has_its_script_or_that_an_administrator_changed(mocker, rule):
    check, server = _fetch_rule_check(mocker, {("GET", "/preprocess/rules"): _rules_answering(rule)})
    last_run: dict = {}
    check.at_fetch(last_run, NOW)
    assert [method for method, _, _ in _requests(server)] == ["GET"]
    assert last_run == {ASM.LastRunKey.RULE_CHECKED: NOW, ASM.LastRunKey.RULE_STATE: "checked"}


def test_a_fetch_does_not_look_at_the_rule_when_the_setting_is_off_or_the_platform_has_no_rule(mocker):
    """`lastRun` then keeps nothing of an earlier check, so the fetch state does not show a check that no longer runs."""
    earlier = {ASM.LastRunKey.RULE_CHECKED: NOW - 60, ASM.LastRunKey.RULE_STATE: "not read", "feeds": {}}
    check, server = _fetch_rule_check(mocker, {}, ASM.RuleScriptChoice.OFF)
    off = dict(earlier)
    check.at_fetch(off, NOW)
    check, other = _fetch_rule_check(mocker, {})
    once = dict(earlier)
    check.at_fetch(once, NOW, updates=False)
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value={"platform": "x2"})
    xsiam = dict(earlier)
    check.at_fetch(xsiam, NOW)
    server.assert_not_called()
    other.assert_not_called()
    assert off == once == xsiam == {"feeds": {}}


def test_a_fetch_cycle_checks_the_rule_before_it_reads_and_tells_it_whether_incidents_are_updated(client, mocker):
    rule = mocker.Mock()
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    plan = ASM.FetchPlan.from_params({"rate_limit_delay": "0", "companyId": "company-id-1"})
    rule.at_fetch.side_effect = ASM.ConfigurationError("no script")
    companies = mocker.patch.object(client, "list_companies")
    generator = mocker.patch.object(client, "create_collection_generator")
    last_run: dict = {}
    with pytest.raises(ASM.ConfigurationError, match="no script"):
        ASM.FetchCycle(client, plan, DEFAULT_OPTIONS, last_run, now=NOW, rule=rule).run()
    rule.at_fetch.assert_called_once_with(last_run, NOW, updates=True)
    companies.assert_not_called()
    generator.assert_not_called()
    once = ASM.FetchPlan.from_params(
        {"rate_limit_delay": "0", "companyId": "company-id-1", "incident_delivery": "One alert per record"}
    )
    rule.at_fetch.side_effect = None
    mocker.patch.object(client, "create_collection_generator", side_effect=lambda **_: iter(()))
    mocker.patch.object(ASM.demisto, "setLastRun")
    mocker.patch.object(ASM.demisto, "incidents")
    ASM.FetchCycle(client, once, DEFAULT_OPTIONS, {}, now=NOW, rule=rule).run()
    assert rule.at_fetch.call_args.kwargs == {"updates": False}


@pytest.mark.parametrize("choice", ["Fill in", "Report"])
def test_the_rule_is_not_checked_where_each_record_raises_one_alert(client, mocker, choice):
    """`One alert per record` does not use the rule."""
    rules = {("GET", "/preprocess/rules"): _rules_answering(_installed_rule())}
    server = mocker.patch.object(ASM.demisto, "internalHttpRequest", new=_server(mocker, rules))
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    debug = mocker.patch.object(ASM.demisto, "debug")
    params = _fetching(preprocess_rule_script=choice, incident_delivery="One alert per record")
    test, _ = _connection_test(client, mocker, params)
    assert test.run() == "ok"
    server.assert_not_called()
    assert "[GIBASM][test-module] the pre-processing rule is not checked: each record raises one alert" in [
        call.args[0] for call in debug.call_args_list
    ]


@pytest.mark.parametrize("delivery", ["", "Automatic", "Update incidents"], ids=["absent", "automatic", "updates"])
def test_the_rule_is_checked_on_a_fetching_instance_that_updates_incidents(client, mocker, delivery):
    rules = {("GET", "/preprocess/rules"): _rules_answering(_installed_rule())}
    server = mocker.patch.object(ASM.demisto, "internalHttpRequest", new=_server(mocker, rules))
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    test, _ = _connection_test(client, mocker, _fetching(preprocess_rule_script="Report", incident_delivery=delivery))
    with pytest.raises(ASM.ConfigurationError, match="^The pre-processing rule `GIB ASM Rule All Types` has no script"):
        test.run()
    assert [method for method, _, _ in _requests(server)] == ["GET"]


def test_the_rule_is_not_filled_in_when_the_companies_fail_the_test(client, mocker):
    """The rule is the last check, so no server object is written for an instance the test refuses."""
    server = mocker.patch.object(
        ASM.demisto,
        "internalHttpRequest",
        new=_server(
            mocker,
            {
                ("GET", "/preprocess/rules"): _rules_answering(_installed_rule()),
                ("POST", "/automation/search"): FOUND_SCRIPT,
                ("POST", "/preprocess/rule"): SAVED,
            },
        ),
    )
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    test, request = _connection_test(client, mocker, _fetching(companyId="no-such-company"))
    with pytest.raises(ASM.ConfigurationError, match="not active for this API key"):
        test.run()
    assert request.call_count == 1
    server.assert_not_called()


def test_the_rule_is_not_filled_in_when_a_setting_fails_the_test(client, mocker):
    server = mocker.patch.object(ASM.demisto, "internalHttpRequest")
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    test, request = _connection_test(client, mocker, _fetching(max_fetch="7"))
    with pytest.raises(ASM.ConfigurationError, match=re.escape("`Number of API requests per fetch` must be 1..6; got 7.")):
        test.run()
    request.assert_not_called()
    server.assert_not_called()


@pytest.mark.parametrize(
    "choice,version",
    [
        (ASM.RuleScriptChoice.OFF, XSOAR_8),
        (ASM.RuleScriptChoice.FILL_IN, XSIAM),
        (ASM.RuleScriptChoice.REPORT, PLATFORM_XSIAM),
        (ASM.RuleScriptChoice.FILL_IN, PLATFORM_AGENTIX),
    ],
    ids=["off", "xsiam", "platform-xsiam", "agentix"],
)
def test_the_rule_is_left_alone_when_the_setting_is_off_and_where_no_rule_installs(mocker, choice, version):
    check, server = _rule_check(mocker, {("GET", "/preprocess/rules"): _rules_answering(_installed_rule())}, choice, version)
    check.run()
    server.assert_not_called()


@pytest.mark.parametrize(
    "answer,status,logged",
    [
        ((403, "forbidden"), ", HTTP 403", "[GIBASM][test-module] GET /preprocess/rules answered 403"),
        ((200, "<html>"), ", HTTP 200", None),
        ((200, {"rules": []}), ", HTTP 200", None),
        ((None, ""), "", "[GIBASM][test-module] GET /preprocess/rules answered None"),
        (ConnectionError("no route"), "", "[GIBASM][test-module] GET /preprocess/rules failed: no route"),
    ],
    ids=["refused", "unreadable", "not-a-list", "no-status", "raised"],
)
@pytest.mark.parametrize("choice", ["Fill in", "Report"])
def test_rules_that_cannot_be_read_fail_the_connection_test_unless_the_check_is_off(
    client, mocker, answer, status, logged, choice
):
    """A user without access to the Pre-Process Rules settings gets a 403; a pass would vouch for a rule nobody read."""
    debug = mocker.patch.object(ASM.demisto, "debug")
    status_and_body = (500, answer) if isinstance(answer, Exception) else answer
    rules = {("GET", "/preprocess/rules"): status_and_body}
    server = mocker.patch.object(ASM.demisto, "internalHttpRequest", new=_server(mocker, rules))
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    test, _ = _connection_test(client, mocker, _fetching(preprocess_rule_script=choice))
    with pytest.raises(ASM.ConfigurationError) as raised:
        test.run()
    assert str(raised.value) == RULES_NOT_READ.format(status=status)
    assert [method for method, _, _ in _requests(server)] == ["GET"]
    lines = [call.args[0] for call in debug.call_args_list]
    assert (logged in lines) is (logged is not None)

    test, _ = _connection_test(client, mocker, _fetching(preprocess_rule_script="Off"))
    assert test.run() == "ok"
    assert len(_requests(server)) == 1


@pytest.mark.parametrize(
    "rules",
    [
        _rules_answering(),
        _rules_answering(_installed_rule(enabled=False)),
        _rules_answering(_installed_rule(action="drop")),
        _rules_answering(_installed_rule(scriptName="AnotherScript")),
        _rules_answering(_installed_rule(scriptID=RULE_SCRIPT_ID)),
    ],
    ids=["missing", "disabled", "another-action", "another-script", "script-selected"],
)
@pytest.mark.parametrize("choice", [ASM.RuleScriptChoice.FILL_IN, ASM.RuleScriptChoice.REPORT])
def test_a_rule_that_has_its_script_or_that_an_administrator_changed_is_left_as_it_is(mocker, rules, choice):
    """The script's Run as is read only for the pack's own rule, enabled and running the pack's script."""
    check, server = _rule_check(mocker, {("GET", "/preprocess/rules"): rules}, choice)
    check.run()
    own = _installed_rule(scriptID=RULE_SCRIPT_ID) in rules[1]
    assert [method for method, _, _ in _requests(server)] == (["GET", "POST"] if own else ["GET"])


@pytest.mark.parametrize(
    "search,save",
    [
        ((200, {"scripts": []}), SAVED),
        ((200, {"scripts": [{"name": "GIBASMIncidentUpdate"}]}), SAVED),
        ((500, "busy"), SAVED),
        (FOUND_SCRIPT, (403, "forbidden")),
        (FOUND_SCRIPT, (500, ConnectionError("reset"))),
    ],
    ids=["no-script", "script-without-id", "search-failed", "save-refused", "save-raised"],
)
def test_a_rule_the_connection_test_cannot_fill_in_fails_the_test_and_says_what_to_do(mocker, search, save):
    check, _ = _rule_check(
        mocker,
        {
            ("GET", "/preprocess/rules"): _rules_answering(_installed_rule()),
            ("POST", "/automation/search"): search,
            ("POST", "/preprocess/rule"): save,
        },
    )
    with pytest.raises(ASM.ConfigurationError) as raised:
        check.run()
    assert str(raised.value) == (
        "The pre-processing rule `GIB ASM Rule All Types` has no script, so it drops no duplicate, and the connection "
        "test could not select `GIBASMIncidentUpdate` in it. Open the rule in the Pre-Process Rules settings and select "
        "the script."
    )


def test_a_save_that_answers_an_unreadable_body_counts_as_saved(mocker):
    check, server = _rule_check(
        mocker,
        {
            ("GET", "/preprocess/rules"): _rules_answering(_installed_rule()),
            ("POST", "/automation/search"): FOUND_SCRIPT,
            ("POST", "/preprocess/rule"): (200, "<html>"),
        },
    )
    check.run()
    assert [uri for _, uri, _ in _requests(server)][-1] == "/preprocess/rule"


@pytest.mark.parametrize("value,expected", [(None, "report"), ("", "report"), ("FILL IN", "fill in"), ("Off", "off")])
def test_the_rule_script_setting_reads_any_case_and_absent_as_report(value, expected):
    assert ASM.RuleScriptChoice.from_setting(value).lower() == expected


def test_the_connection_test_refuses_an_unknown_rule_script_setting_before_any_request(client, mocker):
    server = mocker.patch.object(ASM.demisto, "internalHttpRequest")
    test, request = _connection_test(client, mocker, {"preprocess_rule_script": "Sometimes"})
    with pytest.raises(ASM.ConfigurationError) as raised:
        test.run()
    assert str(raised.value) == "Unknown `Pre-processing rule script`: 'Sometimes'. Supported: fill in, off, report."
    request.assert_not_called()
    server.assert_not_called()


def test_the_rule_script_setting_sits_with_the_settings_of_the_pre_processing_rule():
    names = [parameter["name"] for parameter in INTEGRATION_YML["configuration"]]
    assert names[names.index("skip_unchanged_updates") + 1] == "preprocess_rule_script"
    setting = YML_PARAMETERS["preprocess_rule_script"]
    assert (setting["display"], setting["type"], setting["section"], setting.get("advanced")) == (
        "Pre-processing rule script",
        15,
        "Optimize",
        True,
    )
    assert setting["options"] == [choice.value for choice in ASM.RuleScriptChoice]
    assert ASM.RuleScriptChoice.from_setting(setting["defaultvalue"]) is ASM.RuleScriptChoice.REPORT


SINGLE_COMPANY_COMMANDS = pytest.mark.parametrize(
    "command,args",
    [
        ("gibasm-get-company", {}),
        ("gibasm-get-company-logs", {"date_from": "2025-01-01", "date_to": "2025-01-02"}),
        ("gibasm-get-dashboard-scores", {}),
        ("gibasm-get-last-report", {}),
        ("gibasm-get-short-report", {}),
        ("gibasm-get-company-assets", {}),
        ("gibasm-add-issue-comment", {"issue_id": "issue-id-1", "body": "Checked."}),
        ("gibasm-add-assets", {"confirmed_domain": "example.com", "acknowledge_license_impact": "true"}),
        ("gibasm-remove-assets", {"confirmed_domain": "example.com"}),
        ("gibasm-update-company", {"name": "Company A", "acknowledge_license_impact": "true"}),
    ],
)


@SINGLE_COMPANY_COMMANDS
def test_a_command_of_one_company_refuses_several_before_any_request(router, client, mocker, command, args):
    client.poller = mocker.MagicMock()
    refusal = "`company_id` takes one company ID; got 2: company-a, company-b."
    with pytest.raises(ASM.ConfigurationError, match=re.escape(refusal)):
        router.route(command, {"company_id": "company-a, company-b", **args})
    assert client.poller.mock_calls == []


@SINGLE_COMPANY_COMMANDS
def test_every_command_of_one_company_declares_a_single_company_id(command, args):
    argument = _yaml_argument(command, "company_id")
    assert argument.get("required") is True
    assert not argument.get("isArray")


def test_a_company_id_typed_twice_names_one_company():
    assert ASM.CommandArgs({"company_id": "company-a, company-a"}).company_id() == "company-a"
    assert ASM.CommandArgs({"company_id": "company-a"}).company_id() == "company-a"
    with pytest.raises(ASM.ConfigurationError, match=re.escape("Missing required argument(s): company_id.")):
        ASM.CommandArgs({"company_id": " , "}).company_id()


def test_the_company_and_its_score_are_read_once_for_an_id_typed_twice(tenancy_commands, report_commands, mocker):
    from ciaops import ASMDashboardScores

    company = mocker.patch.object(tenancy_commands.client.poller, "get_company", return_value={"name": "Company A"})
    result = tenancy_commands.get_company(ASM.CommandArgs({"company_id": "company-id-1,company-id-1"}))
    assert company.call_args.args == ("company-id-1",)
    assert result.outputs["id"] == "company-id-1"
    scores = mocker.patch.object(
        report_commands.client, "get_dashboard_scores", return_value=ASMDashboardScores(raw_response=DASHBOARD_RESPONSE)
    )
    result = report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-id-1, company-id-1"}))
    assert scores.call_args.kwargs["company_id"] == "company-id-1"
    assert result.outputs["company_id"] == "company-id-1"


def _answer(mocker, status, body):
    answer = mocker.Mock(status_code=status, headers={}, encoding="utf-8", text=json.dumps(body))
    answer.json.return_value = body
    return answer


@pytest.mark.parametrize("delivery", [{}, {"as_file": "true"}], ids=["as-data", "as-file"])
@pytest.mark.parametrize("message", ["Report not found", "report NOT FOUND for id"])
def test_a_report_the_api_does_not_know_is_named_without_the_sdk_s_text_about_credentials(
    router, client, mocker, delivery, message
):
    get = mocker.patch.object(client.poller._session, "get", return_value=_answer(mocker, 400, {"message": message}))
    with pytest.raises(ASM.ApiError) as raised:
        router.route("gibasm-get-report-by-id", {"report_id": "report-9", **delivery})
    assert str(raised.value) == "Report report-9 not found; check the report ID."
    assert get.call_count == 1


def test_another_refusal_of_a_report_read_is_reported_in_the_server_s_words(router, client, mocker):
    mocker.patch.object(client.poller._session, "get", return_value=_answer(mocker, 400, {"message": "Invalid report id format"}))
    with pytest.raises(ASM.ApiError) as raised:
        router.route("gibasm-get-report-by-id", {"report_id": "report-9"})
    assert str(raised.value) == "ASM report request failed: HTTP 400: Invalid report id format"


def test_only_the_report_reads_by_id_read_a_400_as_an_unknown_report(client, mocker):
    mocker.patch.object(client.poller._session, "get", return_value=_answer(mocker, 400, {"message": "Company not found"}))
    with pytest.raises(ASM.ApiError) as raised:
        client.get_last_report("company-id-1")
    assert str(raised.value) == "ASM last report request failed: HTTP 400: Company not found"


@pytest.mark.parametrize("status", [400, 403, 404])
@pytest.mark.parametrize(
    "command,args,message",
    [
        (
            "gibasm-get-company",
            {"company_id": "company-x"},
            "Company company-x was not found or is not accessible with this API key; check it against "
            "`!gibasm-list-companies`.",
        ),
        (
            "gibasm-get-client",
            {"client_id": "client-x"},
            "Client client-x was not found or is not accessible with this API key; check it against `!gibasm-list-clients`.",
        ),
    ],
    ids=["company", "client"],
)
def test_a_company_or_a_client_the_key_does_not_reach_is_named_without_the_sdk_s_text(
    router, client, mocker, command, args, message, status
):
    """The SDK words a 400 as a credentials problem, a 403 as an IP allowlist or key problem and a 404 as a wrong endpoint."""
    get = mocker.patch.object(client.poller._session, "get", return_value=_answer(mocker, status, {"message": "nope"}))
    with pytest.raises(ASM.ApiError) as raised:
        router.route(command, args)
    assert str(raised.value) == message
    assert get.call_count == 1


@pytest.mark.parametrize("command,args", [("gibasm-get-company", {"company_id": "c"}), ("gibasm-get-client", {"client_id": "c"})])
def test_another_failure_of_a_company_or_a_client_read_is_reported_as_the_sdk_words_it(router, client, mocker, command, args):
    mocker.patch.object(client.poller._session, "get", return_value=_answer(mocker, 401, {}))
    with pytest.raises(ASM.ApiError) as raised:
        router.route(command, args)
    assert str(raised.value).endswith("HTTP 401: Bad Credentials.")


DETECTED_ISSUE = ISSUES_FLAT_RESPONSE["items"][0]
CLOSING_ON_EVERY_STATUS = {
    "close_on_issue_statuses": "solved,false positive,ignored",
    "close_on_asset_statuses": "confirmed,false",
}
ONE_ALERT_PER_RECORD = {"incident_delivery": "One alert per record", **CLOSING_ON_EVERY_STATUS}


def _write_issue_status(issue_commands, mocker, status, issue_ids="issue-id-1"):
    mocker.patch.object(issue_commands.client.poller, "change_issue_status", return_value={"status": "Success"})
    return issue_commands.change_issue_status(ASM.CommandArgs({"issue_ids": issue_ids, "status": status}))


def test_an_issue_status_write_is_kept_for_the_next_fetch(issue_commands, mocker, integration_context):
    mocker.patch.object(ASM.time, "time", return_value=NOW)
    _write_issue_status(issue_commands, mocker, "Solved", issue_ids="issue-id-1, issue-id-2")
    assert ASM.StatusWriteLedger.load() == [
        ASM.StatusWrite("issue-id-1", ASM.Collection.ISSUES, "solved", NOW),
        ASM.StatusWrite("issue-id-2", ASM.Collection.ISSUES, "solved", NOW),
    ]
    assert list(integration_context) == [ASM.StatusWriteLedger.CONTEXT_KEY]


@pytest.mark.parametrize("typed,status", [("New", "new"), ("FALSE", "false"), ("Confirmed", "confirmed")])
def test_an_asset_status_write_is_kept_for_the_next_fetch(asset_commands, mocker, typed, status):
    """The status written decides on Cortex XSIAM whether the next fetch releases the asset."""
    mocker.patch.object(asset_commands.client.poller, "change_asset_status", return_value={"status": "Success"})
    asset_commands.change_asset_status(
        ASM.CommandArgs({"asset_ids": "asset-1", "status": typed, "acknowledge_license_impact": "true"})
    )
    [write] = ASM.StatusWriteLedger.load()
    assert (write.record_id, write.collection, write.status) == ("asset-1", ASM.Collection.ASSETS, status)


def test_a_status_write_that_failed_is_not_kept(issue_commands, mocker):
    mocker.patch.object(
        issue_commands.client.poller, "change_issue_status", side_effect=ASM.ConnectionException("HTTP 500: down")
    )
    mocker.patch.object(ASM.demisto, "error")
    rows = issue_commands.change_issue_status(ASM.CommandArgs({"issue_ids": "issue-id-1", "status": "solved"}))
    assert [row["outcome"] for row in rows.outputs] == ["failed"]
    assert ASM.StatusWriteLedger.load() == []


def test_a_status_written_and_reverted_before_the_re_walk_reaches_the_rule_as_a_first_sighting(client, issue_commands, mocker):
    """The write closed its incident, so the rule opens a new one for the finding that is active again."""
    _, last_run = _fetch_from(client, mocker, {}, [DETECTED_ISSUE], {})
    unchanged, _ = _fetch_from(client, mocker, last_run, [DETECTED_ISSUE], {})
    assert unchanged == []
    _write_issue_status(issue_commands, mocker, "solved")
    records, stored = _fetch_from(client, mocker, last_run, [DETECTED_ISSUE], {})
    assert [(record["id"], record["source_unchanged"]) for record in records] == [("issue-id-1", False)]
    assert set(stored[SEEN_ISSUES]["company-id-1"]) == {"issue-id-1"}
    assert ASM.StatusWriteLedger.load() == []
    again, _ = _fetch_from(client, mocker, stored, [DETECTED_ISSUE], {})
    assert again == []


def test_a_status_write_forgets_what_every_cache_of_every_company_read_of_the_record_and_nothing_else(
    client, issue_commands, mocker
):
    """The entry keeps its day and drops its hashes, so the next read is a first sighting and a re-walk still counts it."""
    entry = f"{'1' * 16}:{'2' * 16}:{TODAY - 1}"
    forgotten = f"{ASM.SeenCache.FORGOTTEN}:{ASM.SeenCache.FORGOTTEN}:{TODAY - 1}"
    caches = {
        key: {"company-a": {"issue-id-9": entry, "kept": entry}, "company-b": {"issue-id-9": entry}}
        for key in (SEEN_ISSUES, ASM.LeakParser.SEEN_CACHE_KEY, ASM.AssetParser.SEEN_CACHE_KEY)
    }
    _write_issue_status(issue_commands, mocker, "ignored", issue_ids="issue-id-9")
    _, stored = _fetch_from(client, mocker, {**caches, ASM.LastRunKey.SEEN_SCHEMA: ASM.SeenCache.SCHEMA}, [], {})
    for key in caches:
        assert stored[key] == {"company-a": {"issue-id-9": forgotten, "kept": entry}, "company-b": {"issue-id-9": forgotten}}, key


def test_with_one_alert_per_record_a_write_into_a_closing_status_drops_the_record_from_every_cache(
    client, issue_commands, mocker
):
    """It releases the record as a read in that status would, so the record alerts again once it is active."""
    entry = f"{'1' * 16}:{'2' * 16}:{TODAY}"
    caches = {key: {"company-a": {"issue-id-9": entry, "kept": entry}} for key in (SEEN_ISSUES, ASM.AssetParser.SEEN_CACHE_KEY)}
    _write_issue_status(issue_commands, mocker, "solved", issue_ids="issue-id-9")
    _, stored = _fetch_from(
        client, mocker, {**caches, ASM.LastRunKey.SEEN_SCHEMA: ASM.SeenCache.SCHEMA}, [], ONE_ALERT_PER_RECORD
    )
    for key in caches:
        assert stored[key] == {"company-a": {"kept": entry}}, key


def test_a_forgotten_entry_keeps_its_form_under_another_schema_and_reads_as_a_first_sighting():
    """A record whose status a command wrote is not unchanged in ASM, whatever the schema of the cache."""
    forgotten = f"{ASM.SeenCache.FORGOTTEN}:{ASM.SeenCache.FORGOTTEN}:{TODAY}"
    for schema in (ASM.SeenCache.SCHEMA, ASM.SeenCache.SCHEMA - 1, None):
        loaded = ASM.SeenCache.load({"company-a": {"issue-1": forgotten}}, ASM.SECONDS_IN_DAY, now=NOW, schema=schema)
        assert loaded.entries == {"company-a": {"issue-1": forgotten}}
    entry = ASM.SeenCache.entry("c" * 64, "5" * 64, TODAY)
    assert ASM.IncidentDelivery.UPDATES.emits(forgotten, entry) is True
    assert ASM.SeenCache.source_unchanged(forgotten, entry) is False


@pytest.mark.parametrize("status,alerted_again", [("solved", True), ("under review", False)])
def test_with_one_alert_per_record_only_a_write_into_a_closing_status_releases_the_record(
    client, issue_commands, mocker, status, alerted_again
):
    _, last_run = _fetch_from(client, mocker, {}, [DETECTED_ISSUE], ONE_ALERT_PER_RECORD)
    _write_issue_status(issue_commands, mocker, status)
    records, _ = _fetch_from(client, mocker, last_run, [DETECTED_ISSUE], ONE_ALERT_PER_RECORD)
    assert [record["id"] for record in records] == (["issue-id-1"] if alerted_again else [])
    assert ASM.StatusWriteLedger.load() == []


NEW_ASSET = _flat_asset_record("ip")


@pytest.mark.parametrize("status,alerted_again", [("confirmed", True), ("false", True), ("new", False)])
def test_with_one_alert_per_record_only_a_write_into_a_closing_status_releases_the_asset(
    asset_commands, client, mocker, status, alerted_again
):
    once = {**ASSET_FEED, **ONE_ALERT_PER_RECORD}
    _, last_run = _fetch_from(client, mocker, {}, [NEW_ASSET], once)
    mocker.patch.object(asset_commands.client.poller, "change_asset_status", return_value={"status": "Success"})
    asset_commands.change_asset_status(
        ASM.CommandArgs({"asset_ids": NEW_ASSET["id"], "status": status, "acknowledge_license_impact": "true"})
    )
    records, _ = _fetch_from(client, mocker, last_run, [NEW_ASSET], once)
    assert [record["id"] for record in records] == ([NEW_ASSET["id"]] if alerted_again else [])
    assert ASM.StatusWriteLedger.load() == []


def test_with_one_alert_per_record_a_write_into_a_status_the_instance_does_not_close_on_keeps_the_record(
    client, issue_commands, mocker
):
    once = {**ONE_ALERT_PER_RECORD, "close_on_issue_statuses": "None"}
    _, last_run = _fetch_from(client, mocker, {}, [DETECTED_ISSUE], once)
    _write_issue_status(issue_commands, mocker, "solved")
    records, _ = _fetch_from(client, mocker, last_run, [DETECTED_ISSUE], once)
    assert records == []


def test_a_fetch_that_stops_before_it_stores_its_state_keeps_the_writes_for_the_next(client, issue_commands, mocker):
    _write_issue_status(issue_commands, mocker, "solved")
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    mocker.patch.object(ASM.demisto, "setLastRun")
    with pytest.raises(ASM.ConfigurationError):
        _run_fetch_cycle(client, {"rate_limit_delay": "0"})
    assert [write.record_id for write in ASM.StatusWriteLedger.load()] == ["issue-id-1"]


def test_a_fetch_in_which_every_target_failed_keeps_the_writes_for_the_next(client, issue_commands, mocker):
    """XSOAR keeps no `lastRun` of the failed fetch, so the next one starts from the caches that still hold the record."""
    mocker.patch.object(ASM.demisto, "error")
    _, last_run = _fetch_from(client, mocker, {}, [DETECTED_ISSUE], ONE_ALERT_PER_RECORD)
    _write_issue_status(issue_commands, mocker, "solved")
    mocker.patch.object(client, "create_collection_generator", side_effect=ASM.DemistoException("down"))
    mocker.patch.object(ASM.demisto, "getLastRun", return_value=json.loads(json.dumps(last_run)))
    with pytest.raises(ASM.AsmError, match="^Every ASM fetch target failed"):
        _run_fetch_cycle(client, {"companyId": "company-id-1", "rate_limit_delay": "0", **ONE_ALERT_PER_RECORD})
    records, _ = _fetch_from(client, mocker, last_run, [DETECTED_ISSUE], ONE_ALERT_PER_RECORD)
    assert [record["id"] for record in records] == ["issue-id-1"]
    assert ASM.StatusWriteLedger.load() == []


def test_a_fetch_that_delivers_before_its_only_target_fails_clears_the_writes_it_read(client, issue_commands, mocker):
    mocker.patch.object(ASM.demisto, "error")
    _write_issue_status(issue_commands, mocker, "solved")

    def a_page_then_a_failure():
        yield _Portion(ISSUES_RESPONSE)
        raise ASM.ConnectionException("HTTP 500: busy")

    _, emitted = _run_fetch_incidents(
        client, mocker, {"companyId": "company-id-1", "max_fetch": "3"}, generator=lambda **_: a_page_then_a_failure()
    )
    assert emitted.call_args.args[0]
    assert ASM.StatusWriteLedger.load() == []


def test_clearing_the_writes_a_fetch_read_keeps_one_written_meanwhile(mocker):
    mocker.patch.object(ASM.time, "time", return_value=NOW)
    ASM.StatusWriteLedger.record(["issue-id-1"], ASM.Collection.ISSUES, "solved", "gibasm-change-issue-status")
    read = ASM.StatusWriteLedger.load()
    mocker.patch.object(ASM.time, "time", return_value=NOW + 1)
    ASM.StatusWriteLedger.record(["issue-id-1"], ASM.Collection.ISSUES, "ignored", "gibasm-change-issue-status")
    ASM.StatusWriteLedger.forget(read)
    assert ASM.StatusWriteLedger.load() == [ASM.StatusWrite("issue-id-1", ASM.Collection.ISSUES, "ignored", NOW + 1)]


def test_a_write_older_than_the_retention_leaves_with_the_next_write(mocker):
    mocker.patch.object(ASM.time, "time", return_value=NOW - ASM.StatusWriteLedger.RETENTION_SECONDS - 1)
    ASM.StatusWriteLedger.record(["asset-old"], ASM.Collection.ASSETS, "false", "gibasm-change-asset-status")
    mocker.patch.object(ASM.time, "time", return_value=NOW)
    ASM.StatusWriteLedger.record(["asset-new"], ASM.Collection.ASSETS, "confirmed", "gibasm-change-asset-status")
    assert [write.record_id for write in ASM.StatusWriteLedger.load()] == ["asset-new"]


@pytest.mark.parametrize(
    "held",
    [
        json.dumps(
            [
                {"key": "x", "id": "", "collection": "issues/updated", "status": "solved", "written": NOW},
                {"key": "y", "id": "issue-id-1", "collection": "issues/updated", "status": "solved", "written": "yesterday"},
                {"key": "z", "id": "issue-id-1", "collection": "elsewhere", "status": "solved", "written": NOW},
                "junk",
            ]
        ),
        json.dumps({"issue-id-1": "solved"}),
        "{not json",
    ],
    ids=["entries", "an-object", "not-json"],
)
def test_a_write_the_context_holds_in_another_shape_is_passed_over(integration_context, held):
    integration_context[ASM.StatusWriteLedger.CONTEXT_KEY] = held
    assert ASM.StatusWriteLedger.load() == []


def test_a_cache_in_another_shape_keeps_its_shape_when_a_written_record_is_dropped():
    entry = f"{'1' * 16}:{TODAY}"
    assert ASM.SeenCache.without(["junk"], frozenset({"issue-id-1"})) == ["junk"]
    assert ASM.SeenCache.without(
        {"company-a": "junk", "company-b": {"issue-id-1": entry, "kept": entry}}, frozenset({"issue-id-1"})
    ) == {
        "company-a": "junk",
        "company-b": {"kept": entry},
    }


def test_a_cache_in_another_shape_keeps_its_shape_when_a_written_record_is_forgotten():
    entry = f"{'1' * 16}:{TODAY}"
    forgotten = f"{ASM.SeenCache.FORGOTTEN}:{ASM.SeenCache.FORGOTTEN}:{TODAY}"
    assert ASM.SeenCache.forgetting(["junk"], frozenset({"issue-id-1"})) == ["junk"]
    assert ASM.SeenCache.forgetting(
        {"company-a": "junk", "company-b": {"issue-id-1": entry, "issue-id-2": 7, "kept": entry}},
        frozenset({"issue-id-1", "issue-id-2"}),
    ) == {"company-a": "junk", "company-b": {"issue-id-1": forgotten, "issue-id-2": 7, "kept": entry}}


def test_a_fetch_whose_writes_cannot_be_cleared_still_delivers_and_says_so(client, issue_commands, mocker):
    _write_issue_status(issue_commands, mocker, "solved")
    mocker.patch.object(ASM, "set_to_integration_context_with_retries", side_effect=Exception("version conflict"))
    error = mocker.patch.object(ASM.demisto, "error")
    records, _ = _fetch_from(client, mocker, {}, [DETECTED_ISSUE], {})
    assert [record["id"] for record in records] == ["issue-id-1"]
    assert (
        "[GIBASM][fetch-incidents] the status writes it read could not be cleared; the next fetch reads them again: "
        "version conflict"
    ) in [call.args[0] for call in error.call_args_list]


@pytest.mark.parametrize(
    "value,expected",
    [
        ("203.0.113.10", "IP"),
        ("2001:db8::19d", "IPv6"),
        ("example.com", "Domain"),
        ("smtp.example-anon1.test", "Domain"),
        ("Sub.Example.COM.", "Domain"),
        ("198.51.100.0/24", None),
        ("http://service.example-anon1.test:80/", None),
        ("ssl-hash-001", None),
        ("999.1.1.1", None),
        ("", None),
        (None, None),
    ],
)
def test_a_host_an_asm_record_names_is_an_address_a_domain_or_neither(value, expected):
    assert ASM.HostName.indicator_type(value) == expected


def test_an_issue_on_an_address_names_the_address_and_its_mitre_techniques(options):
    parsed = ASM.IssueParser.parse(_issue_record_on("203.0.113.10"), options)
    assert (parsed["asset_ips"], parsed["asset_domains"]) == (["203.0.113.10"], [])
    assert parsed["mitre_technique_ids"] == ["T1046", "T1595", "T1592"]
    assert parsed["mitre_technique_names"] == ["Network Service Scanning", "Active Scanning", "Gather Victim Host Information"]
    assert (parsed["cve_id"], parsed["vulnerable_product"]) == ("", "")


def test_a_vulnerability_issue_names_its_cve_and_the_product_it_was_found_in(options):
    parsed = ASM.IssueParser.parse(_vulnerability_issue_record("cve-2099-0002, CVE-2099-0001"), options)
    assert parsed["cve_id"] == "CVE-2099-0001, CVE-2099-0002"
    assert parsed["vulnerable_product"] == "nginx 1.0"
    record = _vulnerability_issue_record("CVE-2099-0001")
    record["additionInfo"]["Version"] = "—"
    assert ASM.IssueParser.parse(record, options)["vulnerable_product"] == "nginx"


@pytest.mark.parametrize("parser", [ASM.IssueParser, ASM.LeakParser])
def test_a_leak_names_its_mitre_techniques(parser):
    parsed = parser.parse(_leak_issue_record(), DEFAULT_OPTIONS)
    assert parsed["mitre_technique_ids"] == ["T1078", "T1110"]


def test_the_mitre_techniques_of_the_documented_leak_shape_are_read_too(options):
    parsed = ASM.LeakParser.parse(_leak_record(), options)
    ids, names = parsed["mitre_technique_ids"], parsed["mitre_technique_names"]
    assert len(ids) == len(names) > 0
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", technique) for technique in ids)


@pytest.mark.parametrize(
    "asset_type,domains,ips,category",
    [
        ("domain", ["smtp.example-anon1.test"], [], "Domain asset"),
        ("typosq", ["example-anon1.example"], [], "Look-alike domain"),
        ("ip", [], ["203.0.113.25"], "IP address asset"),
        ("ip_range", [], [], "IP range asset"),
    ],
)
def test_an_asset_names_the_host_it_is_and_reads_as_its_kind(options, asset_type, domains, ips, category):
    parsed = ASM.AssetParser.parse(_flat_asset_record(asset_type), options)
    assert (parsed["asset_domains"], parsed["asset_ips"], parsed["asset_category"]) == (domains, ips, category)


def test_a_software_asset_names_its_address_its_product_and_its_cves(options):
    parsed = ASM.AssetParser.parse(_software_asset_record("cve-2099-0002, cve-2099-0001"), options)
    assert (parsed["asset_ips"], parsed["asset_domains"]) == (["203.0.113.25"], [])
    assert (parsed["vulnerable_product"], parsed["cve_id"]) == ("Postfix 3.8", "CVE-2099-0001, CVE-2099-0002")
    assert parsed["asset_category"] == "Software asset"


def test_a_login_form_names_the_domain_it_is_served_on_and_a_certificate_no_host(options):
    login_form = ASM.AssetParser.parse(_asset_record("login_form"), options)
    assert (login_form["asset_domains"], login_form["asset_category"]) == (["service.example-anon1.test"], "Login form asset")
    certificate = ASM.AssetParser.parse(_asset_record("ssl"), options)
    assert (certificate["asset_domains"], certificate["asset_ips"], certificate["asset_category"]) == (
        [],
        [],
        "SSL certificate asset",
    )


def test_an_asset_of_a_type_the_pack_has_no_name_for_reads_as_its_own_type(options):
    parsed = ASM.AssetParser.parse(dict(_flat_asset_record("ip"), type="cloud_bucket"), options)
    assert parsed["asset_category"] == "cloud_bucket asset"


def _issue_record_on(asset):
    record = json.loads(json.dumps(DETECTED_ISSUE))
    record["body"]["asset"] = asset
    return record


def test_the_summary_of_an_issue_says_why_it_was_raised_and_what_it_is_about(options):
    record = _vulnerability_issue_record("CVE-2099-0001")
    record["additionInfo"]["Exploits Count"] = 2
    summary = ASM.IssueParser.parse(record, options)["summary"]
    body = record["body"]
    assert summary.split("\n")[:3] == [body["reason"], body["descriptions"], body["context"].strip()]
    assert "Asset: 203.0.113.10" in summary
    assert "Status in ASM: Detected" in summary
    assert "Severity: medium" in summary
    assert "Category: Vulnerabilities" in summary
    assert (
        "Finding details: CVE: CVE-2099-0001; ASM score: 7.5; Software: nginx; Version: 1.0; Port: 443; Known exploits: 2"
        in summary
    )


def test_the_summary_of_a_darkweb_mention_counts_its_posts(options):
    darkweb = next(record for record in _live_shape_issue_records() if record["body"]["category"] == "Darkweb mentions")
    assert "Darkweb posts: 1" in ASM.IssueParser.parse(darkweb, options)["summary"]


@pytest.mark.parametrize(
    "mode,shown,withheld",
    [
        (ASM.LeakRecordsMode.FULL, ["Domains: smtp.example.net, portal.example.com", "Accounts: user1@example.com, user2"], []),
        (ASM.LeakRecordsMode.REDACTED, ["Domains: smtp.example.net, portal.example.com"], ["user1@example.com", "user2"]),
        (ASM.LeakRecordsMode.OMIT, [], ["smtp.example.net", "user1@example.com"]),
    ],
)
@pytest.mark.parametrize("parser", [ASM.IssueParser, ASM.LeakParser])
def test_the_summary_of_a_leak_names_its_rows_only_as_the_disclosure_mode_lets_them_through(parser, mode, shown, withheld):
    summary = parser.parse(_leak_issue_record(), _options(disclosure=ASM.LeakDisclosure(mode)))["summary"]
    assert "Leak: Combolist" in summary
    assert "Leak type: Combolist, Stealer logs cloud" in summary
    assert "Credential rows: 2" in summary
    for line in shown:
        assert line in summary
    for value in withheld:
        assert value not in summary
    assert "********" not in summary
    assert "a******5" not in summary


def test_the_summary_lists_at_most_twenty_values_of_a_list_and_counts_the_rest(options):
    record = json.loads(json.dumps(_leak_issue_record()))
    record["body"]["leaks"] = [
        {"domain": f"host{index}.example.com", "leak_name": "Combolist", "login": f"user{index}", "password": "***"}
        for index in range(25)
    ]
    summary = ASM.LeakParser.parse(record, options)["summary"]
    assert "Accounts: user0, user1," in summary
    assert "user19 and 5 more" in summary
    assert "user20" not in summary


@pytest.mark.parametrize(
    "asset_type,lines",
    [
        (
            "domain",
            ["Domain asset smtp.example-anon1.test", "Status in ASM: new", "Health: clean", "Registrar: Example Registrar"],
        ),
        (
            "typosq",
            [
                "Look-alike domain example-anon1.example",
                "Look-alike of: example-anon1.test",
                "HTTP status: 302",
                "Redirects to: example.org",
            ],
        ),
        ("ip", ["IP address asset 203.0.113.25", "ASN: AS64496", "Network name: EXAMPLE-NET", "Open ports: 22, 25, 443"]),
    ],
)
def test_the_summary_of_an_asset_says_what_was_discovered_and_its_status_and_health(options, asset_type, lines):
    summary = ASM.AssetParser.parse(_flat_asset_record(asset_type), options)["summary"]
    for line in lines:
        assert line in summary.split("\n"), (line, summary)
    assert "—" not in summary


def test_the_summary_of_a_look_alike_domain_that_does_not_answer_says_so(options):
    summary = ASM.AssetParser.parse(dict(_flat_asset_record("typosq"), typosqDomainStatus=0), options)["summary"]
    assert "HTTP status: no answer" in summary.split("\n")


def test_the_summary_of_a_look_alike_domain_names_its_registrant_only_unmasked():
    record = _registered_look_alike()
    assert "Registrant: Jane Example" in ASM.AssetParser.parse(record, _masking())["summary"]
    assert "Jane Example" not in ASM.AssetParser.parse(record, _masking(LOOK_ALIKE_DOMAINS))["summary"]


def test_the_summary_is_derived_and_left_out_of_the_content_hash():
    assert "summary" in ASM.ContentHash.EXCLUDED_FIELDS


@pytest.mark.parametrize(
    "tags,expected",
    [
        ([{"id": 1, "name": "production"}, {"id": 2, "name": "dmz"}], "production, dmz"),
        (["production", "dmz"], "production, dmz"),
        ([], None),
    ],
    ids=["tag-objects", "bare-names", "no-tags"],
)
def test_an_asset_gives_its_tags_as_one_text_for_a_short_text_field(tags, expected):
    parsed = ASM.AssetParser.parse(dict(_flat_asset_record("domain"), tags=tags), DEFAULT_OPTIONS)
    assert parsed["alert_tags"] == expected


def test_the_tags_as_text_are_derived_and_re_emit_no_record():
    """`alert_tags` is left out of the content hash, which the source hash is computed with."""
    fetched = _fetched(ASM.AssetParser, dict(_flat_asset_record("domain"), tags=[{"name": "production"}]))
    without = {key: value for key, value in fetched.items() if key != "alert_tags"}
    assert ASM.ContentHash.of(fetched) == ASM.ContentHash.of(without)


def test_every_fetched_incident_carries_the_summary_as_its_details_and_its_labels(client, mocker):
    page = dict(ISSUES_FLAT_RESPONSE, items=[_vulnerability_issue_record("CVE-2099-0001")])
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    _, [incident] = _fetcher(ASM.IssueFetcher, client).fetch()
    record = json.loads(incident["rawJSON"])
    assert incident["details"] == record["summary"]
    assert incident["labels"] == [
        {"type": "Group-IB ASM Company", "value": "Company A"},
        {"type": "Group-IB ASM Company ID", "value": "company-id-1"},
        {"type": "Group-IB ASM Collection", "value": "issues/updated"},
        {"type": "Group-IB ASM Category", "value": "Vulnerabilities"},
        {"type": "Group-IB ASM Type", "value": "CVE vulnerability"},
        {"type": "Group-IB ASM Asset", "value": "203.0.113.10"},
    ]


@pytest.mark.parametrize(
    "fetcher_cls,page,expected",
    [
        (
            ASM.AssetFetcher,
            dict(ASSETS_FLAT_RESPONSE, items=[_flat_asset_record("typosq")]),
            {
                "Company": "Company A",
                "Company ID": "company-uuid-001",
                "Collection": "assets/updated",
                "Category": "Look-alike domain",
                "Asset": "example-anon1.example",
                "Asset Type": "typosq",
            },
        ),
        (
            ASM.LeakFetcher,
            LEAKS_FLAT_RESPONSE,
            {
                "Company": "Company A",
                "Company ID": "company-id-1",
                "Collection": "leaks/updated",
                "Category": "Leaked Credentials",
                "Type": "Credentials from phishing or malware attack",
                "Asset": "example.com",
                "Leak Type": "Combolist, Stealer logs cloud",
            },
        ),
    ],
    ids=["asset", "leak"],
)
def test_the_labels_of_an_asset_and_a_leak(client, mocker, fetcher_cls, page, expected):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    _, [incident] = _fetcher(fetcher_cls, client).fetch()
    prefix = "Group-IB ASM "
    assert all(label["type"].startswith(prefix) for label in incident["labels"])
    assert {label["type"][len(prefix) :]: label["value"] for label in incident["labels"]} == expected


def test_a_label_without_a_value_is_left_out(client, mocker):
    record = {key: value for key, value in DETECTED_ISSUE.items() if key != "companyName"}
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(dict(ISSUES_FLAT_RESPONSE, items=[record])))
    _, [incident] = _fetcher(ASM.IssueFetcher, client).fetch()
    assert "Group-IB ASM Company" not in {label["type"] for label in incident["labels"]}
    assert all(isinstance(label["value"], str) and label["value"] for label in incident["labels"])


def test_the_mapper_keeps_the_record_out_of_the_labels():
    """Every key the mapper does not route would otherwise become a label, the raw evidence among them."""
    assert all(spec["dontMapEventToLabels"] is True for spec in _mapper()["mapping"].values())


# The keys the native fields read, added with cache schema 3; each record carries those of its collection.
SCHEMA_3_KEYS = frozenset(
    {
        "asset_domains",
        "asset_ips",
        "mitre_technique_ids",
        "mitre_technique_names",
        "cve_id",
        "vulnerable_product",
        "asset_category",
    }
)


@pytest.mark.parametrize(
    "parser,items,params",
    [
        (ASM.IssueParser, ISSUES_FLAT_RESPONSE["items"], {}),
        (ASM.AssetParser, ASSETS_FLAT_RESPONSE["items"], ASSET_FEED),
        (ASM.LeakParser, LEAKS_FLAT_RESPONSE["items"], {"collections_to_fetch": "leaks/updated"}),
    ],
    ids=["issues", "assets", "leaks"],
)
def test_an_upgrade_that_adds_the_native_keys_to_every_record_re_emits_each_as_unchanged_in_asm(
    client, mocker, parser, items, params
):
    """Schema 2 entries hashed records without these keys; the stored schema marks their source hashes unknown."""
    assert SCHEMA_3_KEYS & set(_fetched(parser, items[0]))

    def written_without_them(record):
        head = ASM.ContentHash.of({key: value for key, value in _fetched(parser, record).items() if key not in SCHEMA_3_KEYS})
        return f"{head[:16]}:{head[:16]}:{TODAY}"

    last_run = {
        parser.SEEN_CACHE_KEY: {"company-id-1": {record["id"]: written_without_them(record) for record in items}},
        ASM.LastRunKey.SEEN_SCHEMA: 2,
    }
    records, stored = _fetch_from(client, mocker, last_run, items, params)
    assert [(record["id"], record["source_unchanged"]) for record in records] == [(record["id"], True) for record in items]
    assert stored[ASM.LastRunKey.SEEN_SCHEMA] == ASM.SeenCache.SCHEMA


NATIVE_MAPPING = {
    "GIB ASM Issue": {
        "External Link": "portal_link",
        "External Category Name": "category",
        "Sub Category": "type",
        "Asset Name": "asset",
        "Domain Name": "asset_domains",
        "Device External IPs": "asset_ips",
        "Affected Hosts": "asset",
        "MITRE Technique ID": "mitre_technique_ids",
        "MITRE Technique Name": "mitre_technique_names",
        "CVE ID": "cve_id",
        "Vulnerable Product": "vulnerable_product",
        "External Status": "status",
        "External Severity": "severity_label",
        "External System ID": "id",
    },
    "GIB ASM Asset": {
        "External Link": "portal_link",
        "External Category Name": "asset_category",
        "Sub Category": "type",
        "Asset Name": "asset",
        "Domain Name": "asset_domains",
        "Device External IPs": "asset_ips",
        "ASN": "asn",
        "Registration Email": "email",
        "CVE ID": "cve_id",
        "Vulnerable Product": "vulnerable_product",
        "Alert tags": "alert_tags",
        "External Status": "status",
        "External Severity": "severity_label",
        "External System ID": "id",
    },
    "GIB ASM Leak": {
        "External Link": "portal_link",
        "External Category Name": "category",
        "Sub Category": "leak_type",
        "Asset Name": "asset",
        "Domain Name": "asset_domains",
        "MITRE Technique ID": "mitre_technique_ids",
        "MITRE Technique Name": "mitre_technique_names",
        "External Status": "status",
        "External Severity": "severity_label",
        "External System ID": "id",
    },
}


def test_the_mapper_fills_the_native_fields_of_each_incident_type_from_the_record():
    for incident_type, spec in _mapper()["mapping"].items():
        native = {target: rule["simple"] for target, rule in spec["internalMapping"].items() if target in NATIVE_MAPPING_TARGETS}
        assert native == NATIVE_MAPPING[incident_type], incident_type


def test_the_category_goes_to_external_category_name_because_the_built_in_category_is_read_only():
    """Cortex XSOAR 8 leaves the read-only built-in `category` empty on a mapped incident."""
    for incident_type, spec in _mapper()["mapping"].items():
        assert "category" not in spec["internalMapping"], incident_type
        assert "External Category Name" in spec["internalMapping"], incident_type


def test_no_target_of_the_mapper_is_a_field_some_marketplace_or_incident_type_lacks():
    """Tags, Hostnames, Source IP, Users and Description are Cortex XSOAR's only; CVSS, CVE and Asset ID serve other types."""
    unavailable = {
        "Tags",
        "Hostnames",
        "Source IP",
        "Users",
        "Description",
        "Destination Port",
        "CVSS",
        "CVE",
        "Asset ID",
        "External ID",
        "First Seen",
        "Last Seen",
        "Account Name",
        "Email",
        "Username",
        "Vendor ID",
        "Vendor Product",
        "IP Address",
        "CVSS Score",
    }
    targets = {target for spec in _mapper()["mapping"].values() for target in spec["internalMapping"]}
    assert not targets & unavailable
    assert not {target.lower() for target in targets} & {"ipaddress", "cvssscore"}


def test_a_native_field_is_filled_for_every_incident_type_that_maps_it():
    fetched = {
        "GIB ASM Issue": [_fetched(ASM.IssueParser, record) for record in _live_shape_issue_records()],
        "GIB ASM Asset": [
            _fetched(ASM.AssetParser, record)
            for record in [
                *ASSETS_FLAT_RESPONSE["items"],
                _software_asset_record("cve-2099-0001"),
                dict(_asset_record("ssl")),
                _registered_own_domain(),
            ]
        ],
        "GIB ASM Leak": [_fetched(ASM.LeakParser, _leak_issue_record())],
    }
    for incident_type, mapping in NATIVE_MAPPING.items():
        for target, source in mapping.items():
            assert any(record[source] not in (None, "", [], {}) for record in fetched[incident_type]), (incident_type, target)


SOURCE = "Group-IB Attack Surface Management"
MONITORING = (
    "A look-alike domain is a domain that resembles the company's own and that someone other than the company registered. "
    "It has no verdict: monitor it and correlate on it, and block it only once someone has confirmed it is malicious."
)
SET_VERDICT = (
    "A look-alike domain is a domain that resembles the company's own and that someone other than the company registered. "
    "Its verdict comes from the Look-alike domain verdict setting, which the integration instance applies to every "
    "look-alike domain it fetches; ASM reports the registration, not a confirmed threat."
)


def _relating(**overrides):
    return ASM.IndicatorSelection(frozenset(ASM.IndicatorType), **overrides)


def _specs(record, parser, selection=None, options=DEFAULT_OPTIONS):
    data = (selection or _all_indicators()).stamp(parser.parse(record, options))["indicator_data"]
    return json.loads(data) if data else []


def test_the_look_alike_verdict_and_the_relationships_are_read_from_the_instance():
    assert ASM.IndicatorSelection.from_params({}).lookalike_verdict is ASM.LookalikeVerdict.NONE
    assert ASM.IndicatorSelection.from_params({}).relate_to_assets is False
    chosen = ASM.IndicatorSelection.from_params({"lookalike_verdict": "malicious", "relate_indicators": True})
    assert (chosen.lookalike_verdict, chosen.relate_to_assets) == (ASM.LookalikeVerdict.MALICIOUS, True)
    assert (
        ASM.FetchSettings.from_params({"lookalike_verdict": "Suspicious"}).extraction.lookalike_verdict
        is ASM.LookalikeVerdict.SUSPICIOUS
    )
    with pytest.raises(ASM.ConfigurationError, match=re.escape("Unknown `Look-alike domain verdict`: 'Benign'")):
        ASM.IndicatorSelection.from_params({"lookalike_verdict": "Benign"})
    with pytest.raises(
        ASM.ConfigurationError, match=re.escape("`Relate indicators to affected assets` must be `true` or `false`")
    ):
        ASM.IndicatorSelection.from_params({"relate_indicators": "sometimes"})


@pytest.mark.parametrize("verdict,reputation", [("None", ""), ("Suspicious", "Suspicious"), ("Malicious", "Bad")])
def test_a_verdict_is_the_reputation_create_new_indicator_takes(verdict, reputation):
    assert ASM.LookalikeVerdict(verdict).reputation == reputation


def test_a_vulnerability_issue_hands_the_script_its_cve_with_what_asm_found():
    """The description names the software, never a company, a host or a version: one CVE is found on many of them."""
    record = _vulnerability_issue_record("CVE-2099-0001")
    record["additionInfo"]["Exploits Count"] = 2
    description = (
        "Group-IB ASM found CVE-2099-0001 in nginx. "
        "Each linked incident names the company, host, port and software version where it was found. Known exploits: 2."
    )
    assert _specs(record, ASM.IssueParser) == [
        {
            "value": "CVE-2099-0001",
            "type": "CVE",
            "source": SOURCE,
            "reputation": "",
            "tags": ["Group-IB ASM", "Group-IB ASM: Company A"],
            "description": description,
            "fields": {},
            "firstseenbysource": "2023-12-05T23:38:32+00:00",
            "lastseenbysource": "2025-04-16T04:13:30+00:00",
            "relationships": [],
        }
    ]


def test_a_cve_leaves_the_cve_description_field_to_the_enrichment_and_names_no_host_or_port():
    """`cvedescription` is the CVE's own text; a host, version or company on the indicator would be the last incident's."""
    record = _vulnerability_issue_record("CVE-2099-0001")
    [spec] = _specs(record, ASM.IssueParser)
    assert "cvedescription" not in spec["fields"]
    for text in ("203.0.113.10", "port 443", "443", "1.0", "Company A"):
        assert text not in spec["description"]
    assert spec["reputation"] == ""


def test_the_description_of_a_cve_says_what_the_record_offers():
    record = _vulnerability_issue_record("CVE-2099-0001")
    bare = {**record, "companyName": None, "additionInfo": {"Cve": "CVE-2099-0001"}}
    [spec] = _specs(bare, ASM.IssueParser)
    assert spec["description"] == (
        "Group-IB ASM found CVE-2099-0001. Each linked incident names the company, host, port and software version where it "
        "was found."
    )
    assert spec["tags"] == ["Group-IB ASM"]
    assert spec["fields"] == {}
    [related] = _specs(record, ASM.IssueParser, _relating(relate_to_assets=True))
    assert related["description"] == (
        "Group-IB ASM found CVE-2099-0001 in nginx. "
        "Each linked incident names the company, host, port and software version where it was found. "
        "The hosts are its related indicators as well."
    )
    assert related["relationships"] == [{"name": "related-to", "entity_b": "203.0.113.10", "entity_b_type": "IP"}]


def test_a_software_asset_hands_the_script_each_of_its_cves():
    specs = _specs(_software_asset_record("cve-2099-0002, cve-2099-0001"), ASM.AssetParser)
    assert [spec["value"] for spec in specs] == ["CVE-2099-0002", "CVE-2099-0001"]
    assert specs[0]["description"] == (
        "Group-IB ASM found CVE-2099-0002 in Postfix. "
        "Each linked incident names the company, host, port and software version where it was found."
    )
    assert specs[0]["fields"] == {}
    assert specs[0]["tags"] == ["Group-IB ASM", "Group-IB ASM: Company A"]
    assert (specs[0]["firstseenbysource"], specs[0]["lastseenbysource"]) == (
        "2025-02-05T01:51:51+00:00",
        "2025-04-16T04:13:12+00:00",
    )


def test_a_look_alike_domain_hands_the_script_the_domain_with_what_asm_observed_and_the_caveat():
    spec = _specs(_flat_asset_record("typosq"), ASM.AssetParser)
    assert spec == [
        {
            "value": "example-anon1.example",
            "type": "Domain",
            "source": SOURCE,
            "reputation": "",
            "tags": ["Group-IB ASM", "Group-IB ASM look-alike domain", "Group-IB ASM: Company A"],
            "description": "Look-alike of example-anon1.test detected by Group-IB ASM. It answered HTTP 302. "
            "It redirects to example.org. " + MONITORING,
            "fields": {"domainname": "example-anon1.example"},
            "firstseenbysource": "2025-03-24T02:10:47+00:00",
            "lastseenbysource": None,
            "relationships": [],
        }
    ]


def test_a_look_alike_domain_is_last_seen_at_its_last_scan_never_at_the_daily_re_stamp_of_its_last_seen():
    """Every daily scan re-stamps a look-alike's `lastSeen`, so it is no last sighting."""
    record = _flat_asset_record("typosq")
    assert record["lastSeen"]
    [spec] = _specs(record, ASM.AssetParser)
    assert spec["lastseenbysource"] is None
    [scanned] = _specs({**record, "lastScan": "2025-04-17T02:29:12+00:00"}, ASM.AssetParser)
    assert scanned["lastseenbysource"] == "2025-04-17T02:29:12+00:00"


def test_the_description_of_a_look_alike_domain_names_every_observation_asm_has():
    record = dict(_flat_asset_record("typosq"), typosqDomainStatus=0, typosqMX="mx.example.net", typosqThreats="Phishing")
    [spec] = _specs(record, ASM.AssetParser)
    assert spec["description"] == (
        "Look-alike of example-anon1.test detected by Group-IB ASM. It did not answer over HTTP. It redirects to example.org. "
        "Its mail exchanger is mx.example.net. ASM flags it as Phishing. " + MONITORING
    )


@pytest.mark.parametrize(
    "verdict,reputation,caveat",
    [("None", "", MONITORING), ("Suspicious", "Suspicious", SET_VERDICT), ("Malicious", "Bad", SET_VERDICT)],
    ids=["none", "suspicious", "malicious"],
)
def test_a_look_alike_domain_takes_the_verdict_the_instance_names_and_a_caveat_that_fits_it(verdict, reputation, caveat):
    """Without a verdict the description says so; with one, it says the verdict is the setting's, not a finding."""
    selection = _relating(lookalike_verdict=ASM.LookalikeVerdict(verdict))
    [spec] = _specs(_flat_asset_record("typosq"), ASM.AssetParser, selection)
    assert spec["reputation"] == reputation
    assert spec["description"] == (
        "Look-alike of example-anon1.test detected by Group-IB ASM. It answered HTTP 302. It redirects to example.org. " + caveat
    )


def test_a_cve_takes_no_verdict_whatever_the_look_alike_verdict():
    selection = _relating(lookalike_verdict=ASM.LookalikeVerdict.MALICIOUS)
    assert [spec["reputation"] for spec in _specs(_vulnerability_issue_record("CVE-2099-0001"), ASM.IssueParser, selection)] == [
        ""
    ]


@pytest.mark.parametrize("masked,fields", [(True, {}), (False, {"registrantname": "Jane Example"})])
def test_the_registrant_of_a_look_alike_domain_reaches_its_indicator_only_unmasked(masked, fields):
    options = _masking(LOOK_ALIKE_DOMAINS) if masked else _masking()
    [spec] = _specs(_registered_look_alike(), ASM.AssetParser, options=options)
    assert spec["fields"] == {"domainname": "example-anon1.example", **fields}


def test_a_look_alike_domain_takes_a_registration_only_where_its_record_carries_one():
    """The registrar and the dates are keys of a `domain` record; a served `typosq` record lacks them."""
    [measured] = _specs(_flat_asset_record("typosq"), ASM.AssetParser)
    assert measured["fields"] == {"domainname": "example-anon1.example"}
    record = dict(_flat_asset_record("typosq"), registrar="Example Registrar", regDate="2024-01-02T00:00:00+00:00")
    [spec] = _specs(record, ASM.AssetParser)
    assert spec["fields"] == {
        "domainname": "example-anon1.example",
        "registrarname": "Example Registrar",
        "creationdate": "2024-01-02T00:00:00+00:00",
    }


@pytest.mark.parametrize(
    "record,parser,relationships",
    [
        (
            _vulnerability_issue_record("CVE-2099-0001"),
            ASM.IssueParser,
            [{"name": "related-to", "entity_b": "203.0.113.10", "entity_b_type": "IP"}],
        ),
        (
            dict(_software_asset_record("cve-2099-0001"), asset="mail.example.com"),
            ASM.AssetParser,
            [{"name": "related-to", "entity_b": "mail.example.com", "entity_b_type": "Domain"}],
        ),
        (
            _flat_asset_record("typosq"),
            ASM.AssetParser,
            [{"name": "impersonates", "entity_b": "example-anon1.test", "entity_b_type": "Domain"}],
        ),
        (dict(_software_asset_record("cve-2099-0001"), asset="198.51.100.0/24"), ASM.AssetParser, []),
        (dict(_flat_asset_record("typosq"), typosqRootDomain="—"), ASM.AssetParser, []),
    ],
    ids=["cve-on-an-address", "cve-on-a-host", "look-alike-of-a-domain", "cve-on-a-range", "look-alike-without-a-root"],
)
def test_relationships_name_the_affected_host_or_the_resembled_domain_only_when_the_instance_asks(record, parser, relationships):
    """A CVE is `related-to` the host it was found on; a look-alike domain `impersonates` the domain it resembles."""
    assert [spec["relationships"] for spec in _specs(record, parser, _relating(relate_to_assets=True))] == [relationships]
    assert [spec["relationships"] for spec in _specs(record, parser)] == [[]]


def test_the_relationship_names_are_the_ones_the_server_knows():
    """CommonServerPython checks a relationship name against this list; `impersonates` reverses to `impersonated-by`."""
    names = ASM.EntityRelationship.Relationships
    assert ASM.IndicatorSpec.CVE_RELATIONSHIP == names.RELATED_TO == "related-to"
    assert ASM.IndicatorSpec.LOOKALIKE_RELATIONSHIP == names.IMPERSONATES == "impersonates"
    assert names.get_reverse("impersonates") == "impersonated-by"
    assert names.is_valid("impersonates")
    assert names.is_valid("related-to")
    assert not names.is_valid("resembles")


@pytest.mark.parametrize(
    "types,values",
    [
        ({ASM.IndicatorType.CVE}, ["CVE-2099-0001"]),
        ({ASM.IndicatorType.LOOKALIKE_DOMAIN}, ["example-anon1.example"]),
        (set(), []),
    ],
)
def test_only_the_selected_indicator_types_reach_the_script(types, values):
    selection = ASM.IndicatorSelection(frozenset(types))
    records = [(_software_asset_record("cve-2099-0001"), ASM.AssetParser), (_flat_asset_record("typosq"), ASM.AssetParser)]
    assert [spec["value"] for record, parser in records for spec in _specs(record, parser, selection)] == values


def test_every_fetched_record_carries_its_indicator_data_and_one_without_an_indicator_carries_none(client, mocker):
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(LEAKS_FLAT_RESPONSE))
    _, leaks = _fetcher(ASM.LeakFetcher, client, settings=_settings(extraction=_all_indicators())).fetch()
    page = dict(ASSETS_FLAT_RESPONSE, items=[_flat_asset_record("typosq"), _flat_asset_record("ip")])
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    _, assets = _fetcher(ASM.AssetFetcher, client, settings=_settings(extraction=_all_indicators())).fetch()
    data = {record["id"]: record["indicator_data"] for record in (json.loads(incident["rawJSON"]) for incident in leaks + assets)}
    assert data["issue-id-3"] == data["ip-id-001"] == ""
    assert [spec["value"] for spec in json.loads(data["typosq-id-001"])] == ["example-anon1.example"]


def test_a_command_output_carries_no_indicator_data(asset_commands, mocker):
    page = dict(ASSETS_FLAT_RESPONSE, items=[_flat_asset_record("typosq")])
    mocker.patch.object(asset_commands.client, "list_collection_page", return_value=page)
    main, _ = asset_commands.list_assets(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert "indicator_data" not in main.outputs[0]


def test_the_indicator_data_is_derived_and_a_change_of_the_verdict_or_the_relationships_re_emits_nothing(client, mocker):
    """The script runs once, on a new incident; the fields the data follows from are hashed."""
    assert "indicator_data" in ASM.ContentHash.EXCLUDED_FIELDS
    page = dict(ASSETS_FLAT_RESPONSE, items=[_flat_asset_record("typosq")])
    cache = _seen("company-uuid-001", _fetched(ASM.AssetParser, page["items"][0], extraction=_all_indicators()))
    mocker.patch.object(client, "create_collection_generator", return_value=_portions(page))
    settings = _settings(extraction=_relating(lookalike_verdict=ASM.LookalikeVerdict.MALICIOUS, relate_to_assets=True))
    _, incidents = _fetcher(
        ASM.AssetFetcher,
        client,
        company_id="company-uuid-001",
        last_run={ASM.AssetParser.SEEN_CACHE_KEY: cache},
        settings=settings,
    ).fetch()
    assert incidents == []


def test_the_indicator_data_field_is_a_hidden_long_text_like_the_policy_fields():
    fields = _incident_fields()
    identity = {"cliName", "id", "name", "description", "type"}
    shape = {key: value for key, value in fields["GIB ASM Indicator Data"].items() if key not in identity}
    assert shape == {key: value for key, value in fields["GIB ASM Skip Unchanged Updates"].items() if key not in identity}
    assert (fields["GIB ASM Indicator Data"]["cliName"], fields["GIB ASM Indicator Data"]["type"]) == (
        "gibasmindicatordata",
        "longText",
    )
    for incident_type, spec in _mapper()["mapping"].items():
        assert spec["internalMapping"]["GIB ASM Indicator Data"] == {"simple": "indicator_data"}, incident_type


def test_the_indicator_settings_sit_beside_create_indicators():
    """`lookalike_severity` sits among them, beside the other look-alike setting."""
    names = [parameter["name"] for parameter in INTEGRATION_YML["configuration"]]
    at = names.index("create_indicators")
    assert names[at + 1 : at + 4] == ["lookalike_verdict", "lookalike_severity", "relate_indicators"]
    verdict, relate = YML_PARAMETERS["lookalike_verdict"], YML_PARAMETERS["relate_indicators"]
    assert (verdict["type"], verdict["defaultvalue"], verdict["section"], verdict.get("advanced")) == (
        15,
        "None",
        "Collect",
        True,
    )
    assert verdict["options"] == [choice.value for choice in ASM.LookalikeVerdict]
    assert (relate["type"], relate["defaultvalue"], relate["section"], relate.get("advanced")) == (8, "false", "Collect", True)
    assert (
        ASM.IndicatorSelection.from_params({"lookalike_verdict": verdict["defaultvalue"]}).lookalike_verdict
        is ASM.LookalikeVerdict.NONE
    )
    assert "without a verdict" in relate["additionalinfo"]


def _pack_script(name):
    """A script of the pack, loaded from its own directory as the server runs it."""
    import importlib.util

    path = os.path.join(PACK_ROOT, "Scripts", name, f"{name}.py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_indicator_script_creates_what_the_fetch_hands_it(mocker):
    """The stamped data is the contract between the fetch and the script."""
    script = _pack_script("GIBASMCreateIndicators")
    selection = _relating(lookalike_verdict=ASM.LookalikeVerdict.MALICIOUS, relate_to_assets=True)
    issue = selection.stamp(ASM.IssueParser.parse(_vulnerability_issue_record("CVE-2099-0001"), DEFAULT_OPTIONS))
    typosq = selection.stamp(ASM.AssetParser.parse(_flat_asset_record("typosq"), DEFAULT_OPTIONS))
    calls = []
    mocker.patch.object(ASM.demisto, "args", return_value={})
    mocker.patch.object(
        ASM.demisto,
        "executeCommand",
        side_effect=lambda command, arguments: calls.append((command, arguments)) or [{"Type": 1, "Contents": "ok"}],
    )
    mocker.patch.object(ASM.demisto, "searchIndicators", return_value={"iocs": [], "total": 0})
    context = mocker.patch.object(ASM.demisto, "setContext")
    results = mocker.patch.object(script, "return_results")
    for incident_id, record in (("7", issue), ("8", typosq)):
        mocker.patch.object(
            ASM.demisto,
            "incident",
            return_value={"id": incident_id, "CustomFields": {"gibasmindicatordata": record["indicator_data"]}},
        )
        script.main()
    created = {arguments["value"]: arguments for command, arguments in calls if command == "createNewIndicator"}
    assert created["CVE-2099-0001"]["relatedIncidents"] == "7"
    assert "cvss" not in created["CVE-2099-0001"]
    assert (created["example-anon1.example"]["reputation"], created["example-anon1.example"]["relatedIncidents"]) == ("Bad", "8")
    assert (created["203.0.113.10"], created["example-anon1.test"]) == (
        {"value": "203.0.113.10", "type": "IP"},
        {"value": "example-anon1.test", "type": "Domain"},
    )
    returned = [
        relationship.to_entry()
        for call in results.call_args_list
        for entry in call.args[0]
        for relationship in entry.relationships or []
    ]
    related = [(entry["entityA"], entry["entityB"], entry["entityBType"], entry["brand"]) for entry in returned]
    assert related == [
        ("CVE-2099-0001", "203.0.113.10", "IP", ASM.IndicatorSpec.SOURCE),
        ("example-anon1.example", "example-anon1.test", "Domain", ASM.IndicatorSpec.SOURCE),
    ]
    assert [call.args[1][0]["created"] for call in context.call_args_list] == [True, True]


@pytest.mark.parametrize(
    "commands,prefix,keys",
    [
        (
            ("gibasm-list-issues", "gibasm-get-issue"),
            "GIBASM.Issue",
            {
                "asset_domains",
                "asset_ips",
                "mitre_technique_ids",
                "mitre_technique_names",
                "cve_id",
                "vulnerable_product",
                "summary",
            },
        ),
        (
            ("gibasm-list-assets",),
            "GIBASM.Asset",
            {"asset_category", "asset_domains", "asset_ips", "cve_id", "vulnerable_product", "alert_tags", "summary"},
        ),
        (
            ("gibasm-list-leaks",),
            "GIBASM.Leak",
            {"asset_domains", "mitre_technique_ids", "mitre_technique_names", "summary"},
        ),
    ],
)
def test_the_record_commands_declare_the_keys_the_native_fields_read_and_the_summary(commands, prefix, keys):
    for command in commands:
        declared = {output["contextPath"] for output in YML_COMMANDS[command]["outputs"]}
        assert {f"{prefix}.{key}" for key in keys} <= declared, command


@pytest.mark.parametrize(
    "commands,parser,keys",
    [
        (("gibasm-list-issues", "gibasm-get-issue"), ASM.IssueParser, {"headline", "cve_label", "port_text", "short_id"}),
        (("gibasm-list-assets",), ASM.AssetParser, {"asset_label", "short_id"}),
        (("gibasm-list-leaks",), ASM.LeakParser, {"count_text", "leak_date", "short_id"}),
    ],
    ids=["issues", "assets", "leaks"],
)
def test_the_record_commands_declare_the_keys_the_built_in_names_read(commands, parser, keys):
    placeholders = set(ASM.NameTemplate.placeholders(parser.NAME_TEMPLATE))
    assert keys & placeholders
    for command in commands:
        declared = {output["contextPath"] for output in YML_COMMANDS[command]["outputs"]}
        assert {f"{parser.OUTPUTS_PREFIX}.{key}" for key in keys | placeholders} <= declared, command


def test_a_status_write_that_cannot_be_kept_still_reports_the_write_and_logs_why(issue_commands, mocker):
    """ASM applied the write; without the ledger the next full re-walk still reads the record again."""
    mocker.patch.object(ASM, "set_to_integration_context_with_retries", side_effect=Exception("version conflict"))
    error = mocker.patch.object(ASM.demisto, "error")
    result = _write_issue_status(issue_commands, mocker, "solved")
    assert [(row["id"], row["outcome"]) for row in result.outputs] == [("issue-id-1", "written")]
    error.assert_called_once_with(
        "[GIBASM][gibasm-change-issue-status] the status written to issue-id-1 could not be kept for the next fetch: "
        "version conflict"
    )


COMPUTED_READ_PATHS = [
    "api/v1/dashboard/scores",
    "api/v1/reports/company-id-1",
    "api/v1/reports/company-id-1/last",
    "api/v1/reports/report-1/report",
]
DEFAULT_WAIT = ASM.ConnectionSettings.DEFAULT_REPORT_TIMEOUT
PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")


@pytest.mark.parametrize("path", COMPUTED_READ_PATHS)
def test_a_dashboard_or_report_request_is_retried_only_when_asm_cannot_have_started_computing(client, path):
    """A 429 and a connection that never opened are retried; a 5xx answer, a read timeout and a lost connection are not."""
    adapter = _adapter_for(client, path)
    # A plain adapter: the SDK's https adapter sends a request again when its answer fails to decompress.
    assert type(adapter) is ASM.ComputedReadAdapter
    retry = adapter.max_retries
    assert (retry.read, retry.other, tuple(retry.status_forcelist), retry.respect_retry_after_header) == (False, 0, (429,), False)
    assert retry.connect == retry.status == ASM.RetryPolicy.COMPUTED_READ_RETRIES
    assert set(retry.allowed_methods) == {"GET", "POST"}


def _pool_answering(mocker, monkeypatch, *outcomes, headers=None, body=b"{}"):
    """Patch urllib3's pool, below every adapter, to answer with `outcomes`, the last repeating; return each request's timeout."""
    for variable in PROXY_VARIABLES:
        monkeypatch.delenv(variable, raising=False)
    timeouts = []

    def make_request(pool, conn, method, url, **kwargs):
        timeouts.append(kwargs["timeout"])
        outcome = outcomes[min(len(timeouts), len(outcomes)) - 1]
        if isinstance(outcome, BaseException):
            raise outcome
        return HTTPResponse(
            body=io.BytesIO(body),
            status=outcome,
            headers={"Content-Type": "application/json", **(headers or {})},
            preload_content=False,
        )

    mocker.patch.object(HTTPConnectionPool, "_make_request", autospec=True, side_effect=make_request)
    mocker.patch("urllib3.util.retry.time.sleep")
    return timeouts


def test_a_dashboard_request_asm_does_not_answer_in_time_is_sent_once_and_names_the_wait(client, mocker, monkeypatch):
    """The SDK words every timeout as its own 120 s; the integration names the wait it set."""
    timeouts = _pool_answering(
        mocker, monkeypatch, ReadTimeoutError(None, f"{BASE_URL}/api/v1/dashboard/scores", "Read timed out.")
    )
    with pytest.raises(ASM.ApiError) as raised:
        client.get_dashboard_scores("company-id-1", None, None)
    assert len(timeouts) == 1
    assert str(raised.value) == ASM.Client.SLOW_ANSWER.format(operation="dashboard scores request", seconds=DEFAULT_WAIT)
    assert isinstance(raised.value.__cause__, ASM.ConnectionException)


@pytest.mark.parametrize("retry_after", [None, "1"], ids=["plain", "retry-after"])
@pytest.mark.parametrize("status", [500, 502, 503, 504, 413])
def test_a_dashboard_request_answered_with_a_server_error_or_a_413_is_not_sent_again(
    client, mocker, monkeypatch, status, retry_after
):
    """A gateway answers after ASM has computed for minutes, and a second request at once would wait as long again;
    urllib3 would resend a 413 or a 503 with `Retry-After`."""
    timeouts = _pool_answering(mocker, monkeypatch, status, headers={"Retry-After": retry_after} if retry_after else None)
    with pytest.raises(ASM.ApiError, match=str(status)):
        client.get_dashboard_scores("company-id-1", None, None)
    assert len(timeouts) == 1


@pytest.mark.parametrize("status", [503, 413])
def test_a_create_answered_with_retry_after_is_not_sent_again(client, mocker, monkeypatch, status):
    """urllib3 sends a 413 or a 503 that carries `Retry-After` again unless the policy turns that off."""
    timeouts = _pool_answering(mocker, monkeypatch, status, headers={"Retry-After": "1"})
    mocker.patch.object(ASM.demisto, "error")
    with pytest.raises(ASM.ApiError):
        client.create_company({"clientId": "c1"})
    assert len(timeouts) == 1


def test_a_dashboard_request_answered_with_429_is_sent_again(client, mocker, monkeypatch):
    """ASM answers a 429 before it computes anything."""
    timeouts = _pool_answering(mocker, monkeypatch, 429, 200)
    client.get_dashboard_scores("company-id-1", None, None)
    assert len(timeouts) == 2


def test_the_wait_for_a_dashboard_or_report_answer_follows_the_instance_and_the_call(mocker, monkeypatch):
    client = ASM.Client(base_url=BASE_URL, auth=("user@example.com", "KEY"), report_timeout=300)
    timeouts = _pool_answering(mocker, monkeypatch, 200)
    client.get_dashboard_scores("company-id-1", None, None)
    with client.waiting(45):
        client.get_last_report("company-id-1")
    client.get_report("report-1")
    with client.waiting(None):
        client.get_short_report("company-id-1")
    assert [timeout.read_timeout for timeout in timeouts] == [300, 45, 300, 300]
    # A connection that does not open quickly is not waited for as long as an answer is.
    assert {timeout.connect_timeout for timeout in timeouts} == {ASM.ComputedReadAdapter.CONNECT_TIMEOUT}


def test_a_dashboard_request_whose_connection_never_opens_is_tried_a_bounded_number_of_times(client, mocker, monkeypatch, caplog):
    refused = NewConnectionError(None, "Failed to establish a new connection")
    timeouts = _pool_answering(mocker, monkeypatch, refused)
    mocker.patch.object(ASM.demisto, "error")
    with pytest.raises(ASM.ApiError):
        client.get_dashboard_scores("company-id-1", None, None)
    assert len(timeouts) == 1 + ASM.RetryPolicy.COMPUTED_READ_RETRIES
    # urllib3 logs each retry and the SDK the failure, which the forwarder carries into the error log.
    caplog.clear()


@pytest.mark.parametrize("command", ["test-module", "gibasm-get-companies", "fetch-incidents"])
@pytest.mark.parametrize(
    "outcome",
    [
        401,
        403,
        404,
        429,
        500,
        503,
        200,
        ReadTimeoutError(None, f"{BASE_URL}/api/v1/companies", "Read timed out."),
        NewConnectionError(None, "Failed to establish a new connection"),
        ProtocolError("Connection aborted."),
    ],
    ids=["401", "403", "404", "429", "500", "503", "not-json", "timeout", "refused", "aborted"],
)
def test_a_failed_request_writes_neither_the_api_key_nor_the_authorization_header(mocker, monkeypatch, caplog, command, outcome):
    """Every answer is an HTML page that repeats the request's `Authorization` header, as a proxy's error page can."""
    api_key = "sample-api-key"
    credential = base64.b64encode(f"user@example.com:{api_key}".encode()).decode()
    _pool_answering(
        mocker,
        monkeypatch,
        outcome,
        headers={"Content-Type": "text/html"},
        body=f"<html>Authorization: Basic {credential}</html>".encode(),
    )
    logs = [mocker.patch.object(ASM.demisto, level) for level in ("debug", "info", "error")]
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    _, errors = _run_main(
        mocker,
        command,
        params={"credentials": {"identifier": "user@example.com", "password": api_key}, "companyId": "company-id-1"},
    )
    errors.assert_called_once()
    written = [str(call) for sink in (*logs, errors) for call in sink.call_args_list]
    assert not [line for line in written if api_key in line or credential in line or "Authorization" in line]
    # The SDK and urllib3 log each failure through `logging`.
    caplog.clear()


def test_a_feed_request_keeps_the_sdk_s_wait(client, mocker, monkeypatch):
    timeouts = _pool_answering(mocker, monkeypatch, 200)
    with client.waiting(45):
        client.list_collection_page(ASM.Collection.ISSUES, {"companyId": "company-id-1"})
    assert timeouts[0].read_timeout == ASM.RequestConsts.TIMEOUT


@pytest.mark.parametrize(
    "read",
    [
        lambda client: client.get_last_report("company-id-1"),
        lambda client: client.get_short_report("company-id-1"),
        lambda client: client.get_report("report-1"),
        lambda client: client.download_report("report-1"),
    ],
    ids=["last-report", "reports", "report", "report-file"],
)
def test_a_report_read_asm_does_not_answer_in_time_names_the_wait(client, mocker, monkeypatch, read):
    timeouts = _pool_answering(mocker, monkeypatch, ReadTimeoutError(None, f"{BASE_URL}/api/v1/reports", "Read timed out."))
    with pytest.raises(ASM.ApiError, match=rf"^ASM did not answer the .* within {DEFAULT_WAIT} s\. "), client.waiting(None):
        read(client)
    assert len(timeouts) == 1


def test_a_report_answer_that_stalls_mid_body_names_the_wait(client, mocker):
    """requests raises a body that stalls past the read timeout as a `ConnectionError` around urllib3's error."""
    stalled = ASM.requests.exceptions.ConnectionError(ReadTimeoutError(None, f"{BASE_URL}/api/v1/reports", "Read timed out."))
    mocker.patch.object(client.poller, "get_last_report", side_effect=_sdk_failure("Request failed: Read timed out.", stalled))
    with pytest.raises(ASM.ApiError) as raised:
        client.get_last_report("company-id-1")
    assert str(raised.value) == ASM.Client.SLOW_ANSWER.format(operation="last report request", seconds=DEFAULT_WAIT)


def test_a_report_read_that_failed_otherwise_is_reported_as_the_sdk_words_it(client, mocker):
    failure = _sdk_failure(
        f"Request to {BASE_URL}/api/v1/reports failed: Max retries exceeded",
        ASM.requests.exceptions.ConnectionError(
            MaxRetryError(None, f"{BASE_URL}/api/v1/reports", NewConnectionError(None, "Failed to establish a new connection"))
        ),
    )
    mocker.patch.object(client.poller, "get_last_report", side_effect=failure)
    with pytest.raises(ASM.ApiError) as raised:
        client.get_last_report("company-id-1")
    assert str(raised.value).endswith(f"failed: {failure}")


@pytest.mark.parametrize(
    "read,operation",
    [
        (lambda client: client.get_last_report("company-id-1"), "last report request"),
        (lambda client: client.get_dashboard_scores("company-id-1", None, None), "dashboard scores request"),
    ],
    ids=["last-report", "dashboard-scores"],
)
def test_a_computed_read_whose_connection_never_opened_names_the_connection_not_the_sdk_s_read_timeout(
    client, mocker, read, operation
):
    """The SDK reports "timed out after 120s" for a connection given 10 s on each of three attempts."""
    failure = _sdk_failure(
        f"Request to {BASE_URL}/api/v1/reports timed out after 120s: connect timed out",
        ASM.requests.exceptions.ConnectTimeout("connect timed out"),
    )
    mocker.patch.object(client.poller, "get_last_report", side_effect=failure)
    mocker.patch.object(client.poller, "get_dashboard_scores", side_effect=failure)
    with pytest.raises(ASM.ApiError) as raised:
        read(client)
    assert str(raised.value) == (
        f"No connection to ASM opened for the {operation}: it was tried 3 times, 10 s each, so the request never reached "
        "ASM. Check the network path to ASM, then run the command again."
    )
    assert "120s" not in str(raised.value)
    assert raised.value.__cause__ is failure


def test_the_dashboard_and_report_timeout_is_read_from_the_instance(mocker, monkeypatch):
    assert ASM.ConnectionSettings.from_params({}).report_timeout == ASM.ConnectionSettings.DEFAULT_REPORT_TIMEOUT == 270
    assert ASM.ConnectionSettings.from_params({"report_timeout": ""}).report_timeout == 270
    settings = ASM.ConnectionSettings.from_params({"report_timeout": "600"})
    assert settings.report_timeout == 600
    client = ASM.Client.from_settings(settings)
    timeouts = _pool_answering(mocker, monkeypatch, 200)
    client.get_dashboard_scores("company-id-1", None, None)
    assert timeouts[0].read_timeout == 600


@pytest.mark.parametrize(
    "raw,message",
    [
        ("soon", "`Dashboard and report timeout (seconds)` must be a whole number; got 'soon'."),
        ("1.5", "`Dashboard and report timeout (seconds)` must be a whole number; got '1.5'."),
        ("0", "`Dashboard and report timeout (seconds)` must be 1..1800; got 0."),
        ("1801", "`Dashboard and report timeout (seconds)` must be 1..1800; got 1801."),
    ],
)
def test_an_unusable_dashboard_and_report_timeout_fails_every_command_by_its_name(mocker, raw, message):
    mocker.patch.object(ASM.demisto, "error")
    results, errors = _run_main(mocker, "test-module", params={"report_timeout": raw})
    errors.assert_called_once_with(f"Failed to execute test-module. Error: {message}")
    results.assert_not_called()


def _dashboard(report_commands, mocker, at, **args):
    """Run `gibasm-get-dashboard-scores` for company-id-1 with the clock at `at`, in epoch seconds."""
    mocker.patch.object(ASM.time, "time", return_value=at)
    return report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-id-1", **args}))


def _asm_answering(report_commands, mocker, *outcomes):
    """Patch the client's dashboard read to return each raw answer, or raise each exception, in turn."""
    from ciaops import ASMDashboardScores

    answers = [
        outcome if isinstance(outcome, BaseException) else ASMDashboardScores(raw_response=outcome) for outcome in outcomes
    ]
    return mocker.patch.object(report_commands.client, "get_dashboard_scores", side_effect=answers)


ASM_DID_NOT_ANSWER = ASM.ApiError(ASM.Client.SLOW_ANSWER.format(operation="dashboard scores request", seconds=DEFAULT_WAIT))
KEY_OF_THE_DEFAULT_WINDOW = "company-id-1||"
MINUTE = 60


def test_dashboard_scores_say_when_asm_gave_them_and_keep_the_answer(report_commands, mocker, integration_context):
    _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    result = _dashboard(report_commands, mocker, NOW)
    assert (result.outputs["retrieved_at"], result.outputs["from_cache"], result.outputs["refresh_error"]) == (
        "2025-04-17T12:00:00Z",
        False,
        None,
    )
    assert ASM.DashboardScoreStore.get(KEY_OF_THE_DEFAULT_WINDOW) == ASM.KeptDashboardScores(
        KEY_OF_THE_DEFAULT_WINDOW, asked=NOW, waited=DEFAULT_WAIT, answer=DASHBOARD_RESPONSE, answered=NOW
    )
    assert list(integration_context) == [ASM.DashboardScoreStore.CONTEXT_KEY]
    assert result.readable_output.splitlines()[1] == "|current|previous|change|trend|retrieved_at|"


def test_a_kept_answer_younger_than_max_age_is_returned_without_asking_asm(report_commands, mocker):
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    first = _dashboard(report_commands, mocker, NOW, max_age="60")
    again = _dashboard(report_commands, mocker, NOW + 60 * MINUTE, max_age="60")
    assert asked.call_count == 1
    assert {key: again.outputs[key] for key in again.outputs if key not in ("from_cache",)} == {
        key: first.outputs[key] for key in first.outputs if key not in ("from_cache",)
    }
    assert again.outputs["from_cache"] is True
    assert again.raw_response == DASHBOARD_RESPONSE
    assert (
        "Answered from the instance's kept answer of 2025-04-17T12:00:00Z; ASM was not asked (`max_age` 60 minutes)."
        in again.readable_output
    )


def test_an_answer_older_than_max_age_is_asked_for_again(report_commands, mocker):
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE, DASHBOARD_RESPONSE)
    _dashboard(report_commands, mocker, NOW, max_age="60")
    again = _dashboard(report_commands, mocker, NOW + 61 * MINUTE, max_age="60")
    assert asked.call_count == 2
    assert (again.outputs["from_cache"], again.outputs["retrieved_at"]) == (False, "2025-04-17T13:01:00Z")


@pytest.mark.parametrize("max_age", [None, "", "0"])
def test_without_max_age_asm_is_asked_on_every_call(report_commands, mocker, max_age):
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE, DASHBOARD_RESPONSE)
    _dashboard(report_commands, mocker, NOW, max_age=max_age)
    _dashboard(report_commands, mocker, NOW + MINUTE, max_age=max_age)
    assert asked.call_count == 2


def test_a_request_asm_failed_returns_the_kept_answer_marked_with_the_failure_when_max_age_is_given(report_commands, mocker):
    _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE, ASM_DID_NOT_ANSWER)
    _dashboard(report_commands, mocker, NOW, max_age="60")
    result = _dashboard(report_commands, mocker, NOW + 120 * MINUTE, max_age="60")
    assert (result.outputs["current_score"], result.outputs["retrieved_at"], result.outputs["from_cache"]) == (
        7.6,
        "2025-04-17T12:00:00Z",
        True,
    )
    assert result.outputs["refresh_error"] == str(ASM_DID_NOT_ANSWER)
    assert f"ASM did not answer this request: {ASM_DID_NOT_ANSWER} The answer is the one ASM gave at 2025-04-17T12:00:00Z." in (
        result.readable_output
    )


def test_a_request_asm_failed_fails_the_command_without_max_age_and_is_remembered(report_commands, mocker):
    _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE, ASM_DID_NOT_ANSWER)
    _dashboard(report_commands, mocker, NOW)
    with pytest.raises(ASM.ApiError) as raised:
        _dashboard(report_commands, mocker, NOW + 120 * MINUTE)
    assert raised.value is ASM_DID_NOT_ANSWER
    assert ASM.DashboardScoreStore.get(KEY_OF_THE_DEFAULT_WINDOW) == ASM.KeptDashboardScores(
        KEY_OF_THE_DEFAULT_WINDOW,
        asked=NOW + 120 * MINUTE,
        waited=DEFAULT_WAIT,
        answer=DASHBOARD_RESPONSE,
        answered=NOW,
        error=str(ASM_DID_NOT_ANSWER),
    )


def test_after_a_failed_request_asm_is_not_asked_again_before_max_age_has_passed(report_commands, mocker):
    """Otherwise every render would send a request ASM is too loaded to answer, and start a computation each time."""
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE, ASM_DID_NOT_ANSWER, DASHBOARD_RESPONSE)
    _dashboard(report_commands, mocker, NOW, max_age="60")
    _dashboard(report_commands, mocker, NOW + 120 * MINUTE, max_age="60")
    held = _dashboard(report_commands, mocker, NOW + 150 * MINUTE, max_age="60")
    assert asked.call_count == 2
    assert (held.outputs["from_cache"], held.outputs["refresh_error"]) == (True, str(ASM_DID_NOT_ANSWER))
    assert held.readable_output.endswith(
        "ASM was not asked (`max_age` 60 minutes). The last request to ASM, at 2025-04-17T14:00:00Z, failed: "
        f"{ASM_DID_NOT_ANSWER}"
    )
    fresh = _dashboard(report_commands, mocker, NOW + 181 * MINUTE, max_age="60")
    assert asked.call_count == 3
    assert (fresh.outputs["from_cache"], fresh.outputs["refresh_error"]) == (False, None)


def test_a_company_asm_never_answered_for_fails_with_the_last_failure_until_max_age_has_passed(report_commands, mocker):
    asked = _asm_answering(report_commands, mocker, ASM_DID_NOT_ANSWER)
    with pytest.raises(ASM.ApiError):
        _dashboard(report_commands, mocker, NOW, max_age="60")
    with pytest.raises(ASM.RequestHeldBack) as raised:
        _dashboard(report_commands, mocker, NOW + 10 * MINUTE, max_age="60")
    assert asked.call_count == 1
    # The failure was logged when it happened; repeating it on every render would fill the server log.
    assert ASM.is_refusal(raised.value)
    assert str(raised.value) == (
        f"No request went out: The last dashboard-scores request for company company-id-1, at 2025-04-17T12:00:00Z, waited "
        f"{DEFAULT_WAIT} s and failed: {ASM_DID_NOT_ANSWER} ASM is asked again after 2025-04-17T13:00:00Z (`max_age` 60 "
        f"minutes), or now by a call without `max_age` or with a `timeout` of at least {2 * DEFAULT_WAIT} s."
    )


def test_cache_only_answers_from_the_kept_answer_whatever_its_age_and_never_asks_asm(report_commands, mocker):
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    _dashboard(report_commands, mocker, NOW)
    result = _dashboard(report_commands, mocker, NOW + 3 * ASM.SECONDS_IN_DAY, cache_only="true", max_age="60")
    assert asked.call_count == 1
    assert (result.outputs["from_cache"], result.outputs["retrieved_at"]) == (True, "2025-04-17T12:00:00Z")
    assert "ASM was not asked (`cache_only`)." in result.readable_output


def test_cache_only_without_a_kept_answer_is_refused(report_commands, mocker):
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    with pytest.raises(ASM.ConfigurationError) as raised:
        _dashboard(report_commands, mocker, NOW, cache_only="true")
    asked.assert_not_called()
    assert str(raised.value) == (
        "The instance keeps no dashboard scores ASM gave for company company-id-1 in this window; run the command "
        "without `cache_only` to ask ASM."
    )


def test_answers_are_kept_per_company_and_window(report_commands, mocker):
    other = {**DASHBOARD_RESPONSE, "overallScore": {"current": 3.1, "previous": 3.0, "change": 0.1}}
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE, other)
    _dashboard(report_commands, mocker, NOW, max_age="60")
    windowed = _dashboard(report_commands, mocker, NOW, max_age="60", date_from="2025-04-01", date_to="2025-04-10")
    kept = _dashboard(report_commands, mocker, NOW, max_age="60")
    assert asked.call_count == 2
    assert (windowed.outputs["current_score"], kept.outputs["current_score"]) == (3.1, 7.6)
    assert ASM.DashboardScoreStore.get("company-id-1|2025-04-01|2025-04-10").answer == other


def test_the_kept_answers_are_bounded_in_number_and_in_age(report_commands, mocker, integration_context):
    """Past the cap the oldest request is dropped first; below it, a request older than the retention is dropped."""
    cap = ASM.DashboardScoreStore.MAX_KEPT
    mocker.patch.object(ASM.DashboardScoreStore, "MAX_KEPT", 2)
    _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE, DASHBOARD_RESPONSE, DASHBOARD_RESPONSE, DASHBOARD_RESPONSE)
    for at, company in [(NOW, "company-a"), (NOW + 1, "company-b"), (NOW + 2, "company-c")]:
        mocker.patch.object(ASM.time, "time", return_value=at)
        report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": company}))
    assert set(ASM.DashboardScoreStore.load()) == {"company-b||", "company-c||"}
    mocker.patch.object(ASM.DashboardScoreStore, "MAX_KEPT", cap)
    # company-b's request is one second past the retention, company-c's exactly at it.
    mocker.patch.object(ASM.time, "time", return_value=NOW + ASM.DashboardScoreStore.RETENTION_SECONDS + 2)
    report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-d"}))
    assert set(ASM.DashboardScoreStore.load()) == {"company-c||", "company-d||"}


@pytest.mark.parametrize(
    "held",
    [
        "not json",
        json.dumps({"key": "company-id-1||"}),
        json.dumps([{"key": "company-id-1||", "asked": "yesterday"}, "x", {"asked": NOW}]),
        json.dumps([{"key": "company-id-1||", "asked": NOW, "answer": "not an object"}]),
    ],
)
def test_kept_answers_in_another_shape_are_passed_over(report_commands, mocker, integration_context, held):
    integration_context[ASM.DashboardScoreStore.CONTEXT_KEY] = held
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    result = _dashboard(report_commands, mocker, NOW, max_age="60")
    assert asked.call_count == 1
    assert result.outputs["from_cache"] is False
    assert ASM.DashboardScoreStore.load() == {
        "company-id-1||": ASM.KeptDashboardScores("company-id-1||", NOW, DEFAULT_WAIT, DASHBOARD_RESPONSE, NOW)
    }


def test_the_kept_answers_of_other_companies_survive_an_entry_in_another_shape(report_commands, mocker, integration_context):
    other = ASM.KeptDashboardScores("company-id-2||", NOW - MINUTE, DEFAULT_WAIT, DASHBOARD_RESPONSE, NOW - MINUTE)
    integration_context[ASM.DashboardScoreStore.CONTEXT_KEY] = json.dumps([other.as_entry(), "x"])
    _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    _dashboard(report_commands, mocker, NOW, max_age="60")
    assert ASM.DashboardScoreStore.load() == {
        "company-id-1||": ASM.KeptDashboardScores("company-id-1||", NOW, DEFAULT_WAIT, DASHBOARD_RESPONSE, NOW),
        "company-id-2||": other,
    }


def test_an_answer_that_cannot_be_kept_is_still_returned_and_the_reason_logged(report_commands, mocker):
    mocker.patch.object(ASM, "set_integration_context", side_effect=Exception("store unavailable"))
    error = mocker.patch.object(ASM.demisto, "error")
    _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    result = _dashboard(report_commands, mocker, NOW, max_age="60")
    assert result.outputs["current_score"] == 7.6
    logged = "[GIBASM][gibasm-get-dashboard-scores] the dashboard scores of company-id-1 could not be kept for later requests: "
    # Once for the in-flight mark, once for the answer.
    assert [call.args[0] for call in error.call_args_list] == [f"{logged}store unavailable"] * 2


def test_a_store_another_run_changed_meanwhile_is_read_again_before_it_is_written(report_commands, mocker, integration_context):
    """The store is written at the version read, so a change made in between fails the write with a version mismatch."""
    other = ASM.KeptDashboardScores("company-id-2||", NOW, DEFAULT_WAIT, DASHBOARD_RESPONSE, NOW)
    set_context = ASM.set_integration_context
    conflicts = []

    def set_at_version(context, sync=True, version=-1):
        if not conflicts:
            conflicts.append(version)
            integration_context[ASM.DashboardScoreStore.CONTEXT_KEY] = json.dumps([other.as_entry()])
            raise ValueError("DB version mismatch")
        return set_context(context, sync, version)

    mocker.patch.object(ASM, "set_integration_context", side_effect=set_at_version)
    _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    _dashboard(report_commands, mocker, NOW, max_age="60")
    assert set(ASM.DashboardScoreStore.load()) == {"company-id-1||", "company-id-2||"}


def test_a_store_that_keeps_changing_is_given_up_on_and_logged(report_commands, mocker):
    mocker.patch.object(ASM, "set_integration_context", side_effect=ValueError("DB version mismatch"))
    error = mocker.patch.object(ASM.demisto, "error")
    _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    assert _dashboard(report_commands, mocker, NOW).outputs["current_score"] == 7.6
    assert error.call_args.args[0].endswith(
        f"another run changed the integration context on each of {ASM.DashboardScoreStore.UPDATE_ATTEMPTS} attempts"
    )


def test_a_request_marks_itself_in_flight_before_it_goes_out(report_commands, mocker):
    """A render that starts while the request runs is answered from the store instead of sending its own."""
    from ciaops import ASMDashboardScores

    seen = []

    def answer(**_):
        seen.append(ASM.DashboardScoreStore.get(KEY_OF_THE_DEFAULT_WINDOW))
        return ASMDashboardScores(raw_response=DASHBOARD_RESPONSE)

    mocker.patch.object(report_commands.client, "get_dashboard_scores", side_effect=answer)
    _dashboard(report_commands, mocker, NOW, max_age="60")
    assert seen == [ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, NOW, DEFAULT_WAIT)]
    assert seen[0].in_flight(NOW)


def _stored_entry(kept, **changes):
    from dataclasses import replace

    return replace(kept, **changes).as_entry()


def test_a_call_while_a_request_is_in_flight_does_not_ask_asm_again(report_commands, mocker, integration_context):
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    _dashboard(report_commands, mocker, NOW, max_age="60")
    in_flight = ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, NOW + 30 * MINUTE, DEFAULT_WAIT, DASHBOARD_RESPONSE, NOW)
    integration_context[ASM.DashboardScoreStore.CONTEXT_KEY] = json.dumps([in_flight.as_entry()])
    held = _dashboard(report_commands, mocker, NOW + 31 * MINUTE, max_age="60")
    assert asked.call_count == 1
    assert (held.outputs["from_cache"], held.outputs["refresh_error"]) == (True, None)
    assert "A request to ASM has been in flight since 2025-04-17T12:30:00Z." in held.readable_output
    integration_context[ASM.DashboardScoreStore.CONTEXT_KEY] = json.dumps([_stored_entry(in_flight, answer=None, answered=None)])
    with pytest.raises(ASM.RequestHeldBack) as raised:
        _dashboard(report_commands, mocker, NOW + 31 * MINUTE, max_age="60")
    assert str(raised.value) == (
        "No request went out: The last dashboard-scores request for company company-id-1 went out at 2025-04-17T12:30:00Z "
        "and has not completed. ASM is asked again after 2025-04-17T13:30:00Z (`max_age` 60 minutes), or now by a call "
        "without `max_age`."
    )


def test_an_answer_stored_by_another_run_during_a_failed_request_stands(report_commands, mocker):
    """A failure is written over the entry as it is when the request fails, not as it was when the request went out."""
    newer = {**DASHBOARD_RESPONSE, "overallScore": {"current": 3.1, "previous": 3.0, "change": 0.1}}

    def fail(**_):
        ASM.DashboardScoreStore.update(
            KEY_OF_THE_DEFAULT_WINDOW,
            lambda current: ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, NOW + 1, DEFAULT_WAIT, newer, NOW + 5),
            "company-id-1",
        )
        raise ASM_DID_NOT_ANSWER

    mocker.patch.object(report_commands.client, "get_dashboard_scores", side_effect=fail)
    result = _dashboard(report_commands, mocker, NOW, max_age="60")
    assert ASM.DashboardScoreStore.get(KEY_OF_THE_DEFAULT_WINDOW) == ASM.KeptDashboardScores(
        KEY_OF_THE_DEFAULT_WINDOW, NOW + 1, DEFAULT_WAIT, newer, NOW + 5
    )
    assert (result.outputs["current_score"], result.outputs["refresh_error"]) == (3.1, str(ASM_DID_NOT_ANSWER))


def test_an_answer_that_arrives_while_a_later_request_is_in_flight_keeps_that_request_in_flight(report_commands, mocker):
    from ciaops import ASMDashboardScores

    def answer(**_):
        ASM.DashboardScoreStore.update(
            KEY_OF_THE_DEFAULT_WINDOW,
            lambda current: ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, NOW + 10, 900),
            "company-id-1",
        )
        return ASMDashboardScores(raw_response=DASHBOARD_RESPONSE)

    mocker.patch.object(report_commands.client, "get_dashboard_scores", side_effect=answer)
    mocker.patch.object(ASM.time, "time", side_effect=[NOW, NOW + 20])
    report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-id-1"}))
    stored = ASM.DashboardScoreStore.get(KEY_OF_THE_DEFAULT_WINDOW)
    assert (stored.asked, stored.waited, stored.answer, stored.answered) == (NOW + 10, 900, DASHBOARD_RESPONSE, NOW + 20)
    assert not stored.in_flight(NOW + 20)


def test_an_answer_older_than_the_kept_one_does_not_replace_it(report_commands, mocker):
    from ciaops import ASMDashboardScores

    newer = {**DASHBOARD_RESPONSE, "overallScore": {"current": 3.1, "previous": 3.0, "change": 0.1}}

    def answer(**_):
        ASM.DashboardScoreStore.update(
            KEY_OF_THE_DEFAULT_WINDOW,
            lambda current: ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, NOW + 5, DEFAULT_WAIT, newer, NOW + 30),
            "company-id-1",
        )
        return ASMDashboardScores(raw_response=DASHBOARD_RESPONSE)

    mocker.patch.object(report_commands.client, "get_dashboard_scores", side_effect=answer)
    mocker.patch.object(ASM.time, "time", side_effect=[NOW, NOW + 20])
    report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert ASM.DashboardScoreStore.get(KEY_OF_THE_DEFAULT_WINDOW).answer == newer


def test_a_failure_does_not_hold_back_a_call_that_would_wait_longer(report_commands, mocker):
    """A request the widget gave half a minute says nothing about one an analyst gives a quarter of an hour."""
    asked = _asm_answering(report_commands, mocker, ASM_DID_NOT_ANSWER, DASHBOARD_RESPONSE)
    with pytest.raises(ASM.ApiError):
        _dashboard(report_commands, mocker, NOW, max_age="60", timeout="30")
    with pytest.raises(ASM.RequestHeldBack):
        _dashboard(report_commands, mocker, NOW + MINUTE, max_age="60", timeout="30")
    result = _dashboard(report_commands, mocker, NOW + 2 * MINUTE, max_age="60", timeout="900")
    assert asked.call_count == 2
    assert result.outputs["from_cache"] is False


@pytest.mark.parametrize("wait", ["53", "57", "100", "111"])
def test_after_a_failure_a_render_whose_wait_moved_by_seconds_is_held_back(report_commands, mocker, wait):
    """The widget's wait moves by a few seconds from render to render, as its budget starts before the company list."""
    asked = _asm_answering(report_commands, mocker, ASM_DID_NOT_ANSWER, DASHBOARD_RESPONSE)
    with pytest.raises(ASM.ApiError):
        _dashboard(report_commands, mocker, NOW, max_age="60", timeout="52")
    with pytest.raises(ASM.RequestHeldBack) as held:
        _dashboard(report_commands, mocker, NOW + MINUTE, max_age="60", timeout=wait)
    assert asked.call_count == 1
    assert str(held.value).endswith("or now by a call without `max_age` or with a `timeout` of at least 112 s.")


@pytest.mark.parametrize("waited,retry_wait", [(30, 90), (52, 112), (60, 120), (DEFAULT_WAIT, 540), (900, 1800)])
def test_a_call_asks_again_within_max_age_after_a_failure_with_twice_the_wait_and_a_minute_more(waited, retry_wait):
    failed = ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, NOW, waited, error="ASM did not answer.")
    assert failed.retry_wait == retry_wait
    assert failed.holds_back(NOW + MINUTE, 60 * MINUTE, retry_wait - 1)
    assert not failed.holds_back(NOW + MINUTE, 60 * MINUTE, retry_wait)


def test_a_failure_past_the_longest_timeout_names_no_timeout_that_would_ask_again(report_commands, mocker):
    asked = _asm_answering(report_commands, mocker, ASM_DID_NOT_ANSWER)
    with pytest.raises(ASM.ApiError):
        _dashboard(report_commands, mocker, NOW, max_age="60", timeout="1000")
    with pytest.raises(ASM.RequestHeldBack) as held:
        _dashboard(report_commands, mocker, NOW + MINUTE, max_age="60", timeout="1800")
    assert asked.call_count == 1
    assert str(held.value).endswith("or now by a call without `max_age`.")


def test_the_refresh_asks_again_for_a_company_a_render_failed_for(report_commands, mocker):
    """The job's minutes of wait are what a render's failed request lacked."""
    _keep("company-a", NOW - 5 * MINUTE, error="ASM did not answer.", waited=95)
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    result = _refresh(report_commands, mocker, companies=ACTIVE_COMPANIES[2:], max_age="25", timeout="900", time_budget="1800")
    assert _asked_companies(asked) == ["company-a"]
    assert [row["outcome"] for row in result.outputs] == ["refreshed"]


def _unsettled(asked, waited=DEFAULT_WAIT, **kept):
    """An entry for a request sent at `asked` with no outcome, as a run Cortex stopped mid-request leaves it."""
    return ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, asked, waited, **kept)


def test_a_request_without_an_outcome_is_in_flight_until_its_wait_and_a_margin_have_passed():
    request = _unsettled(NOW)
    ends = NOW + DEFAULT_WAIT + ASM.KeptDashboardScores.IN_FLIGHT_MARGIN_SECONDS
    assert (request.in_flight(ends - 1), request.failure(ends - 1)) == (True, "")
    assert request.in_flight(ends) is False
    assert request.failure(ends) == (
        f"no outcome came back within {DEFAULT_WAIT + 45} s; the run that sent it was probably stopped, by an execution "
        "timeout below its wait or an engine restart."
    )
    answered = _unsettled(NOW, answer=DASHBOARD_RESPONSE, answered=NOW + 10)
    assert (answered.in_flight(NOW + 1), answered.failure(ends)) == (False, "")


def test_a_request_whose_run_was_stopped_holds_a_call_back_as_a_failure_not_as_in_flight(
    report_commands, mocker, integration_context
):
    """An in-flight mark that never expires would hold the company for all of `max_age` and read "in flight" for good."""
    integration_context[ASM.DashboardScoreStore.CONTEXT_KEY] = json.dumps([_unsettled(NOW).as_entry()])
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    with pytest.raises(ASM.RequestHeldBack) as held:
        _dashboard(report_commands, mocker, NOW + 10 * MINUTE, max_age="60")
    assert str(held.value) == (
        "No request went out: The last dashboard-scores request for company company-id-1, at 2025-04-17T12:00:00Z, waited "
        f"{DEFAULT_WAIT} s and failed: no outcome came back within {DEFAULT_WAIT + 45} s; the run that sent it was probably "
        "stopped, by an execution timeout below its wait or an engine restart. ASM is asked again after 2025-04-17T13:00:00Z "
        f"(`max_age` 60 minutes), or now by a call without `max_age` or with a `timeout` of at least {2 * DEFAULT_WAIT} s."
    )
    result = _dashboard(report_commands, mocker, NOW + 10 * MINUTE, max_age="60", timeout=str(2 * DEFAULT_WAIT))
    assert (asked.call_count, result.outputs["from_cache"]) == (1, False)


def test_kept_scores_name_a_stopped_request_as_their_refresh_error(report_commands, mocker, integration_context):
    stopped = _unsettled(NOW, answer=DASHBOARD_RESPONSE, answered=NOW - 60 * MINUTE)
    integration_context[ASM.DashboardScoreStore.CONTEXT_KEY] = json.dumps([stopped.as_entry()])
    within_the_wait = _dashboard(report_commands, mocker, NOW + MINUTE, max_age="60")
    assert within_the_wait.outputs["refresh_error"] is None
    assert "A request to ASM has been in flight since 2025-04-17T12:00:00Z." in within_the_wait.readable_output
    past_the_wait = _dashboard(report_commands, mocker, NOW + 10 * MINUTE, max_age="60")
    assert past_the_wait.outputs["refresh_error"] == stopped.failure(NOW + 10 * MINUTE)
    assert "in flight" not in past_the_wait.readable_output
    assert ASM.DashboardScoreStore.get(KEY_OF_THE_DEFAULT_WINDOW) == stopped


def test_the_refresh_reads_a_company_whose_request_was_stopped_as_failed(report_commands, mocker):
    _keep("company-a", NOW - 10 * MINUTE, NOW - 70 * MINUTE)
    _keep("company-b", NOW - 30 * MINUTE, NOW - 30 * MINUTE)
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    result = _refresh(report_commands, mocker, companies=ACTIVE_COMPANIES[1:], max_age="25", time_budget="600")
    assert _asked_companies(asked) == ["company-b"]
    held = {row["company_id"]: (row["outcome"], row["reason"]) for row in result.outputs}["company-a"]
    assert held == ("held", f"The last request, at 2025-04-17T11:50:00Z, failed: {_unsettled(NOW).failure(NOW + 10 * MINUTE)}")


def test_the_scores_say_when_asm_answered_not_when_the_request_went_out(report_commands, mocker):
    _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    mocker.patch.object(ASM.time, "time", side_effect=[NOW, NOW + 300])
    result = report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-id-1"}))
    assert result.outputs["retrieved_at"] == "2025-04-17T12:05:00Z"
    stored = ASM.DashboardScoreStore.get(KEY_OF_THE_DEFAULT_WINDOW)
    assert (stored.asked, stored.answered) == (NOW, NOW + 300)


def test_the_kept_answers_are_bounded_in_size(report_commands, mocker):
    mocker.patch.object(ASM.DashboardScoreStore, "MAX_BYTES", len(json.dumps(DASHBOARD_RESPONSE)) * 2 + 500)
    _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE, DASHBOARD_RESPONSE, DASHBOARD_RESPONSE)
    for at, company in [(NOW, "company-a"), (NOW + 1, "company-b"), (NOW + 2, "company-c")]:
        mocker.patch.object(ASM.time, "time", return_value=at)
        report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": company}))
    assert set(ASM.DashboardScoreStore.load()) == {"company-b||", "company-c||"}


@pytest.mark.parametrize(
    "command,read",
    [
        ("get_dashboard_scores", "get_dashboard_scores"),
        ("get_last_report", "get_last_report"),
        ("get_short_report", "get_reports"),
        ("get_report_by_id", "get_report"),
    ],
)
def test_the_timeout_argument_sets_the_wait_of_that_call(report_commands, mocker, command, read):
    from ciaops import ASMDashboardScores

    waits = []
    route = "api/v1/dashboard/scores" if command == "get_dashboard_scores" else "api/v1/reports/company-id-1"
    adapter = _adapter_for(report_commands.client, route)

    def answer(*args, **kwargs):
        waits.append(adapter.read_timeout)
        return LAST_REPORT_RESPONSE if read != "get_dashboard_scores" else ASMDashboardScores(raw_response=DASHBOARD_RESPONSE)

    mocker.patch.object(report_commands.client.poller, read, side_effect=answer)
    getattr(report_commands, command)(ASM.CommandArgs({"company_id": "company-id-1", "report_id": "report-1", "timeout": "600"}))
    getattr(report_commands, command)(ASM.CommandArgs({"company_id": "company-id-1", "report_id": "report-1"}))
    assert waits == [600, DEFAULT_WAIT]


@pytest.mark.parametrize(
    "args,message",
    [
        ({"max_age": "-1"}, "`max_age` must be 0 or greater; got -1."),
        ({"max_age": "an hour"}, "`max_age` must be a whole number; got 'an hour'."),
        ({"timeout": "0"}, "`timeout` must be 1..1800; got 0."),
        ({"timeout": "1801"}, "`timeout` must be 1..1800; got 1801."),
        ({"timeout": "long"}, "`timeout` must be a whole number; got 'long'."),
        ({"cache_only": "maybe"}, "`cache_only` must be `true` or `false`; got 'maybe'."),
    ],
)
def test_an_unusable_dashboard_argument_is_refused_before_any_request(report_commands, mocker, args, message):
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    with pytest.raises(ASM.ConfigurationError) as raised:
        report_commands.get_dashboard_scores(ASM.CommandArgs({"company_id": "company-id-1", **args}))
    assert str(raised.value) == message
    asked.assert_not_called()


def test_the_dashboard_and_report_commands_declare_the_wait_and_the_kept_answers():
    dashboard = YML_COMMANDS["gibasm-get-dashboard-scores"]
    assert {"max_age", "cache_only", "timeout"} <= {argument["name"] for argument in dashboard["arguments"]}
    assert {"GIBASM.DashboardScore.retrieved_at", "GIBASM.DashboardScore.from_cache", "GIBASM.DashboardScore.refresh_error"} <= {
        output["contextPath"] for output in dashboard["outputs"]
    }
    for command in ("gibasm-get-last-report", "gibasm-get-short-report", "gibasm-get-report-by-id"):
        assert "timeout" in {argument["name"] for argument in YML_COMMANDS[command]["arguments"]}, command
    [setting] = [param for param in INTEGRATION_YML["configuration"] if param["name"] == "report_timeout"]
    assert (setting["display"], setting["defaultvalue"], setting["section"], setting.get("advanced")) == (
        "Dashboard and report timeout (seconds)",
        "270",
        "Connect",
        True,
    )


def test_a_failure_with_no_entry_to_write_over_is_kept_as_one():
    """The in-flight mark is missing when the store could not take it; the failure is kept all the same."""
    assert ASM.ReportCommands._failed(None, KEY_OF_THE_DEFAULT_WINDOW, NOW, 30, "x") == ASM.KeptDashboardScores(
        KEY_OF_THE_DEFAULT_WINDOW, NOW, 30, error="x"
    )


REFRESH_PLAYBOOK = "Group-IB_ASM_-_Refresh_Security_Scores.yml"
ACTIVE_COMPANIES = [
    {"id": "company-z", "name": "Zeta", "status": "active"},
    {"id": "company-b", "name": "beta", "status": "active"},
    {"id": "company-a", "name": "Acme", "status": "active"},
]


def _refresh(report_commands, mocker, at=NOW, clock=(0.0,), companies=ACTIVE_COMPANIES, **args):
    """Run `gibasm-refresh-dashboard-scores` with the wall clock at `at` and the run clock reading `clock` in turn."""
    mocker.patch.object(ASM.time, "time", **({"return_value": at} if isinstance(at, int | float) else {"side_effect": at}))
    times = list(clock)
    mocker.patch.object(ASM.time, "monotonic", side_effect=lambda: times.pop(0) if len(times) > 1 else times[0])
    mocker.patch.object(report_commands.client, "list_companies", return_value=companies)
    return report_commands.refresh_dashboard_scores(ASM.CommandArgs(args))


def _asked_companies(asked):
    return [call.kwargs["company_id"] for call in asked.call_args_list]


def _keep(company_id, asked, answered=None, error="", waited=DEFAULT_WAIT):
    key = f"{company_id}||"
    answer = DASHBOARD_RESPONSE if answered is not None else None
    ASM.DashboardScoreStore.update(
        key, lambda current: ASM.KeptDashboardScores(key, asked, waited, answer, answered, error), company_id
    )


def test_the_refresh_asks_for_every_active_company_by_name_and_keeps_each_answer(report_commands, mocker):
    asked = _asm_answering(report_commands, mocker, *[DASHBOARD_RESPONSE] * 3)
    result = _refresh(report_commands, mocker)
    assert _asked_companies(asked) == ["company-a", "company-b", "company-z"]
    assert report_commands.client.list_companies.call_args.kwargs == {"status": "active"}
    assert result.outputs == [
        {
            "company_id": company,
            "company_name": name,
            "outcome": "refreshed",
            "retrieved_at": "2025-04-17T12:00:00Z",
            "reason": None,
        }
        for company, name in [("company-a", "Acme"), ("company-b", "beta"), ("company-z", "Zeta")]
    ]
    assert set(ASM.DashboardScoreStore.load()) == {"company-a||", "company-b||", "company-z||"}
    assert result.readable_output.startswith("### Group-IB ASM dashboard score refresh\n")
    assert "3 of 3 company(ies) refreshed." in result.readable_output


def test_the_refresh_takes_the_companies_the_widget_shows(report_commands, mocker):
    """The companies GIBASMDashboardWidget reports on: ten at most, chosen by name then ID."""
    widget = _pack_script("GIBASMDashboardWidget")
    assert ASM.ReportCommands.REFRESH_DEFAULT_LIMIT == widget.MAX_COMPANIES
    companies = [
        {"id": "company-2", "name": "acme"},
        {"id": "company-1", "name": "Acme"},
        {"id": "company-3", "name": "Beta"},
        {"id": "company-0", "name": None},
    ]
    asked = _asm_answering(report_commands, mocker, *[DASHBOARD_RESPONSE] * 3)
    _refresh(report_commands, mocker, companies=companies, limit="3")
    shown = sorted((widget.Company.from_context(company, None) for company in companies), key=lambda company: company.ordering)
    assert _asked_companies(asked) == [company.id for company in shown[:3]] == ["company-0", "company-1", "company-2"]


def test_the_refresh_asks_first_for_the_companies_asked_longest_ago(report_commands, mocker):
    """A run that cannot refresh every company leaves the most recently asked ones for the next."""
    _keep("company-a", NOW - 120 * MINUTE, NOW - 120 * MINUTE)
    _keep("company-z", NOW - 600 * MINUTE, NOW - 600 * MINUTE)
    asked = _asm_answering(report_commands, mocker, *[DASHBOARD_RESPONSE] * 3)
    _refresh(report_commands, mocker)
    assert _asked_companies(asked) == ["company-b", "company-z", "company-a"]


def test_the_refresh_holds_a_company_whose_last_request_is_younger_than_max_age(report_commands, mocker):
    _keep("company-a", NOW - 10 * MINUTE, NOW - 10 * MINUTE)
    _keep("company-b", NOW - 5 * MINUTE)
    _keep("company-z", NOW - 20 * MINUTE, error="ASM did not answer.")
    asked = _asm_answering(report_commands, mocker)
    result = _refresh(report_commands, mocker, max_age="50")
    asked.assert_not_called()
    assert {row["company_id"]: (row["outcome"], row["reason"]) for row in result.outputs} == {
        "company-a": ("held", "ASM answered at 2025-04-17T11:50:00Z, within `max_age`."),
        "company-b": ("held", "A request has been in flight since 2025-04-17T11:55:00Z."),
        "company-z": ("held", "The last request, at 2025-04-17T11:40:00Z, failed: ASM did not answer."),
    }


def test_the_refresh_asks_again_after_a_failure_when_it_waits_longer(report_commands, mocker):
    _keep("company-a", NOW - 20 * MINUTE, error="ASM did not answer.", waited=30)
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    _refresh(report_commands, mocker, companies=ACTIVE_COMPANIES[2:], max_age="50", timeout="900", time_budget="3600")
    assert _asked_companies(asked) == ["company-a"]


def test_the_refresh_keeps_to_its_time_budget(report_commands, mocker):
    """A request waits for what the budget leaves; once that is too little, the rest wait for the next run."""
    waits = []
    adapter = _adapter_for(report_commands.client, "api/v1/dashboard/scores")

    def answer(**_):
        waits.append(adapter.read_timeout)
        return ASM.ASMDashboardScores(raw_response=DASHBOARD_RESPONSE)

    mocker.patch.object(report_commands.client, "get_dashboard_scores", side_effect=answer)
    margin = ASM.ReportCommands.REFRESH_MARGIN_SECONDS
    result = _refresh(report_commands, mocker, clock=(0.0, 0.0, 200.0, 260.0), time_budget="300")
    assert waits == [min(DEFAULT_WAIT, 300 - margin), 300 - 200 - margin]
    assert [row["outcome"] for row in result.outputs] == ["refreshed", "refreshed", "deferred"]
    assert result.outputs[2]["reason"] == ASM.ReportCommands.REFRESH_DEFERRED_REASON


def test_a_refresh_reason_that_quotes_a_gateway_page_reads_as_one_line_without_markup(report_commands, mocker):
    page = "<html>\n<head><title>502 Bad Gateway</title></head>\n<body>" + "<p>upstream unavailable</p>\n" * 40 + "</body></html>"
    gateway = ASM.ApiError(f"ASM dashboard scores request failed: Unexpected HTTP status code: 502. Response: '{page}'")
    _asm_answering(report_commands, mocker, gateway)
    result = _refresh(report_commands, mocker, companies=ACTIVE_COMPANIES[2:])
    reason = result.outputs[0]["reason"]
    assert reason.startswith("ASM dashboard scores request failed: Unexpected HTTP status code: 502. Response: ' 502 Bad Gateway")
    assert ("<" in reason, "\n" in reason, len(reason)) == (False, False, ASM.RefreshRow.REASON_LIMIT)
    assert reason.endswith("...")
    assert "<p>" not in result.readable_output
    assert ASM.RefreshRow.one_line(ASM.ReportCommands.REFRESH_DEFERRED_REASON) == ASM.ReportCommands.REFRESH_DEFERRED_REASON


def test_a_company_asm_fails_for_does_not_stop_the_refresh(report_commands, mocker):
    asked = _asm_answering(report_commands, mocker, ASM_DID_NOT_ANSWER, DASHBOARD_RESPONSE, DASHBOARD_RESPONSE)
    result = _refresh(report_commands, mocker)
    assert len(_asked_companies(asked)) == 3
    assert (result.outputs[0]["outcome"], result.outputs[0]["reason"]) == ("failed", str(ASM_DID_NOT_ANSWER))
    assert ASM.DashboardScoreStore.get("company-a||").error == str(ASM_DID_NOT_ANSWER)
    assert "2 of 3 company(ies) refreshed." in result.readable_output


def test_the_refresh_takes_the_companies_it_is_given(report_commands, mocker):
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE, DASHBOARD_RESPONSE)
    result = _refresh(report_commands, mocker, company_id="company-q, company-p, company-q")
    report_commands.client.list_companies.assert_not_called()
    assert sorted(_asked_companies(asked)) == ["company-p", "company-q"]
    assert {row["company_name"] for row in result.outputs} == {None}


def test_the_refresh_paces_its_requests_the_company_list_included(report_commands, mocker):
    report_commands.limits = ASM.RequestLimits(request_delay=1.5)
    sleep = mocker.patch.object(ASM.time, "sleep")
    _asm_answering(report_commands, mocker, *[DASHBOARD_RESPONSE] * 3)
    _refresh(report_commands, mocker)
    # The company list goes first, then each of the three score requests waits the delay.
    assert [call.args for call in sleep.call_args_list] == [(1.5,)] * 3


def test_a_company_asm_failed_for_is_asked_after_the_others_in_the_next_run(report_commands, mocker):
    """Asked first again, a company ASM cannot answer would take every run's budget. Never-asked companies go first, then
    those whose last request did not fail, then the failed ones, each group oldest request first."""
    asked = _asm_answering(report_commands, mocker, ASM_DID_NOT_ANSWER, DASHBOARD_RESPONSE, ASM_DID_NOT_ANSWER)
    _refresh(report_commands, mocker, at=(NOW + minute * MINUTE for minute in range(10)))
    assert _asked_companies(asked) == ["company-a", "company-b", "company-z"]
    asked = _asm_answering(report_commands, mocker, *[DASHBOARD_RESPONSE] * 4)
    never_asked = {"id": "company-c", "name": "Charlie", "status": "active"}
    _refresh(report_commands, mocker, at=NOW + 60 * MINUTE, companies=[*ACTIVE_COMPANIES, never_asked])
    assert _asked_companies(asked) == ["company-c", "company-b", "company-a", "company-z"]


def test_a_request_started_elsewhere_during_the_run_holds_the_company(report_commands, mocker):
    """The entry is read again just before each company, so a request the widget started meanwhile is not sent twice."""
    from ciaops import ASMDashboardScores

    def answer(**kwargs):
        _keep("company-z", NOW, waited=900)
        return ASMDashboardScores(raw_response=DASHBOARD_RESPONSE)

    asked = mocker.patch.object(report_commands.client, "get_dashboard_scores", side_effect=answer)
    result = _refresh(report_commands, mocker, companies=ACTIVE_COMPANIES[:2], max_age="50")
    assert _asked_companies(asked) == ["company-b"]
    assert [(row["company_id"], row["outcome"]) for row in result.outputs] == [("company-b", "refreshed"), ("company-z", "held")]


def test_a_refresh_with_no_active_company_says_so(report_commands, mocker):
    result = _refresh(report_commands, mocker, companies=[])
    assert result.outputs == []
    assert result.readable_output == "No active company to refresh."


@pytest.mark.parametrize(
    "args,message",
    [
        ({"time_budget": "59"}, "`time_budget` must be 60..86400; got 59."),
        ({"time_budget": "soon"}, "`time_budget` must be a whole number; got 'soon'."),
        ({"limit": "0"}, "`limit` must be 1 or greater; got 0."),
        ({"limit": "21"}, "`limit` must be 1..20; got 21."),
        (
            {"company_id": ",".join(f"company-{index}" for index in range(21))},
            "`company_id` takes 20 companies at most, as many as the instance keeps scores for; got 21.",
        ),
        ({"max_age": "-1"}, "`max_age` must be 0 or greater; got -1."),
    ],
)
def test_an_unusable_refresh_argument_is_refused_before_any_request(report_commands, mocker, args, message):
    asked = _asm_answering(report_commands, mocker)
    with pytest.raises(ASM.ConfigurationError) as raised:
        _refresh(report_commands, mocker, **args)
    assert str(raised.value) == message
    asked.assert_not_called()
    report_commands.client.list_companies.assert_not_called()


def test_the_refresh_command_declares_its_arguments_and_outputs():
    command = YML_COMMANDS["gibasm-refresh-dashboard-scores"]
    defaults = {argument["name"]: argument.get("defaultValue") for argument in command["arguments"]}
    assert defaults == {"company_id": None, "limit": "10", "max_age": "50", "timeout": None, "time_budget": "240"}
    assert {output["contextPath"] for output in command["outputs"]} == {
        f"GIBASM.DashboardScoreRefresh.{key}" for key in ("company_id", "company_name", "outcome", "retrieved_at", "reason")
    }
    assert ASM.ReportCommands.REFRESH_DEFAULT_BUDGET == 240


def test_the_refresh_playbook_runs_the_refresh_on_the_instance_it_names_and_closes_its_job_incident_when_asked():
    """On Cortex XSOAR 8, `using=""` runs the command nowhere and only an absent `using` runs it on every enabled instance;
    `execution-timeout` is applied when given as `simple` and left empty when given as `complex`."""
    playbook = _playbooks()[REFRESH_PLAYBOOK]
    assert playbook["name"] == "Group-IB ASM - Refresh Security Scores"
    assert playbook["marketplaces"] == ["xsoar"]
    inputs = {item["key"]: item["value"].get("simple") for item in playbook["inputs"]}
    assert inputs == {
        "Instance": None,
        "CompanyIDs": None,
        "Limit": "10",
        "MaxAge": "25",
        "Timeout": "900",
        "TimeBudget": "1800",
        "ExecutionTimeout": "1860",
        "CloseJobIncident": "true",
    }
    tasks = playbook["tasks"]
    scripts = {task["task"].get("script") for task in tasks.values()} - {None}
    assert scripts == {"|||gibasm-refresh-dashboard-scores", "Builtin|||closeInvestigation"}
    [gate] = tasks[playbook["starttaskid"]]["nexttasks"]["#none#"]
    [condition] = tasks[gate]["conditions"]
    [[clause]] = condition["condition"]
    assert (condition["label"], clause["operator"], clause["left"]["value"]) == (
        "yes",
        "isNotEmpty",
        {"complex": {"root": "inputs.Instance"}},
    )
    [named] = tasks[gate]["nexttasks"]["yes"]
    [every] = tasks[gate]["nexttasks"]["#default#"]
    arguments = {
        argument: {"complex": {"root": f"inputs.{key}"}}
        for argument, key in [
            ("company_id", "CompanyIDs"),
            ("limit", "Limit"),
            ("max_age", "MaxAge"),
            ("timeout", "Timeout"),
            ("time_budget", "TimeBudget"),
        ]
    }
    arguments["execution-timeout"] = {"simple": "${inputs.ExecutionTimeout}"}
    assert tasks[named]["scriptarguments"] == {**arguments, "using": {"simple": "${inputs.Instance}"}}
    assert tasks[every]["scriptarguments"] == arguments
    refreshes = {task_id for task_id, task in tasks.items() if task["task"].get("script") == "|||gibasm-refresh-dashboard-scores"}
    assert refreshes == {named, every}
    closes = {
        task["scriptarguments"]["closeReason"]["simple"]: task_id
        for task_id, task in tasks.items()
        if task["task"].get("script") == "Builtin|||closeInvestigation"
    }
    assert set(closes) == {"Resolved", "Other"}
    assert "failed" in tasks[closes["Other"]]["scriptarguments"]["closeNotes"]["simple"]
    for refresh in (named, every):
        assert (tasks[refresh]["continueonerror"], tasks[refresh]["continueonerrortype"]) == (True, "errorPath")
        branches = tasks[refresh]["nexttasks"]
        assert set(branches) == {"#none#", "#error#"}
        for branch, reason in (("#none#", "Resolved"), ("#error#", "Other")):
            [decision] = branches[branch]
            [[asked]] = tasks[decision]["conditions"][0]["condition"]
            assert asked["left"]["value"] == {"complex": {"root": "inputs.CloseJobIncident"}}
            assert tasks[decision]["nexttasks"]["yes"] == [closes[reason]]
            [done] = tasks[decision]["nexttasks"]["#default#"]
            assert tasks[done]["type"] == "title"
            assert tasks[closes[reason]]["nexttasks"]["#none#"] == [done]
    # The default command run has a minute beyond the default budget.
    assert int(inputs["ExecutionTimeout"]) - int(inputs["TimeBudget"]) >= 60
    assert all(task.get("continueonerror") is True for task in tasks.values() if task["type"] not in ("start", "title"))


def test_every_playbook_input_is_used_as_demisto_sdk_finds_inputs_in_use():
    """PB118: demisto-sdk reads the inputs a playbook uses with a regex over its text, `inputs.<key>`."""
    directory = os.path.join(PACK_ROOT, "Playbooks")
    for filename, playbook in _playbooks().items():
        with open(os.path.join(directory, filename), encoding="utf-8") as handle:
            text = handle.read()
        used = {
            match.split(".")[1] for match in re.findall(r"inputs\.[-\w ?!():]+", text) if not match.split(".")[1].startswith(" ")
        }
        declared = {item["key"] for item in playbook.get("inputs") or []}
        assert declared <= {key.strip() for key in used}, (filename, declared - used)


@pytest.mark.parametrize("status", [500, 502, 503])
def test_a_create_answered_with_a_5xx_says_the_outcome_is_unknown(client, mocker, caplog, status):
    """From 500 up, ASM may have applied the write before it answered; below 500 it did not."""
    mocker.patch.object(ASM.demisto, "error")
    adapter = _answering(mocker, client, status, {"status": "error"})
    with pytest.raises(ASM.ApiError) as raised:
        client.create_company({"clientId": "c1"})
    assert adapter.send.call_count == 1
    assert str(raised.value).endswith(ASM.RetryPolicy.UNKNOWN_OUTCOME)
    caplog.clear()


def test_a_held_back_call_begins_with_the_mark_the_widget_reads(report_commands, mocker, integration_context):
    """GIBASMDashboardWidget tells a call that sent no request from a failed request by this mark, and goes on asking."""
    widget = _pack_script("GIBASMDashboardWidget")
    _asm_answering(report_commands, mocker, ASM_DID_NOT_ANSWER)
    with pytest.raises(ASM.ApiError) as failed:
        _dashboard(report_commands, mocker, NOW, max_age="60")
    with pytest.raises(ASM.RequestHeldBack) as after_a_failure:
        _dashboard(report_commands, mocker, NOW + MINUTE, max_age="60")
    in_flight = ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, NOW + 2 * MINUTE, DEFAULT_WAIT)
    integration_context[ASM.DashboardScoreStore.CONTEXT_KEY] = json.dumps([in_flight.as_entry()])
    with pytest.raises(ASM.RequestHeldBack) as while_in_flight:
        _dashboard(report_commands, mocker, NOW + 3 * MINUTE, max_age="60")
    assert str(after_a_failure.value).startswith(widget.HELD_BACK_MARK)
    assert str(while_in_flight.value).startswith(widget.HELD_BACK_MARK)
    assert widget.HELD_BACK_MARK not in str(failed.value)


def test_a_refresh_timeout_below_the_minimum_wait_is_used_as_given(report_commands, mocker):
    """What is left of the budget alone defers a company; a short `timeout` is the operator's choice."""
    waits = []
    adapter = _adapter_for(report_commands.client, "api/v1/dashboard/scores")

    def answer(**_):
        waits.append(adapter.read_timeout)
        return ASM.ASMDashboardScores(raw_response=DASHBOARD_RESPONSE)

    mocker.patch.object(report_commands.client, "get_dashboard_scores", side_effect=answer)
    # The second company finds the minimum wait left of the budget, the third one second less.
    last_asked = 300 - ASM.ReportCommands.REFRESH_MARGIN_SECONDS - ASM.ReportCommands.REFRESH_MIN_WAIT_SECONDS
    result = _refresh(report_commands, mocker, clock=(0.0, 0.0, last_asked, last_asked + 1), timeout="20", time_budget="300")
    assert waits == [20, 20]
    assert [row["outcome"] for row in result.outputs] == ["refreshed", "refreshed", "deferred"]


def test_a_failure_leaves_the_entry_to_a_request_that_went_out_after_it(report_commands, mocker):
    later = ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, NOW + 1, 900)

    def fail(**_):
        ASM.DashboardScoreStore.update(KEY_OF_THE_DEFAULT_WINDOW, lambda current: later, "company-id-1")
        raise ASM_DID_NOT_ANSWER

    mocker.patch.object(report_commands.client, "get_dashboard_scores", side_effect=fail)
    with pytest.raises(ASM.ApiError):
        _dashboard(report_commands, mocker, NOW)
    stored = ASM.DashboardScoreStore.get(KEY_OF_THE_DEFAULT_WINDOW)
    assert stored == later
    assert stored.in_flight(NOW)


def test_a_failure_leaves_an_answer_asm_gave_after_the_request_went_out(report_commands, mocker):
    earlier = ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, NOW - 1, DEFAULT_WAIT, DASHBOARD_RESPONSE, NOW + 5)

    def fail(**_):
        ASM.DashboardScoreStore.update(KEY_OF_THE_DEFAULT_WINDOW, lambda current: earlier, "company-id-1")
        raise ASM_DID_NOT_ANSWER

    mocker.patch.object(report_commands.client, "get_dashboard_scores", side_effect=fail)
    with pytest.raises(ASM.ApiError):
        _dashboard(report_commands, mocker, NOW)
    assert ASM.DashboardScoreStore.get(KEY_OF_THE_DEFAULT_WINDOW) == earlier


def test_a_request_after_a_failed_one_is_in_flight_while_it_runs(report_commands, mocker, integration_context):
    """A render meanwhile reads the running request, not the earlier failure."""
    from ciaops import ASMDashboardScores

    failed = ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, NOW - 120 * MINUTE, DEFAULT_WAIT, error=str(ASM_DID_NOT_ANSWER))
    integration_context[ASM.DashboardScoreStore.CONTEXT_KEY] = json.dumps([failed.as_entry()])
    seen = []

    def answer(**_):
        seen.append(ASM.DashboardScoreStore.get(KEY_OF_THE_DEFAULT_WINDOW))
        return ASMDashboardScores(raw_response=DASHBOARD_RESPONSE)

    mocker.patch.object(report_commands.client, "get_dashboard_scores", side_effect=answer)
    _dashboard(report_commands, mocker, NOW)
    assert seen == [ASM.KeptDashboardScores(KEY_OF_THE_DEFAULT_WINDOW, NOW, DEFAULT_WAIT)]
    assert seen[0].in_flight(NOW)


def test_the_refresh_holds_a_failed_company_when_the_budget_leaves_no_longer_wait_than_it_had(report_commands, mocker):
    """The hold compares the wait this run can give, not the `timeout`: a request now would wait no longer than the failed one."""
    _keep("company-a", NOW - 20 * MINUTE, error="ASM did not answer.", waited=DEFAULT_WAIT)
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    budget = DEFAULT_WAIT + ASM.ReportCommands.REFRESH_MARGIN_SECONDS - 5
    result = _refresh(
        report_commands, mocker, companies=ACTIVE_COMPANIES[2:], max_age="50", timeout="900", time_budget=str(budget)
    )
    asked.assert_not_called()
    assert [row["outcome"] for row in result.outputs] == ["held"]


def test_the_refresh_passes_over_a_listed_company_without_an_id(report_commands, mocker):
    asked = _asm_answering(report_commands, mocker, DASHBOARD_RESPONSE)
    listed = [{"name": "Nameless"}, {"id": "", "name": "Empty"}, ACTIVE_COMPANIES[0]]
    result = _refresh(report_commands, mocker, companies=listed)
    assert _asked_companies(asked) == ["company-z"]
    assert [row["company_id"] for row in result.outputs] == ["company-z"]


_CONDITION_OPERATORS = {
    "in": lambda left, right: left in right,
    "isNotEmpty": lambda left, right: left not in (None, "", []),
    "greaterThanOrEqual": lambda left, right: float(left) >= float(right),
    "isEqualString": lambda left, right: left == right,
}
# The condition that opens each triage playbook's escalation, and the task an escalation reaches first.
_ESCALATIONS = {
    _ISSUE_TRIAGE: ("Does the severity warrant escalation?", "Start the remediation SLA"),
    _LEAK_RESPONSE: ("Does the severity warrant escalation?", "Escalate to the security lead"),
}
_ESCALATE_TO_THE_LEAD = _ESCALATIONS[_LEAK_RESPONSE][1]


def _argument(argument, incident):
    """A transformer argument: a fixed text, or the incident field a context path names."""
    value = argument["value"]["simple"]
    if not argument.get("iscontext"):
        return value
    root, _, accessor = value.partition(".")
    assert root == "incident", value
    return incident.get(accessor)


def _transformed(operator, resolved, args, incident):
    """Apply one playbook transformer to `resolved`; a split keeps empty parts, so an empty text gives one empty part."""
    text = {name: str(_argument(argument, incident) or "") for name, argument in args.items() if "value" in argument}
    if operator == "splitAndTrim":
        return [part.strip() for part in str(resolved or "").split(text["delimiter"])]
    if operator == "replace":
        limit = int(text["limit"]) if text.get("limit") else -1
        return str(resolved or "").replace(text["toReplace"], text.get("replaceWith", ""), limit)
    assert operator == "concat", operator
    return text.get("prefix", "") + str(resolved or "") + text.get("suffix", "")


def _command_rows(source, incident):
    """What an operand reads from the rows a command left: the accessor of every row its filters keep.

    The walk keeps a command's rows on the incident under the command's context root.
    """
    rows = incident.get(source["root"]) or []
    for group in source.get("filters") or []:
        rows = [row for row in rows if any(_row_holds(term, row, source["root"], incident) for term in group)]
    return [row.get(source["accessor"]) for row in rows]


def _row_holds(term, row, root, incident):
    left = row.get(term["left"]["value"]["simple"].removeprefix(f"{root}."))
    right = _argument(term["right"], incident)
    if term.get("ignorecase"):
        left, right = str(left).casefold(), str(right).casefold()
    return _CONDITION_OPERATORS[term["operator"]](left, right)


def _operand(value, incident, inputs):
    """An operand as the playbook reads it: a fixed value, an incident field, an input or a command's rows, through its
    transformers."""
    if "simple" in value:
        return value["simple"]
    source = value["complex"]
    if source["root"] == "incident":
        resolved = incident.get(source["accessor"])
    elif source["root"] in _STATUS_ROWS.values():
        resolved = _command_rows(source, incident)
    else:
        resolved = inputs[source["root"].removeprefix("inputs.")]
    for transformer in source.get("transformers") or []:
        resolved = _transformed(transformer["operator"], resolved, transformer.get("args") or {}, incident)
    return resolved


def _holds(term, incident, inputs):
    """Whether a condition term holds; as in Cortex, a list on the left side holds when one of its items does."""
    left = _operand(term["left"]["value"], incident, inputs)
    right = _operand(term["right"]["value"], incident, inputs) if "right" in term else None
    if term.get("ignorecase"):
        left, right = str(left).casefold(), str(right).casefold()
    test = _CONDITION_OPERATORS[term["operator"]]
    if isinstance(left, list) and term["operator"] != "isNotEmpty":
        return any(test(item, right) for item in left)
    return test(left, right)


def _branch(task, incident, inputs):
    """The label a condition task takes: the first whose groups all hold, a group holding when one of its terms does."""
    for condition in task["conditions"]:
        if all(any(_holds(term, incident, inputs) for term in group) for group in condition["condition"]):
            return condition["label"]
    return "#default#"


def _reached(filename, start, incident, inputs):
    """The name of the first task past the conditions the playbook evaluates from the condition named `start`."""
    tasks = _playbooks()[filename]["tasks"]
    task_id = _task_named(tasks, start)
    while tasks[task_id]["type"] == "condition" and "conditions" in tasks[task_id]:
        [task_id] = tasks[task_id]["nexttasks"][_branch(tasks[task_id], incident, inputs)]
    return tasks[task_id]["task"]["name"]


def _leak_incident(disclosure=None, **body):
    """The incident fields the mapper fills for a fetched leak with `body` merged into its body, parsed under `disclosure`."""
    record = LEAKS_FLAT_RESPONSE["items"][0]
    options = DEFAULT_OPTIONS if disclosure is None else _options(disclosure=disclosure)
    parsed = _fetched(ASM.LeakParser, {**record, "body": {**record["body"], **body}}, options=options)
    fields = _incident_fields()
    mapping = _mapper()["mapping"]["GIB ASM Leak"]["internalMapping"]
    return {fields[name]["cliName"] if name in fields else name: parsed.get(source["simple"]) for name, source in mapping.items()}


@pytest.mark.parametrize("filename", list(_ESCALATIONS))
def test_a_triage_playbook_escalates_at_the_severity_its_input_names(filename):
    """High (3) by default; the operator changes the threshold through the input, without editing a task."""
    inputs = _input_defaults(_playbooks()[filename])
    assert inputs["EscalationSeverity"] == "3"
    start, escalation = _ESCALATIONS[filename]
    # Still detected in ASM, and from no exposure source the leak playbook escalates by.
    unsourced = {"gibasmstatus": "Detected", "gibasmtype": "", "gibasmleaktype": ""}
    assert _reached(filename, start, {**unsourced, "severity": 3}, inputs) == escalation
    assert _reached(filename, start, {**unsourced, "severity": 2}, inputs) != escalation
    assert _reached(filename, start, {**unsourced, "severity": 2}, {**inputs, "EscalationSeverity": "2"}) == escalation


@pytest.mark.parametrize(
    "body,escalated",
    [
        ({"type": "Credentials from phishing or malware attack", "leakType": "Combolist"}, True),
        ({"type": "Credentials in massive leaks", "leakType": "Combolist, Stealer logs cloud"}, True),
        ({"type": "Credentials in massive leaks", "leakType": "TG Bot (Stealer logs)"}, True),
        ({"type": "Credentials in massive leaks", "leakType": "TG Leaks (Stealer logs), Combolist"}, True),
        ({"type": "Credentials in massive leaks", "leakType": "Massive leak, Combolist"}, False),
        ({"type": "Credentials in massive leaks", "leakType": "Combolist", "status": "High severity"}, True),
    ],
)
def test_the_leak_playbook_escalates_a_phishing_malware_or_stealer_log_exposure_whatever_its_severity(body, escalated):
    """Phishing, malware and stealer-log credentials are an active theft; a massive leak escalates by severity alone."""
    inputs = _input_defaults(_playbooks()[_LEAK_RESPONSE])
    reached = _reached(_LEAK_RESPONSE, _ESCALATIONS[_LEAK_RESPONSE][0], _leak_incident(**body), inputs)
    assert (reached == _ESCALATE_TO_THE_LEAD) is escalated


def test_the_leak_playbook_reads_the_exposure_source_from_the_fields_the_mapper_fills_with_it():
    """`body.type` is the source class and `leakType` the source labels; the default lists the active-theft sources."""
    mapping = _mapper()["mapping"]["GIB ASM Leak"]["internalMapping"]
    fields = _incident_fields()
    assert (mapping["GIB ASM Type"], fields["GIB ASM Type"]["cliName"]) == ({"simple": "type"}, "gibasmtype")
    assert (mapping["GIB ASM Leak Type"], fields["GIB ASM Leak Type"]["cliName"]) == ({"simple": "leak_type"}, "gibasmleaktype")
    incident = _leak_incident(type="Credentials in massive leaks", leakType="Stealer logs cloud, Combolist")
    assert incident["gibasmtype"] == "Credentials in massive leaks"
    assert incident["gibasmleaktype"] == "Combolist, Stealer logs cloud"
    sources = _input_defaults(_playbooks()[_LEAK_RESPONSE])["EscalationSources"]
    assert [source.strip() for source in sources.split(",")] == [
        "Credentials from phishing or malware attack",
        "Stealer logs cloud",
        "TG Bot (Stealer logs)",
        "TG Leaks (Stealer logs)",
    ]


def test_without_escalation_sources_the_leak_playbook_escalates_by_severity_alone():
    inputs = {**_input_defaults(_playbooks()[_LEAK_RESPONSE]), "EscalationSources": ""}
    start = _ESCALATIONS[_LEAK_RESPONSE][0]
    stolen = _leak_incident(type="Credentials from phishing or malware attack", leakType="Stealer logs cloud")
    unsourced = _leak_incident(type="", leakType="")
    assert _reached(_LEAK_RESPONSE, start, stolen, inputs) != _ESCALATE_TO_THE_LEAD
    assert _reached(_LEAK_RESPONSE, start, unsourced, inputs) != _ESCALATE_TO_THE_LEAD
    assert _reached(_LEAK_RESPONSE, start, {**stolen, "severity": 3}, inputs) == _ESCALATE_TO_THE_LEAD


def _walk(filename, incident, inputs, outcome="written"):
    """The tasks a playbook runs from start to end; an ask task fails the walk, as a person's answer decides its branch.

    A status write leaves its row with `outcome` for the incident's record; with None it leaves no row.
    """
    playbook = _playbooks()[filename]
    tasks = playbook["tasks"]
    incident = dict(incident)
    task_id, walked = playbook["starttaskid"], []
    while True:
        task = tasks[task_id]
        assert not _asks(task), (filename, task_id)
        walked.append(task)
        rows = _STATUS_ROWS.get(task["task"].get("script"))
        if rows and outcome is not None:
            sent = task["scriptarguments"]["status"]["simple"]
            incident[rows] = [{"id": incident.get("gibasmid"), "status": sent.title(), "outcome": outcome}]
        following = task.get("nexttasks") or {}
        if not following:
            return walked
        [task_id] = following[_branch(task, incident, inputs) if task["type"] == "condition" else "#none#"]


def _status_writes(walked):
    """The ASM statuses the walked tasks write, in order."""
    return [task["scriptarguments"]["status"]["simple"] for task in walked if task["task"].get("script") in _STATUS_WRITES]


def _names(walked):
    return [task["task"]["name"] for task in walked]


# Every value `GIB ASM Status` takes on an issue: the feed statuses capitalized, and `Manually solved` for a solve
# made by a person or through the API. The triage compares the status in any letter case.
ISSUE_RECORD_STATUSES = ["Detected", "Under review", "Solved", "Manually solved", "Ignored", "False positive"]
EXCEPTION_ASSET = "198.51.100.7"
# An issue the triage escalates, and one on an asset the SOC accepted, with no CVE to enrich.
HIGH_ISSUE = {"severity": 3, "gibasmasset": "203.0.113.30", "gibasmcve": ""}
EXCEPTION_ISSUE = {"severity": 1, "gibasmasset": EXCEPTION_ASSET, "gibasmcve": ""}


def _triage_inputs(**changed):
    return {**_input_defaults(_playbooks()[_ISSUE_TRIAGE]), "KnownExceptionAssets": f"203.0.113.20, {EXCEPTION_ASSET}", **changed}


def test_the_record_statuses_of_an_issue_are_the_feed_statuses_as_the_record_spells_them():
    read_statuses = {status.capitalize() for status in ASM.ApiVocabulary.ISSUE_STATUSES.members}
    aliases = {status.capitalize() for status in ASM.IncidentPolicy.STATUS_ALIASES}
    assert set(ISSUE_RECORD_STATUSES) == read_statuses | aliases


@pytest.mark.parametrize("status", [*ISSUE_RECORD_STATUSES, "detected", "DETECTED"])
def test_the_issue_triage_writes_a_status_to_asm_only_over_detected(status):
    """`Ignored` and `False positive` are customer decisions, and a solved issue is over in ASM; the triage overwrites none.
    Any status but `Detected`, in any letter case, takes the path of an issue below the escalation severity."""
    inputs = _triage_inputs()
    detected = status.casefold() == "detected"
    below_escalation = _names(_walk(_ISSUE_TRIAGE, {**HIGH_ISSUE, "gibasmstatus": "Detected", "severity": 2}, inputs))
    assert "Analyst review" in below_escalation
    for issue, write in ((HIGH_ISSUE, "under review"), (EXCEPTION_ISSUE, "false positive")):
        walked = _walk(_ISSUE_TRIAGE, {**issue, "gibasmstatus": status}, inputs)
        assert _status_writes(walked) == ([write] if detected else []), issue
        if not detected:
            assert _names(walked) == below_escalation, issue


def test_an_issue_on_an_accepted_exception_is_marked_a_false_positive_and_closed_only_while_auto_close_is_on():
    """The asset is matched as one whole entry of the comma-separated list, spaces around the commas ignored."""
    detected = {**EXCEPTION_ISSUE, "gibasmstatus": "Detected"}
    accepted = _walk(_ISSUE_TRIAGE, detected, _triage_inputs())
    assert _status_writes(accepted) == ["false positive"]
    assert _names(accepted)[-2:] == ["Close the incident as an accepted exception", "Done"]
    for inputs in (
        _triage_inputs(AutoCloseExceptions="false"),
        _triage_inputs(KnownExceptionAssets=""),
        _triage_inputs(KnownExceptionAssets="198.51.100.70, 198.51.100"),
    ):
        walked = _walk(_ISSUE_TRIAGE, detected, inputs)
        assert _status_writes(walked) == [], inputs
        assert "Analyst review" in _names(walked), inputs
    assert _status_writes(_walk(_ISSUE_TRIAGE, {**detected, "severity": 3}, _triage_inputs(AutoCloseExceptions="false"))) == [
        "under review"
    ]


@pytest.mark.parametrize("outcome", ["refused", "failed", None], ids=["refused", "failed", "no-row"])
def test_an_accepted_exception_whose_status_asm_did_not_take_stays_open_for_the_analyst(outcome):
    detected = {**EXCEPTION_ISSUE, "gibasmstatus": "Detected", "gibasmid": "issue-id-1"}
    names = _names(_walk(_ISSUE_TRIAGE, detected, _triage_inputs(), outcome=outcome))
    assert names[-3:] == [
        "Did ASM mark the issue as a false positive?",
        "Decide on the issue: ASM did not take the status",
        "Done",
    ]
    assert "Close the incident as an accepted exception" not in names


def test_the_issue_triage_says_when_the_status_it_compares_can_fall_behind_asm_and_never_catch_up():
    """Where incidents are updated a status changed in ASM arrives by the next full re-walk; with one alert per record,
    the default on Cortex XSIAM and Cortex Platform, or with full re-walks off, it never does after the incident is created."""
    playbook = _playbooks()[_ISSUE_TRIAGE]
    with open(os.path.join(PACK_ROOT, "Playbooks", _ISSUE_TRIAGE.replace(".yml", "_README.md")), encoding="utf-8") as handle:
        readme = " ".join(handle.read().split())
    for text in (" ".join(playbook["description"].split()), readme):
        for phrase in (
            "Where incidents are updated, as on Cortex XSOAR by default",
            "at the latest at the next full re-walk",
            "With one alert per record, the default on Cortex XSIAM and Cortex Platform",
            "at 0",
            "does not reach the incident after it is created",
            "on an incident that is not new, check the issue's status in the ASM portal",
            "ASM offers no read of one issue by its ID",
        ):
            assert phrase in text, phrase
        assert "behind ASM by up to a full re-walk interval" not in text
    gates = [
        task["task"]["description"]
        for task in playbook["tasks"].values()
        if task["task"].get("type") == "condition" and "`detected`" in task["task"].get("description", "")
    ]
    assert len(gates) == 2
    for description in gates:
        assert "can be behind ASM on an incident that is not new (see the playbook description)" in description


STATUS_WRITTEN_BY_TASK = {
    (_ISSUE_TRIAGE, "Mark the issue as a false positive in ASM"): "false positive",
    (_ISSUE_TRIAGE, "Move the ASM issue to under review"): "under review",
    (_ASSET_CONFIRMATION, "Confirm the asset in ASM"): "confirmed",
    (_ASSET_CONFIRMATION, "Reject the asset in ASM"): "false",
    (_LEAK_RESPONSE, "Mark the leak as solved in ASM"): "solved",
    (_LEAK_RESPONSE, "Mark the leak as a false positive in ASM"): "false positive",
}


LICENSE_ACKNOWLEDGED_BY_TASK = {
    (_ASSET_CONFIRMATION, "Confirm the asset in ASM"): "true",
    (_ASSET_CONFIRMATION, "Reject the asset in ASM"): None,
}


def test_an_asset_status_write_of_a_playbook_acknowledges_the_license_exactly_when_its_status_can_make_the_asset_count():
    """The analyst has answered that the asset is the organization's own, so the license use it adds is intended."""
    acknowledged = {}
    for filename, playbook in _playbooks().items():
        for task in playbook["tasks"].values():
            if task["task"].get("script") != "|||gibasm-change-asset-status":
                continue
            arguments = task["scriptarguments"]
            value = (arguments.get("acknowledge_license_impact") or {}).get("simple")
            acknowledged[(filename, task["task"]["name"])] = value
            assert (value == "true") is (arguments["status"]["simple"] in ASM.AssetCommands.LICENSED_STATUSES)
            assert ("acknowledge_license_impact" in task["task"]["description"]) is (value == "true")
    assert acknowledged == LICENSE_ACKNOWLEDGED_BY_TASK
    tasks = _playbooks()[_ASSET_CONFIRMATION]["tasks"]
    manual = tasks[_task_named(tasks, "Decide on the asset: the reply was neither Confirm nor Reject")]
    assert "`confirmed` with `acknowledge_license_impact=true`" in manual["task"]["description"]
    with open(
        os.path.join(PACK_ROOT, "Playbooks", _ASSET_CONFIRMATION.replace(".yml", "_README.md")), encoding="utf-8"
    ) as handle:
        readme = " ".join(handle.read().split())
    assert "The confirmation passes `acknowledge_license_impact=true`, which the command requires for `confirmed`" in readme
    assert "(`confirmed` with `acknowledge_license_impact=true`, or `false`)" in readme


@pytest.mark.parametrize("status", [*ISSUE_RECORD_STATUSES, "detected", "DETECTED"])
def test_the_leak_playbook_writes_its_outcome_to_asm_only_over_detected(status):
    """A leak under review, solved, ignored or a false positive was decided in ASM; the playbook closes it and writes nothing."""
    playbook = _playbooks()[_LEAK_RESPONSE]
    tasks, inputs = playbook["tasks"], _input_defaults(playbook)
    gates = [task for task in tasks.values() if task["task"]["name"] == "Write the outcome back to ASM?"]
    assert len(gates) == 2
    detected = status.casefold() == "detected"
    for gate in gates:
        [write] = gate["nexttasks"]["yes"]
        assert tasks[write]["task"]["script"] == "|||gibasm-change-issue-status"
        assert (_branch(gate, {"gibasmstatus": status}, inputs) == "yes") is detected
        assert _branch(gate, {"gibasmstatus": status}, {**inputs, "WriteBackStatus": "false"}) == "#default#"
        [closing] = gate["nexttasks"]["#default#"]
        assert tasks[closing]["task"]["script"] == "Builtin|||closeInvestigation"


def test_every_status_write_of_a_playbook_sends_the_status_its_task_names():
    written = {
        (filename, task["task"]["name"]): task["scriptarguments"]["status"]["simple"]
        for filename, playbook in _playbooks().items()
        for task in playbook["tasks"].values()
        if task["task"].get("script") in _STATUS_WRITES
    }
    assert written == STATUS_WRITTEN_BY_TASK


@pytest.mark.parametrize(
    "mode, branch",
    [
        (ASM.LeakRecordsMode.FULL, "disclosed"),
        (ASM.LeakRecordsMode.SIGNATURE, "disclosed"),
        (ASM.LeakRecordsMode.REDACTED, "#default#"),
        (ASM.LeakRecordsMode.OMIT, "#default#"),
    ],
)
def test_the_leak_playbook_names_the_accounts_where_the_disclosure_mode_keeps_them_and_points_at_the_portal_elsewhere(
    mode, branch
):
    """`GIB ASM Leak Accounts` holds the logins the mode keeps; the services of the rows stay in `GIB ASM Leak Domains`.
    A leaked-credential issue fills the field as a leak does, for an instance that runs the playbook on such issues."""
    disclosure = ASM.LeakDisclosure(mode)
    options = _options(disclosure=disclosure)
    leak = _fetched(ASM.LeakParser, LEAKS_FLAT_RESPONSE["items"][0], options=options)
    issue = _fetched(ASM.IssueParser, _leak_issue_record(), options=options)
    tasks = _playbooks()[_LEAK_RESPONSE]["tasks"]
    question = tasks[_task_named(tasks, "Were the leaked accounts disclosed to Cortex?")]
    inputs = _input_defaults(_playbooks()[_LEAK_RESPONSE])
    for incident_type, parsed, incident in (
        ("GIB ASM Leak", leak, _leak_incident(disclosure=disclosure)),
        ("GIB ASM Issue", issue, _incoming_incident("GIB ASM Issue", issue)["CustomFields"]),
    ):
        assert incident["gibasmleakaccounts"] == parsed["leak_logins"], incident_type
        assert bool(parsed["leak_logins"]) is disclosure.keeps_logins, incident_type
        assert _branch(question, incident, inputs) == branch, incident_type


def test_the_issue_triage_advises_false_positive_for_a_wrong_finding_and_says_what_ignored_also_does():
    """In ASM, `ignored` also cancels later checks relating to the asset."""
    tasks = _playbooks()[_ISSUE_TRIAGE]["tasks"]
    advice = " ".join(tasks[_task_named(tasks, "Analyst review")]["task"]["description"].split())
    with open(os.path.join(PACK_ROOT, "Playbooks", "Group-IB_ASM_-_Issue_Triage_README.md"), encoding="utf-8") as handle:
        readme = " ".join(handle.read().split())
    for text in (advice, readme):
        assert "`false positive` when the finding is wrong" in text
        assert "cancels later checks relating to the asset" in text
        assert "`false positive` or `ignored`" not in text


def test_a_playbook_that_ships_beyond_cortex_xsoar_calls_the_platform_cortex():
    """Cortex XSOAR is named only where a task compares the platforms' default incident delivery."""
    directory = os.path.join(PACK_ROOT, "Playbooks")
    for filename, playbook in _playbooks().items():
        if playbook.get("marketplaces") == ["xsoar"]:
            continue
        with open(os.path.join(directory, filename), encoding="utf-8") as handle:
            text = handle.read()
        assert "XSOAR" not in text.replace("as on Cortex XSOAR by default", ""), filename


def test_the_refresh_job_waits_as_long_as_asm_can_take_to_compute_a_score():
    """ASM can take 900 s or more to compute dashboard scores under load. A run ends before the next hourly one starts,
    and MaxAge lets that run ask again for a company this one asked at the end of its budget."""
    inputs = _input_defaults(_playbooks()[REFRESH_PLAYBOOK])
    timeout, budget = int(inputs["Timeout"]), int(inputs["TimeBudget"])
    assert timeout >= 900
    assert timeout + ASM.ReportCommands.REFRESH_MARGIN_SECONDS <= budget < SECONDS_IN_AN_HOUR
    assert int(inputs["MaxAge"]) * MINUTE <= SECONDS_IN_AN_HOUR - budget


def test_the_command_examples_run_every_command_but_the_ones_that_change_the_license():
    """`demisto-sdk generate-docs` reads its examples here. The examples of `gibasm-add-assets` and
    `gibasm-change-asset-status` leave out the values that need the license acknowledgment."""
    with open(os.path.join(REALPATH, "command_examples.txt"), encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    licensed = {
        name
        for name, command in YML_COMMANDS.items()
        if any(
            argument["name"] == "acknowledge_license_impact" and argument.get("required")
            for argument in command.get("arguments") or []
        )
    }
    assert all(line.startswith("!") for line in lines)
    assert {line.split()[0].removeprefix("!") for line in lines} == set(YML_COMMANDS) - licensed
    assert [line for line in lines if line.startswith("!gibasm-add-assets") and "confirmed_" in line] == []
    assert [
        line for line in lines if line.startswith("!gibasm-change-asset-status") and re.search(r"status=(new|confirmed)", line)
    ] == []


SIGNATURE = ASM.LeakDisclosure(ASM.LeakRecordsMode.SIGNATURE)


def test_a_password_signature_gives_the_length_and_the_masked_characters_of_the_served_string():
    assert SIGNATURE.password("a******5") == "<pwd:len=8,stars=6>"
    assert SIGNATURE.password("  ab**  ") == "<pwd:len=4,stars=2>"
    assert SIGNATURE.password("********") == "<pwd:len=8,stars=8>"
    assert ASM.LeakDisclosure(ASM.LeakRecordsMode.FULL).password("a******5") == "a******5"


@pytest.mark.parametrize("empty", [None, "", "  ", "—"])
def test_a_password_that_says_there_is_none_has_no_signature(empty):
    assert SIGNATURE.password(empty) == ""


def test_under_signature_the_rows_keep_the_login_as_served_and_give_each_password_as_its_signature():
    parsed = ASM.IssueParser.parse(_leak_issue_record(), _options(disclosure=SIGNATURE))
    assert [(row["login"], row["password"]) for row in parsed["leaks"]] == [
        ("user1@example.com", "<pwd:len=8,stars=8>"),
        ("user2", "<pwd:len=8,stars=6>"),
    ]
    assert parsed["leak_logins"] == ["user1@example.com", "user2"]
    evidence = json.loads(parsed["evidence"])
    assert [row["password"] for row in evidence["body"]["leaks"]] == ["<pwd:len=8,stars=8>", "<pwd:len=8,stars=6>"]
    assert "a******5" not in parsed["evidence"] + parsed["summary"]


def test_under_signature_the_evidence_rows_and_the_raw_response_carry_no_served_password(client, mocker):
    mocker.patch.object(client.poller, "get_issue_evidence", return_value=EVIDENCE_RESPONSE)
    result = _issue_commands_with_mode(client, ASM.LeakRecordsMode.SIGNATURE).get_issue_evidence(
        ASM.CommandArgs({"issue_id": "issue-id-3"})
    )
    expected = [{**EVIDENCE_RESPONSE["items"][0], "password": "<pwd:len=3,stars=3>"}]
    assert result.outputs["items"] == expected
    assert result.raw_response["items"] == expected
    assert "withheld" not in result.readable_output


def test_signature_is_the_default_of_leaked_credential_rows_and_the_source_hash_keeps_the_served_rows():
    assert ASM.LeakDisclosure.from_setting(None).mode == ASM.LeakRecordsMode.SIGNATURE
    assert ASM.LeakDisclosure().mode == ASM.LeakRecordsMode.SIGNATURE
    assert ASM.ParseOptions().disclosure.mode == ASM.LeakRecordsMode.SIGNATURE
    assert YML_PARAMETERS["leak_records_mode"]["defaultvalue"] == ASM.LeakRecordsMode.SIGNATURE
    assert ASM.SourceHash.OPTIONS.disclosure.mode == ASM.LeakRecordsMode.FULL


@pytest.mark.parametrize(
    "instance,argument,effective",
    [
        ("full", "signature", "signature"),
        ("signature", "full", "signature"),
        ("signature", "signature", "signature"),
        ("signature", "redacted", "redacted"),
        ("redacted", "signature", "redacted"),
        ("omit", "signature", "omit"),
    ],
)
def test_signature_sits_between_full_and_redacted(instance, argument, effective):
    instance_mode = ASM.LeakDisclosure(ASM.LeakRecordsMode(instance))
    assert instance_mode.narrowed_by(ASM.LeakDisclosure(ASM.LeakRecordsMode(argument))).mode == effective


def test_list_leaks_takes_signature_for_one_call(client, mocker):
    commands = ASM.LeakCommands(client, _options(disclosure=ASM.LeakDisclosure(ASM.LeakRecordsMode.FULL)), UNPACED)
    mocker.patch.object(client, "list_collection_page", return_value=LEAKS_FLAT_RESPONSE)
    main, _ = commands.list_leaks(ASM.CommandArgs({"company_id": "company-id-1", "leak_records": "signature"}))
    assert "a******5" not in json.dumps(main.outputs) + json.dumps(main.raw_response) + main.readable_output
    assert "user2" in json.dumps(main.outputs)


ACCOUNT_CONTACT_COMMANDS = pytest.mark.parametrize(
    "command,sdk_method,answer,args",
    [
        (
            "list_partners",
            "get_partners",
            {"count": 1, "items": [{"id": "p1", "name": "Partner", "managerEmail": "manager@example.com"}]},
            {},
        ),
        (
            "list_clients",
            "get_clients",
            {"count": 1, "items": [{"id": "c1", "name": "Client", "managerEmail": "manager@example.com"}]},
            {},
        ),
        ("get_client", "get_client", {"id": "c1", "name": "Client", "managerEmail": "manager@example.com"}, {"client_id": "c1"}),
        ("get_user_logs", "get_user_logs", USER_LOGS_RESPONSE, {"date_from": "2025-04-01"}),
    ],
    ids=["partners", "clients", "client", "user-logs"],
)
ACCOUNT_CONTACTS = ("manager@example.com", "user@example.com", "203.0.113.10")


@ACCOUNT_CONTACT_COMMANDS
def test_the_account_contacts_read_masked_in_context_war_room_and_raw_response_by_default(
    client, mocker, command, sdk_method, answer, args
):
    mocker.patch.object(client.poller, sdk_method, return_value=answer)
    commands = ASM.TenancyCommands(client, ASM.ParseOptions.from_params({}, BASE_URL), UNPACED)
    result = getattr(commands, command)(ASM.CommandArgs(args))
    written = json.dumps(result.outputs) + json.dumps(result.raw_response) + result.readable_output
    assert all(contact not in written for contact in ACCOUNT_CONTACTS)
    assert "[masked]" in written


@ACCOUNT_CONTACT_COMMANDS
def test_the_account_contacts_are_written_as_served_when_the_setting_is_off(client, mocker, command, sdk_method, answer, args):
    mocker.patch.object(client.poller, sdk_method, return_value=answer)
    commands = ASM.TenancyCommands(client, ASM.ParseOptions.from_params({"mask_account_contacts": "false"}, BASE_URL), UNPACED)
    result = getattr(commands, command)(ASM.CommandArgs(args))
    assert "[masked]" not in json.dumps(result.raw_response)
    assert json.loads(json.dumps(result.raw_response)) == answer


def test_the_user_log_masks_the_user_and_every_sign_in_address_and_keeps_a_log_out_without_one():
    answer = {
        "userId": "user@example.com",
        "count": 2,
        "items": [
            {"action": "log in", "timestamp": "2025-04-02T09:59:00+00:00", "value": {"x_real_ip": "203.0.113.10"}},
            {"action": "log out", "timestamp": "2025-04-02T10:59:00+00:00", "value": None},
        ],
    }
    masked = ASM.AccountContactMask().user_log(answer)
    assert masked["userId"] == "[masked]"
    assert [item["value"] for item in masked["items"]] == [{"x_real_ip": "[masked]"}, None]
    assert answer["userId"] == "user@example.com"


def test_an_account_manager_without_an_email_keeps_the_value_that_says_so():
    answer = {"items": [{"id": "c1", "managerEmail": None}, {"id": "c2", "managerEmail": "—"}]}
    assert ASM.AccountContactMask().managers(answer) == answer


def test_mask_account_contacts_is_an_advanced_optimize_switch_on_by_default_and_refuses_a_non_boolean():
    parameter = YML_PARAMETERS["mask_account_contacts"]
    assert (parameter["display"], parameter["type"], parameter["defaultvalue"], parameter["section"], parameter["advanced"]) == (
        "Mask account contacts",
        8,
        "true",
        "Optimize",
        True,
    )
    assert ASM.ParseOptions.from_params({}, BASE_URL).account_contacts.enabled is True
    assert ASM.ParseOptions.from_params({"mask_account_contacts": "false"}, BASE_URL).account_contacts.enabled is False
    with pytest.raises(ASM.ConfigurationError, match="^`Mask account contacts` must be `true` or `false`; got 'maybe'.$"):
        ASM.ParseOptions.from_params({"mask_account_contacts": "maybe"}, BASE_URL)


@pytest.mark.parametrize(
    "answer,rows_of",
    [
        (
            {"count": 1, "items": [{"issueId": "issue-id-3", "items": list(EVIDENCE_RESPONSE["items"])}]},
            lambda raw: raw["items"][0]["items"],
        ),
        ({"items": {"issue-id-3": {"items": list(EVIDENCE_RESPONSE["items"])}}}, lambda raw: raw["items"]["issue-id-3"]["items"]),
        ([{"issueId": "issue-id-3", "items": list(EVIDENCE_RESPONSE["items"])}], lambda raw: raw[0]["items"]),
    ],
    ids=["listed", "keyed", "bare-list"],
)
def test_the_raw_response_of_bulk_evidence_keeps_the_shape_served_and_the_rows_whole_under_the_mode(answer, rows_of):
    raw = ASM.RawPayloadFilter(SIGNATURE).evidence_answer(answer)
    assert rows_of(raw) == [{**EVIDENCE_RESPONSE["items"][0], "password": "<pwd:len=3,stars=3>"}]
    assert rows_of(answer) == EVIDENCE_RESPONSE["items"]


@pytest.mark.parametrize("answer", [None, "text", {"count": 0}, {"items": [{"issueId": "issue-id-1", "supported": False}, "x"]}])
def test_a_bulk_answer_without_rows_is_written_as_served(answer):
    assert ASM.RawPayloadFilter(SIGNATURE).evidence_answer(answer) == answer


@pytest.mark.parametrize(
    "mode,row",
    [
        (ASM.LeakRecordsMode.SIGNATURE, {**EVIDENCE_RESPONSE["items"][0], "password": "<pwd:len=3,stars=3>"}),
        (ASM.LeakRecordsMode.REDACTED, {"date": "11 Jan 2023", "leak_name": "Example leak", "domain": "example.com"}),
    ],
    ids=["signature", "redacted"],
)
def test_a_bulk_answer_of_one_bare_entry_is_read_and_written_as_that_entry_under_the_mode(mode, row):
    answer = {**EVIDENCE_RESPONSE, "items": list(EVIDENCE_RESPONSE["items"])}
    payloads = ASM.RawPayloadFilter(ASM.LeakDisclosure(mode))
    assert payloads.evidence_answer(answer) == {**EVIDENCE_RESPONSE, "items": [row]}
    [entry] = ASM.IssueEvidence.of_bulk(answer, payloads)
    assert (entry.issue_id, entry.category, entry.rows) == ("issue-id-3", "Leaked Credentials", [row])
    assert answer["items"] == EVIDENCE_RESPONSE["items"]


def test_a_bare_bulk_entry_carries_its_whois_data_masked_when_issue_evidence_is_selected():
    payloads = ASM.RawPayloadFilter(SIGNATURE, ASM.RegistrantMask(frozenset({ISSUE_EVIDENCE})))
    [raw] = payloads.evidence_answer(DNS_EVIDENCE)["items"]
    assert (raw["whois"], raw["whoisHistory"], raw["dns"]) == ("[masked]", "[masked]", {"A": ["203.0.113.10"]})


def test_a_credential_row_listed_where_an_entry_belongs_is_written_under_the_mode():
    rows = list(EVIDENCE_RESPONSE["items"])
    signed = {**rows[0], "password": "<pwd:len=3,stars=3>"}
    assert ASM.RawPayloadFilter(SIGNATURE).evidence_answer({"items": rows}) == {"items": [signed]}
    assert ASM.RawPayloadFilter(SIGNATURE).evidence_answer(rows) == [signed]
    assert ASM.RawPayloadFilter(SIGNATURE).evidence_answer({"items": {"issue-id-3": rows[0]}}) == {
        "items": {"issue-id-3": signed}
    }
    omit = ASM.RawPayloadFilter(ASM.LeakDisclosure(ASM.LeakRecordsMode.OMIT))
    assert omit.evidence_answer({"items": [*rows, "x"]}) == {"items": ["x"]}
    assert omit.evidence_answer({"items": {"issue-id-3": rows[0]}}) == {"items": {}}


CREDENTIAL_ROW = EVIDENCE_RESPONSE["items"][0]
# Bulk evidence answers in shapes the API has not served, each holding the credential row where served shapes do not.
UNREAD_BULK_SHAPES = pytest.mark.parametrize(
    "answer",
    [
        {"items": {"issue-id-3": [CREDENTIAL_ROW]}},
        [[CREDENTIAL_ROW]],
        CREDENTIAL_ROW,
        {"data": {"items": [{"issueId": "issue-id-3", "items": [CREDENTIAL_ROW]}]}},
        {"items": [{"issueId": "issue-id-3", "items": {"rows": [CREDENTIAL_ROW]}}]},
        {"items": [{"issueId": "issue-id-3", "items": [{"account": CREDENTIAL_ROW}]}]},
    ],
    ids=["keyed-rows", "list-of-lists", "bare-row", "wrapped-in-data", "entry-items-an-object", "nested-row"],
)


@UNREAD_BULK_SHAPES
@pytest.mark.parametrize("mode", [ASM.LeakRecordsMode.SIGNATURE, ASM.LeakRecordsMode.REDACTED, ASM.LeakRecordsMode.OMIT])
def test_the_bulk_raw_response_carries_no_served_password_whatever_shape_the_answer_takes(answer, mode):
    raw = json.dumps(ASM.RawPayloadFilter(ASM.LeakDisclosure(mode)).evidence_answer(answer))
    assert '"***"' not in raw
    assert ("user3@example.com" in raw) is (mode is ASM.LeakRecordsMode.SIGNATURE)
    assert ("<pwd:len=3,stars=3>" in raw) is (mode is ASM.LeakRecordsMode.SIGNATURE)
    assert (CREDENTIAL_ROW["domain"] in raw) is not (mode is ASM.LeakRecordsMode.OMIT and answer is not CREDENTIAL_ROW)


@UNREAD_BULK_SHAPES
def test_the_bulk_raw_response_is_the_answer_as_served_under_full(answer):
    assert ASM.RawPayloadFilter(ASM.LeakDisclosure(ASM.LeakRecordsMode.FULL)).evidence_answer(answer) is answer


def test_under_omit_a_credential_row_leaves_what_holds_it_and_an_answer_that_is_one_keeps_what_names_no_account():
    omit = ASM.RawPayloadFilter(ASM.LeakDisclosure(ASM.LeakRecordsMode.OMIT))
    assert omit.evidence_answer([[CREDENTIAL_ROW, "x"]]) == [["x"]]
    assert omit.evidence_answer({"data": CREDENTIAL_ROW, "count": 1}) == {"count": 1}
    assert omit.evidence_answer(CREDENTIAL_ROW) == {
        "date": "11 Jan 2023",
        "leak_name": "Example leak",
        "domain": "example.com",
    }


@pytest.mark.parametrize("mode", [ASM.LeakRecordsMode.SIGNATURE, ASM.LeakRecordsMode.REDACTED, ASM.LeakRecordsMode.OMIT])
def test_the_single_evidence_raw_response_masks_the_whole_answer_under_every_mode(client, mocker, mode):
    answer = {**EVIDENCE_RESPONSE, "related": [CREDENTIAL_ROW], "whois": WHOIS}
    mocker.patch.object(client.poller, "get_issue_evidence", return_value=answer)
    commands = _evidence_commands(client, mode, selected=True)
    result = commands.get_issue_evidence(ASM.CommandArgs({"issue_id": "issue-id-3"}))
    raw = json.dumps(result.raw_response)
    assert '"***"' not in raw
    assert ("user3@example.com" in raw) is (mode is ASM.LeakRecordsMode.SIGNATURE)
    assert result.raw_response["whois"] == "[masked]"
    assert (result.raw_response["category"], result.raw_response["count"]) == ("Leaked Credentials", 1)


def test_under_redacted_the_bulk_raw_response_keeps_a_darkweb_post_whole(client, mocker):
    """Only the credential rows follow the mode; the context and the War Room show a post as its excerpt."""
    answer = {"items": [{"issueId": "issue-1", **DARKWEB_EVIDENCE}]}
    mocker.patch.object(client.poller, "get_issues_evidence_bulk", return_value=answer)
    result = _issue_commands_with_mode(client, ASM.LeakRecordsMode.REDACTED).get_issue_evidence_bulk(
        ASM.CommandArgs({"issue_ids": "issue-1"})
    )
    assert result.raw_response == answer
    _assert_shown_whole_only_in_the_raw_response(result.outputs[0]["items"], result.readable_output)


UNKNOWN_ISSUE_ANSWER = ASM.ConnectionException(
    'Unexpected HTTP status code: 422. Response: \'{"error":"An error has occurred. Please, try again."}\''
)
NO_ACCESS_TO_THE_ASSET = ASM.ConnectionException(
    "HTTP 400: Bad Credentials or Wrong request. The issue can be related to the wrong searchable tag for entity. "
    'Server said: {"status": "Errors occurred during saving", "errors": [{"asset-2": "You don\'t have an access to this asset"}]}'
)
SERVER_ERROR = ASM.ConnectionException("HTTP 500: There are some troubles on server with your request.")
NO_SUCH_ISSUE = ASM.ConnectionException("HTTP 404: Not found. There is no such data on server or you are using wrong endpoint.")


def _answering_per_id(answers):
    """A poller status write that answers each ID as `answers` says: an exception raised, anything else returned."""

    def write(ids, status):
        [record_id] = ids
        answer = answers[record_id]
        if isinstance(answer, Exception):
            raise answer
        return answer

    return write


def test_an_issue_status_change_sends_one_request_per_issue_spaced_by_the_delay(client, mocker):
    sleep = mocker.patch.object(ASM.time, "sleep")
    write = mocker.patch.object(client.poller, "change_issue_status", return_value={"status": "Ok"})
    commands = ASM.IssueCommands(client, DEFAULT_OPTIONS, ASM.RequestLimits(request_delay=1.5))
    result = commands.change_issue_status(ASM.CommandArgs({"issue_ids": "issue-1, issue-2, issue-1", "status": "solved"}))
    assert [call.args for call in write.call_args_list] == [(["issue-1"], "Solved"), (["issue-2"], "Solved")]
    assert [call.args for call in sleep.call_args_list] == [(1.5,)]
    assert result.outputs == [
        {"id": "issue-1", "status": "Solved", "outcome": "written", "reason": ""},
        {"id": "issue-2", "status": "Solved", "outcome": "written", "reason": ""},
    ]
    assert result.outputs_key_field == "id"
    assert result.readable_output.startswith("### Status `Solved` written to 2 of 2 issue(s)")


def test_an_issue_status_change_reports_each_issue_and_keeps_only_the_written_ones_for_the_next_fetch(issue_commands, mocker):
    mocker.patch.object(ASM.time, "time", return_value=NOW)
    answers = {"issue-1": {"status": "Ok"}, "issue-x": UNKNOWN_ISSUE_ANSWER, "issue-3": SERVER_ERROR}
    mocker.patch.object(issue_commands.client.poller, "change_issue_status", side_effect=_answering_per_id(answers))
    result = issue_commands.change_issue_status(ASM.CommandArgs({"issue_ids": "issue-1,issue-x,issue-3", "status": "ignored"}))
    assert [(row["id"], row["outcome"]) for row in result.outputs] == [
        ("issue-1", "written"),
        ("issue-x", "refused"),
        ("issue-3", "failed"),
    ]
    unknown = result.outputs[1]["reason"]
    assert unknown == ASM.Client.UNKNOWN_ISSUE.format(record_id="issue-x")
    assert "try again" not in unknown
    assert result.outputs[2]["reason"] == f"ASM issue status change failed: {SERVER_ERROR} {ASM.StatusWriteRun.OUTCOME_UNKNOWN}"
    assert "| issue-x | refused |" in result.readable_output
    assert result.readable_output.startswith("### Status `Ignored` written to 1 of 3 issue(s)")
    assert ASM.StatusWriteLedger.load() == [ASM.StatusWrite("issue-1", ASM.Collection.ISSUES, "ignored", NOW)]


STATUS_WRITE_URL = f"{BASE_URL}/api/v1/issues/status/change"


def _retried_status_write_failure(transport_error):
    """A status write as ciaops fails it once its own adapter, which retries a POST, has run out of retries."""
    return _sdk_failure(f"Retries exhausted for {STATUS_WRITE_URL}: {transport_error}", transport_error)


def _max_retries(reason):
    return MaxRetryError(None, STATUS_WRITE_URL, reason)


@pytest.mark.parametrize(
    ("transport_error", "may_have_applied"),
    [
        (ASM.requests.exceptions.RetryError(_max_retries(ResponseError("too many 503 error responses"))), True),
        (
            ASM.requests.exceptions.ConnectionError(_max_retries(ReadTimeoutError(None, STATUS_WRITE_URL, "Read timed out."))),
            True,
        ),
        (ASM.requests.exceptions.ConnectionError(_max_retries(ProtocolError("Connection aborted."))), True),
        (ASM.requests.exceptions.RetryError(_max_retries(ResponseError("too many 429 error responses"))), False),
        (ASM.requests.exceptions.ConnectionError(_max_retries(NewConnectionError(None, "Connection refused"))), False),
    ],
    ids=["5xx", "answer-stalls", "connection-lost", "rate-limited", "never-connected"],
)
def test_a_status_write_the_sdk_retried_until_it_gave_up_says_whether_asm_may_have_applied_it(
    issue_commands, mocker, transport_error, may_have_applied
):
    """The SDK's adapter sends the status write again after a 5xx, a timeout or a lost connection, and its error then
    wraps the last one: a `RetryError` naming the status, or a `ConnectionError` around urllib3's `MaxRetryError`."""
    answers = {"issue-1": _retried_status_write_failure(transport_error)}
    mocker.patch.object(issue_commands.client.poller, "change_issue_status", side_effect=_answering_per_id(answers))
    mocker.patch.object(ASM.demisto, "error")
    rows = issue_commands.change_issue_status(ASM.CommandArgs({"issue_ids": "issue-1", "status": "solved"}))
    assert rows.entry_type == ASM.EntryType.WARNING
    assert rows.outputs[0]["reason"].endswith(ASM.StatusWriteRun.OUTCOME_UNKNOWN) is may_have_applied


def test_an_issue_id_asm_does_not_know_is_refused_in_terms_of_the_id_and_logged_without_a_traceback(mocker):
    error = mocker.patch.object(ASM.demisto, "error")
    debug = mocker.patch.object(ASM.demisto, "debug")
    mocker.patch.object(ASM.ASMPoller, "change_issue_status", side_effect=UNKNOWN_ISSUE_ANSWER)
    results, errors = _run_main(mocker, "gibasm-change-issue-status", args={"issue_ids": "issue-x", "status": "solved"})
    reason = "ASM answered HTTP 422, its answer to an issue ID it does not know; check 'issue-x' against `!gibasm-list-issues`."
    expected = f"No issue took the status `Solved`: issue-x: {reason}"
    rows = results.call_args.args[0]
    assert rows.outputs == [{"id": "issue-x", "status": "Solved", "outcome": "refused", "reason": reason}]
    assert rows.entry_type == ASM.EntryType.WARNING
    errors.assert_not_called()
    error.assert_not_called()
    assert f"[GIBASM][gibasm-change-issue-status] refused: {expected}" in [call.args[0] for call in debug.call_args_list]
    assert ASM.StatusWriteLedger.load() == []


@pytest.mark.parametrize(
    "answers,outcomes,text",
    [
        (
            {"issue-x": UNKNOWN_ISSUE_ANSWER, "issue-y": UNKNOWN_ISSUE_ANSWER},
            ["refused", "refused"],
            "No issue took the status `Solved`: issue-x: ASM answered HTTP 422",
        ),
        (
            {"issue-x": UNKNOWN_ISSUE_ANSWER, "issue-y": SERVER_ERROR},
            ["refused", "failed"],
            "No issue is known to have taken the status `Solved`: issue-x: ASM answered HTTP 422",
        ),
        (
            {"issue-x": NO_SUCH_ISSUE, "issue-y": SERVER_ERROR},
            ["refused", "failed"],
            "No issue is known to have taken the status `Solved`: issue-x: ASM issue status change failed: HTTP 404",
        ),
    ],
    ids=["every-issue-refused", "refused-and-failed", "not-found-and-failed"],
)
def test_a_status_change_that_wrote_no_issue_returns_every_row_as_a_warning_and_logs_why(
    issue_commands, mocker, answers, outcomes, text
):
    """A warning entry carries its context like any entry and does not fail the playbook task that reads the rows."""
    mocker.patch.object(issue_commands.client.poller, "change_issue_status", side_effect=_answering_per_id(answers))
    error = mocker.patch.object(ASM.demisto, "error")
    debug = mocker.patch.object(ASM.demisto, "debug")
    rows = issue_commands.change_issue_status(ASM.CommandArgs({"issue_ids": "issue-x,issue-y", "status": "solved"}))
    assert rows.entry_type == ASM.EntryType.WARNING
    assert [(row["id"], row["outcome"]) for row in rows.outputs] == list(zip(["issue-x", "issue-y"], outcomes, strict=True))
    assert rows.outputs_prefix == "GIBASM.IssueStatusChange"
    assert rows.readable_output.startswith("### Status `Solved` written to 0 of 2 issue(s)")
    failed = "failed" in outcomes
    assert bool(error.call_args_list) is failed
    [logged] = [call.args[0] for call in (error if failed else debug).call_args_list]
    assert logged.startswith(f"[GIBASM][gibasm-change-issue-status] {'' if failed else 'refused: '}{text}")
    assert "issue-y: ASM" in logged
    assert ASM.StatusWriteLedger.load() == []


def test_one_asset_asm_refuses_gets_its_row_like_several_and_the_reason_in_asm_s_words(asset_commands, mocker):
    """A playbook reads `GIBASM.AssetStatusChange.outcome` the same way for one ID as for several."""
    mocker.patch.object(asset_commands.client.poller, "send_request", side_effect=NO_ACCESS_TO_THE_ASSET)
    debug = mocker.patch.object(ASM.demisto, "debug")
    rows = asset_commands.change_asset_status(ASM.CommandArgs({"asset_ids": "asset-2", "status": "false"}))
    [row] = rows.outputs
    assert (row["id"], row["status"], row["outcome"]) == ("asset-2", "false", "refused")
    assert row["reason"].startswith("ASM asset status change failed: HTTP 400: {")
    assert "You don't have an access to this asset" in row["reason"]
    assert "Bad Credentials" not in row["reason"]
    assert "| asset-2 | refused |" in rows.readable_output
    assert rows.entry_type == ASM.EntryType.WARNING
    debug.assert_any_call(
        f"[GIBASM][gibasm-change-asset-status] refused: No asset took the status `false`: asset-2: {row['reason']}"
    )


def test_a_400_is_described_in_the_server_s_words_and_any_other_status_in_the_sdk_s():
    assert ASM.ApiError.describe(NO_ACCESS_TO_THE_ASSET).startswith('HTTP 400: {"status": "Errors occurred during saving"')
    bare = ASM.ConnectionException(
        "HTTP 400: Bad Credentials or Wrong request. The issue can be related to the wrong searchable tag for entity."
    )
    assert ASM.ApiError.describe(bare) == "HTTP 400: ASM gave no reason"
    assert ASM.ApiError.describe(SERVER_ERROR) == str(SERVER_ERROR)
    assert ASM.is_refusal(ASM.ApiError(f"ASM request failed: {ASM.ApiError.describe(NO_ACCESS_TO_THE_ASSET)}"))


def test_a_status_write_that_failed_for_one_record_and_was_refused_for_the_other_is_logged_with_the_failure_s_traceback(mocker):
    error = mocker.patch.object(ASM.demisto, "error")
    answers = {"issue-x": NO_SUCH_ISSUE, "issue-y": SERVER_ERROR}
    mocker.patch.object(ASM.ASMPoller, "change_issue_status", side_effect=_answering_per_id(answers))
    results, errors = _run_main(mocker, "gibasm-change-issue-status", args={"issue_ids": "issue-x,issue-y", "status": "solved"})
    assert results.call_args.args[0].entry_type == ASM.EntryType.WARNING
    errors.assert_not_called()
    [logged] = [call.args[0] for call in error.call_args_list]
    assert logged.startswith("[GIBASM][gibasm-change-issue-status] No issue is known to have taken the status")
    assert "Traceback" in logged
    assert "HTTP 500: There are some troubles on server" in logged.split("The above exception was the direct cause")[0]


def test_an_asset_status_change_sends_one_request_per_asset_and_reports_asm_s_refusal(asset_commands, mocker):
    mocker.patch.object(ASM.time, "time", return_value=NOW)
    answers = {"asset-1": {"status": "ok"}, "asset-2": NO_ACCESS_TO_THE_ASSET}
    write = mocker.patch.object(asset_commands.client.poller, "send_request", side_effect=lambda **kwargs: answers_for(kwargs))

    def answers_for(kwargs):
        [asset_id] = kwargs["json"]["assetsId"]
        if isinstance(answers[asset_id], Exception):
            raise answers[asset_id]
        return answers[asset_id]

    result = asset_commands.change_asset_status(
        ASM.CommandArgs({"asset_ids": "asset-1, ,asset-2,", "status": "Confirmed", "acknowledge_license_impact": "true"})
    )
    assert [call.kwargs["json"] for call in write.call_args_list] == [
        {"assetsId": ["asset-1"], "status": "confirmed"},
        {"assetsId": ["asset-2"], "status": "confirmed"},
    ]
    assert [(row["id"], row["status"], row["outcome"]) for row in result.outputs] == [
        ("asset-1", "confirmed", "written"),
        ("asset-2", "confirmed", "refused"),
    ]
    assert "You don't have an access to this asset" in result.outputs[1]["reason"]
    assert result.readable_output.startswith("### Status `confirmed` written to 1 of 2 asset(s)")
    assert result.entry_type == ASM.EntryType.NOTE
    assert ASM.StatusWriteLedger.load() == [ASM.StatusWrite("asset-1", ASM.Collection.ASSETS, "confirmed", NOW)]


@pytest.mark.parametrize("command,argument", [("change_issue_status", "issue_ids"), ("change_asset_status", "asset_ids")])
def test_a_status_change_that_names_no_id_is_refused_before_any_request(client, mocker, command, argument):
    send = mocker.patch.object(client.poller, "send_request")
    group = ASM.IssueCommands if command == "change_issue_status" else ASM.AssetCommands
    status = "solved" if command == "change_issue_status" else "new"
    with pytest.raises(ASM.ConfigurationError, match=f"^Missing required argument\\(s\\): {argument}.$"):
        getattr(group(client, DEFAULT_OPTIONS, UNPACED), command)(ASM.CommandArgs({argument: ", ,", "status": status}))
    send.assert_not_called()


@pytest.mark.parametrize(
    "command,prefix", [("gibasm-change-issue-status", "IssueStatusChange"), ("gibasm-change-asset-status", "AssetStatusChange")]
)
def test_a_status_change_declares_its_rows(command, prefix):
    declared = {output["contextPath"] for output in YML_COMMANDS[command]["outputs"]}
    assert declared == {f"GIBASM.{prefix}.{key}" for key in ("id", "status", "outcome", "reason")}


def test_a_written_status_is_kept_for_the_next_fetch_before_the_next_record_is_sent(issue_commands, mocker):
    """Kept only after the loop, the writes of a run Cortex stops midway would never reach the next fetch."""
    mocker.patch.object(ASM.time, "time", return_value=NOW)
    stopped = RuntimeError("the run was stopped")
    answers = {"issue-1": {"status": "Ok"}, "issue-2": stopped}
    mocker.patch.object(issue_commands.client.poller, "change_issue_status", side_effect=_answering_per_id(answers))
    with pytest.raises(RuntimeError):
        issue_commands.change_issue_status(ASM.CommandArgs({"issue_ids": "issue-1,issue-2", "status": "solved"}))
    assert ASM.StatusWriteLedger.load() == [ASM.StatusWrite("issue-1", ASM.Collection.ISSUES, "solved", NOW)]


def test_a_status_write_that_may_have_been_applied_says_so_in_its_row_and_the_war_room(issue_commands, mocker):
    answers = {"issue-1": {"status": "Ok"}, "issue-2": SERVER_ERROR, "issue-3": NO_SUCH_ISSUE}
    mocker.patch.object(issue_commands.client.poller, "change_issue_status", side_effect=_answering_per_id(answers))
    result = issue_commands.change_issue_status(ASM.CommandArgs({"issue_ids": "issue-1,issue-2,issue-3", "status": "solved"}))
    reasons = {row["id"]: row["reason"] for row in result.outputs}
    assert reasons["issue-2"].endswith(ASM.StatusWriteRun.OUTCOME_UNKNOWN)
    assert ASM.StatusWriteRun.OUTCOME_UNKNOWN not in reasons["issue-3"]
    assert ASM.StatusWriteRun.OUTCOME_UNKNOWN in result.readable_output


def test_a_single_status_write_that_may_have_been_applied_says_so_in_its_row_and_logs_the_sdk_failure(issue_commands, mocker):
    mocker.patch.object(issue_commands.client.poller, "change_issue_status", side_effect=SERVER_ERROR)
    error = mocker.patch.object(ASM.demisto, "error")
    rows = issue_commands.change_issue_status(ASM.CommandArgs({"issue_ids": "issue-1", "status": "solved"}))
    reason = f"ASM issue status change failed: {SERVER_ERROR} {ASM.StatusWriteRun.OUTCOME_UNKNOWN}"
    assert rows.outputs == [{"id": "issue-1", "status": "Solved", "outcome": "failed", "reason": reason}]
    [logged] = [call.args[0] for call in error.call_args_list]
    assert logged.startswith(
        f"[GIBASM][gibasm-change-issue-status] No issue is known to have taken the status `Solved`: issue-1: {reason}"
    )
    assert "HTTP 500: There are some troubles on server" in logged


def test_a_status_write_whose_connection_never_opened_reads_as_not_applied(issue_commands, mocker):
    never_opened = _sdk_failure("Request failed: connect timed out", ASM.requests.exceptions.ConnectTimeout("connect timed out"))
    answers = {"issue-x": UNKNOWN_ISSUE_ANSWER, "issue-y": never_opened}
    mocker.patch.object(issue_commands.client.poller, "change_issue_status", side_effect=_answering_per_id(answers))
    error = mocker.patch.object(ASM.demisto, "error")
    rows = issue_commands.change_issue_status(ASM.CommandArgs({"issue_ids": "issue-x,issue-y", "status": "solved"}))
    assert [row["outcome"] for row in rows.outputs] == ["refused", "failed"]
    [logged] = [call.args[0] for call in error.call_args_list]
    assert logged.startswith("[GIBASM][gibasm-change-issue-status] No issue took the status `Solved`: ")
    assert ASM.StatusWriteRun.OUTCOME_UNKNOWN not in logged


def test_an_address_s_location_is_its_geography_and_a_software_asset_s_is_where_the_software_was_found():
    address = ASM.AssetParser.parse(_flat_asset_record("ip"), DEFAULT_OPTIONS)
    assert (address["location"], address["software_location"]) == ("United States of America", "")
    assert "Software location" not in address["summary"]
    software = ASM.AssetParser.parse(dict(_software_asset_record("cve-2099-0001"), location="Mail gateway"), DEFAULT_OPTIONS)
    assert (software["location"], software["software_location"]) == ("", "Mail gateway")
    assert "Software location: Mail gateway" in software["summary"].splitlines()
    assert not any(line.startswith("Location:") for line in software["summary"].splitlines())


@pytest.mark.parametrize("mode", list(ASM.LeakRecordsMode))
@pytest.mark.parametrize("parser", [ASM.IssueParser, ASM.LeakParser])
def test_the_domain_name_of_a_leak_is_its_asset_and_the_services_of_its_rows_stay_in_the_leak_domains(parser, mode):
    """A row's domain is the service the credential was for, often a third party."""
    parsed = parser.parse(_leak_issue_record(), _options(disclosure=ASM.LeakDisclosure(mode)))
    assert (parsed["asset_domains"], parsed["asset_ips"]) == (["example.com"], [])
    hosts = [] if mode is ASM.LeakRecordsMode.OMIT else ["smtp.example.net", "portal.example.com"]
    assert parsed["leak_domains"] == hosts


@pytest.mark.parametrize(
    "parser,items,params,written_by_schema_4",
    [
        (
            ASM.AssetParser,
            [_flat_asset_record("ip")],
            ASSET_FEED,
            lambda fetched: dict(fetched, software_location=fetched["location"]),
        ),
        (
            ASM.IssueParser,
            [_leak_issue_record()],
            {},
            lambda fetched: dict(fetched, asset_domains=[*fetched["asset_domains"], *fetched["leak_domains"]]),
        ),
    ],
    ids=["address-location", "leak-hosts"],
)
def test_an_upgrade_from_schema_4_re_emits_the_records_it_changes_as_unchanged_in_asm(
    client, mocker, parser, items, params, written_by_schema_4
):
    """A schema-4 hash counts an address's geography as its software location and a leak's row services as its domains."""

    def entry(record):
        head = ASM.ContentHash.of(written_by_schema_4(_fetched(parser, record)))
        return f"{head[:16]}:{head[:16]}:{TODAY}"

    last_run = {
        parser.SEEN_CACHE_KEY: {"company-id-1": {record["id"]: entry(record) for record in items}},
        ASM.LastRunKey.SEEN_SCHEMA: 4,
    }
    records, stored = _fetch_from(client, mocker, last_run, items, params)
    assert [(record["id"], record["source_unchanged"]) for record in records] == [(record["id"], True) for record in items]
    assert stored[ASM.LastRunKey.SEEN_SCHEMA] == ASM.SeenCache.SCHEMA


def test_the_score_asm_gives_a_finding_is_shown_under_its_own_name_and_is_no_cvss_of_the_cve_indicator():
    """What `additionInfo.Score` measures is undocumented."""
    record = _vulnerability_issue_record("CVE-2099-0001")
    parsed = ASM.IssueParser.parse(record, DEFAULT_OPTIONS)
    assert {"name": "ASM score", "value": "7.5"} in parsed["details"]
    assert parsed["score"] == 7.5
    [spec] = _specs(record, ASM.IssueParser)
    assert spec["fields"] == {}
    assert "cvss" not in json.dumps(spec).lower()


def test_the_assets_feed_discovery_filter_takes_integration_as_the_server_does():
    """The server lists `integration` among the `discover[]` values; ciaops 3.2.1 alone refuses it."""
    assert ASM.ApiVocabulary.ASSET_DISCOVER.members == frozenset({"auto", "enrich", "manual", "cloud", "integration"})
    assert ASM.ApiVocabulary.ASSET_DISCOVER.select("Integration, auto", "discover") == ["auto", "integration"]


def test_a_feed_query_sends_integration_past_the_sdk_s_value_check_and_keeps_the_check_on_the_rest():
    params = ASM.FeedQuery(company_id="company-id-1", discover=["auto", "integration"], has_issues=["clean"]).to_params()
    assert (params.discover, params.has_issues, params.ignore_validation) == (["auto", "integration"], ["clean"], True)
    assert ASM.FeedQuery(company_id="company-id-1", discover=["auto"]).to_params().ignore_validation is False
    with pytest.raises(ValueError, match="severity"):
        ASM.FeedQuery(company_id="company-id-1", discover=["integration"], severity=["critical"]).to_params()
    with pytest.raises(ValueError, match="count"):
        ASM.FeedQuery(company_id="company-id-1", discover=["integration"], count=0).to_params()


def test_the_asset_fetch_and_the_asset_listing_ask_for_assets_an_integration_discovered(client, mocker):
    plan = ASM.FetchPlan.from_params({"companyId": "company-id-1", "asset_discover": ["integration"], **ASSET_FEED})
    fetcher = _fetcher(ASM.AssetFetcher, client, settings=plan.settings)
    params = fetcher.build_request_params("2025-04-01T00:00:00Z", None)
    assert (params.discover, params.ignore_validation) == (["integration"], True)
    send = mocker.patch.object(client.poller, "send_request", return_value=ASSETS_FLAT_RESPONSE)
    commands = ASM.AssetCommands(client, DEFAULT_OPTIONS, UNPACED)
    commands.list_assets(ASM.CommandArgs({"company_id": "company-id-1", "discover": "integration"}))
    assert send.call_args.kwargs["json"]["discover"] == ["integration"]
    assert "integration" in YML_PARAMETERS["asset_discover"]["options"]
    assert "cloud, integration`" in _yaml_argument("gibasm-list-assets", "discover")["description"]


@pytest.mark.parametrize(
    "parameter,value,refusal",
    [
        (
            "create_indicators",
            "cves",
            "Unknown `Create indicators` value(s): cves. Supported values: None, cve, look-alike domain",
        ),
        (
            "close_on_issue_statuses",
            "closed",
            "Unknown `Close the incident when the issue is` value(s): closed. "
            "Supported values: None, false positive, ignored, solved",
        ),
        (
            "close_on_asset_statuses",
            "rejected",
            "Unknown `Close the incident when the asset is` value(s): rejected. Supported values: None, confirmed, false",
        ),
    ],
)
def test_a_multi_select_that_offers_none_names_it_among_the_values_it_supports(parameter, value, refusal):
    with pytest.raises(ASM.ConfigurationError) as refused:
        ASM.FetchSettings.from_params({parameter: value})
    assert str(refused.value) == refusal


@pytest.mark.parametrize("first_fetch", ["in 3 days", "2099-01-01"])
def test_a_first_fetch_after_now_is_refused_as_a_window_that_holds_no_record(first_fetch):
    settings = _settings(first_fetch_time=first_fetch)
    with pytest.raises(ASM.ConfigurationError) as refused:
        settings.first_fetch_start(NOW)
    assert str(refused.value).startswith(f"`Incidents first fetch` must be in the past; got {first_fetch!r} (")


def test_a_first_fetch_of_now_or_before_is_accepted():
    assert (
        ASM.FeedDate.format(_settings(first_fetch_time="2025-04-17T12:00:00Z").first_fetch_start(NOW)) == "2025-04-17T12:00:00Z"
    )
    assert _settings(first_fetch_time="3 days").first_fetch_start(NOW) < datetime.fromtimestamp(NOW, UTC)


@pytest.mark.parametrize("value", ["now", "0 minutes", "today"])
@pytest.mark.parametrize("fraction", [0.0000007, 0.4999996, 0.9999996], ids=["rounds-up", "half", "next-second"])
def test_a_first_fetch_of_now_is_accepted_whatever_fraction_of_a_second_the_clock_reads(value, fraction):
    now = NOW + fraction
    start = _settings(first_fetch_time=value).first_fetch_start(now)
    assert start <= datetime.fromtimestamp(now, UTC)
    assert start.date() == datetime.fromtimestamp(NOW, UTC).date()


def test_the_user_agent_names_the_version_of_the_pack():
    """The integration sends the pack version to Group-IB in every request."""
    assert ASM.Client.INTEGRATION_VERSION == ASM.PACK_VERSION


def test_a_company_name_with_a_comma_stays_one_company_tag():
    """The indicator script passes the tags to `createNewIndicator` as one comma-separated list."""
    record = dict(_vulnerability_issue_record("CVE-2099-0001"), companyName="Delta Corp, LLC")
    [spec] = _specs(record, ASM.IssueParser)
    assert spec["tags"] == ["Group-IB ASM", "Group-IB ASM: Delta Corp LLC"]


@pytest.mark.parametrize("served", ["—", "-", " - "])
def test_a_finding_detail_that_is_an_api_placeholder_is_left_out(served):
    """The API marks a missing value with an em dash or a hyphen."""
    assert ASM.FindingDetails.rows({"Value": served, "Port": 443}) == [{"name": "Port", "value": "443"}]


NOT_SERVED_IN_BULK = "Bulk evidence is not supported for this issue type. Use GET /api/v1/issues/evidence/{issueId}."


def test_bulk_evidence_keeps_asm_s_reason_for_an_issue_the_bulk_endpoint_does_not_serve(issue_commands, mocker):
    answer = [
        {"issueId": "issue-id-1", "category": "SSL/TLS Security", "testName": "Certificate", "items": [{"host": "a.example"}]},
        {"issueId": "issue-id-2", "supported": False, "reason": NOT_SERVED_IN_BULK},
    ]
    mocker.patch.object(issue_commands.client.poller, "get_issues_evidence_bulk", return_value=answer)
    result = issue_commands.get_issue_evidence_bulk(ASM.CommandArgs({"issue_ids": "issue-id-1,issue-id-2"}))
    served, unsupported = result.outputs
    assert "reason" not in served
    assert (unsupported["supported"], unsupported["reason"]) == (False, NOT_SERVED_IN_BULK)
    assert f"| issue-id-2 |  |  | false | 0 | {NOT_SERVED_IN_BULK} |" in result.readable_output
    declared = {output["contextPath"] for output in YML_COMMANDS["gibasm-get-issue-evidence-bulk"]["outputs"]}
    assert "GIBASM.IssueEvidence.reason" in declared
    single = {output["contextPath"] for output in YML_COMMANDS["gibasm-get-issue-evidence"]["outputs"]}
    assert "GIBASM.IssueEvidence.reason" not in single


def test_the_war_room_table_of_a_report_starts_with_the_report_id():
    table = ASM.ReportCommands._report_table("Report", LAST_REPORT_RESPONSE)
    assert "|id|score|scanDate|rootIndicators|" in table.replace(" ", "")
    assert f"| {LAST_REPORT_RESPONSE['id']} | {LAST_REPORT_RESPONSE['score']} |" in table


def _fetch_state_rows():
    return {(row["company_id"], row["collection"]): row for row in ASM.FetchStateStore.load()["targets"]}


def test_a_fetch_leaves_the_state_of_every_company_and_collection_for_the_fetch_state_command(client, mocker):
    mocker.patch.object(ASM.demisto, "error")

    def generator(**kwargs):
        if kwargs["collection_name"] == "assets/updated":
            raise ASM.ApiError("ASM assets/updated generator failed: HTTP 500: down")
        return _portions(ISSUES_RESPONSE)

    params = {"companyId": "company-id-1,company-id-2", "collections_to_fetch": ["issues/updated", "assets/updated"]}
    set_last_run, emitted = _run_fetch_incidents(client, mocker, params, generator)
    state = ASM.FetchStateStore.load()
    assert (state["fetched"], state["discovered"], state["omitted"]) == (NOW, None, 0)
    assert state["next_target"] == "company-id-1/assets/updated"
    rows = _fetch_state_rows()
    assert list(rows) == [
        ("company-id-1", "assets/updated"),
        ("company-id-1", "issues/updated"),
        ("company-id-2", "assets/updated"),
        ("company-id-2", "issues/updated"),
    ]
    read = rows["company-id-1", "issues/updated"]
    stored = set_last_run.call_args.args[0]["feeds"]["company-id-1"]["issues/updated"]
    assert (read["walk"], read["walk_from"], read["walk_requests"]) == ("in progress", stored["walk"]["date_from"], 1)
    assert (read["last_read"], read["last_failure"]) == (ASM.FeedDate.of_epoch(NOW), "")
    assert read["last_incidents"] + rows["company-id-2", "issues/updated"]["last_incidents"] == len(emitted.call_args.args[0])
    assert read["last_incidents"] > 0
    failed = rows["company-id-2", "assets/updated"]
    assert (failed["walk"], failed["watermark"], failed["last_incidents"]) == ("not started", None, 0)
    assert failed["last_failure"] == "ASM assets/updated generator failed: HTTP 500: down"
    assert failed["last_read"] == ASM.FeedDate.of_epoch(NOW)


def test_the_fetch_state_keeps_the_last_reading_of_a_target_the_fetch_did_not_reach_and_shows_a_walk_in_progress(mocker):
    first, second = ASM.FetchTarget("company-id-1", "issues/updated"), ASM.FetchTarget("company-id-2", "issues/updated")
    rotation = ASM.TargetRotation((first, second))
    walk = ASM.WalkState(date_from="2025-04-01T00:00:00Z", full=True, cursor=7, pages=2, total=250, served=200)
    last_run = {
        "feeds": {
            "company-id-1": {"issues/updated": {"watermark": "2025-04-10T00:00:00Z", "last_full_walk": NOW - 60}},
            "company-id-2": {"issues/updated": {"floor": "2025-04-01T00:00:00Z", "walk": walk.as_dict()}},
        },
        "companies_last_resolved": {"ids": ["company-id-1", "company-id-2"], "ts": NOW - 120},
    }
    earlier = {
        "targets": [
            {"company_id": "company-id-1", "collection": "issues/updated", "last_read": "2025-04-17T11:00:00Z"},
            {
                "company_id": "company-id-2",
                "collection": "issues/updated",
                "last_read": "2025-04-17T11:30:00Z",
                "last_incidents": 4,
                "last_failure": "",
            },
        ]
    }
    readings = {first: ASM.TargetReading(NOW, 3)}
    state = ASM.FetchState.after(last_run, rotation, 1, readings, earlier, NOW)
    assert (state["discovered"], state["next_target"]) == (NOW - 120, "company-id-2/issues/updated")
    reached, waiting = state["targets"]
    assert (reached["walk"], reached["last_full_walk"]) == ("complete", ASM.FeedDate.of_epoch(NOW - 60))
    assert (reached["last_read"], reached["last_incidents"], reached["last_failure"]) == (ASM.FeedDate.of_epoch(NOW), 3, "")
    assert (waiting["walk"], waiting["walk_from"]) == ("in progress", "2025-04-01T00:00:00Z")
    assert (waiting["walk_records_read"], waiting["walk_records_total"], waiting["walk_requests"]) == (200, 250, 2)
    assert (waiting["last_read"], waiting["last_incidents"]) == ("2025-04-17T11:30:00Z", 4)
    mocker.patch.object(ASM.FetchStateStore, "MAX_TARGETS", 1)
    bounded = ASM.FetchState.after(last_run, rotation, 0, readings, {}, NOW)
    assert (len(bounded["targets"]), bounded["omitted"]) == (1, 1)


def test_a_target_s_failure_is_kept_cut_to_the_row_limit():
    target = ASM.FetchTarget("company-id-1", "issues/updated")
    reading = ASM.TargetReading(NOW, 0, "x" * 1000)
    state = ASM.FetchState.after({}, ASM.TargetRotation((target,)), 0, {target: reading}, {}, NOW)
    assert state["targets"][0]["last_failure"] == "x" * ASM.FetchState.FAILURE_LIMIT


def test_the_fetch_state_command_shows_each_row_with_the_company_name_and_the_walk_s_count(router, client, mocker):
    walk = ASM.WalkState(date_from="2025-04-01T00:00:00Z", full=True, cursor=7, pages=2, total=250, served=200)
    last_run = {
        "feeds": {
            "anon-0001": {"issues/updated": {"watermark": "2025-04-10T00:00:00Z"}},
            "anon-0002": {"issues/updated": {"floor": "2025-04-01T00:00:00Z", "walk": walk.as_dict()}},
        },
        "companies_last_resolved": {"ids": ["anon-0001", "anon-0002"], "ts": NOW - 120},
    }
    targets = (ASM.FetchTarget("anon-0001", "issues/updated"), ASM.FetchTarget("anon-0002", "issues/updated"))
    readings = {targets[0]: ASM.TargetReading(NOW, 3), targets[1]: ASM.TargetReading(NOW, 0, "ASM fetch failed: HTTP 500: down")}
    ASM.FetchStateStore.keep(lambda: ASM.FetchState.after(last_run, ASM.TargetRotation(targets), 1, readings, {}, NOW))
    mocker.patch.object(client, "list_companies", return_value=COMPANIES_RESPONSE["items"])
    result = router.route("gibasm-get-fetch-state", {})
    assert result.outputs_prefix == "GIBASM.FetchState"
    assert result.outputs_key_field == ["company_id", "collection"]
    assert [(row["company_id"], row["company_name"], row["walk"]) for row in result.outputs] == [
        ("anon-0001", "Company A", "complete"),
        ("anon-0002", "Company B", "in progress"),
    ]
    readable = result.readable_output
    assert readable.startswith(f"### Group-IB ASM fetch state, as the fetch of {ASM.FeedDate.of_epoch(NOW)} left it")
    assert "| 200 of 250 |" in readable
    assert "ASM fetch failed: HTTP 500: down" in readable
    assert f"The companies were last discovered at {ASM.FeedDate.of_epoch(NOW - 120)}." in readable
    assert "The next fetch starts with anon-0002/issues/updated." in readable
    declared = {output["contextPath"] for output in YML_COMMANDS["gibasm-get-fetch-state"]["outputs"]}
    assert declared == {f"GIBASM.FetchState.{key}" for row in result.outputs for key in row}
    one = router.route("gibasm-get-fetch-state", {"company_id": "anon-0002"})
    assert [row["company_id"] for row in one.outputs] == ["anon-0002"]


def test_the_fetch_state_command_shows_the_ids_alone_when_asm_does_not_list_the_companies(router, client, mocker):
    target = ASM.FetchTarget("company-id-1", "issues/updated")
    state = ASM.FetchState.after({}, ASM.TargetRotation((target,)), 0, {target: ASM.TargetReading(NOW)}, {}, NOW)
    ASM.FetchStateStore.keep(lambda: {**state, "omitted": 2})
    mocker.patch.object(client, "list_companies", side_effect=ASM.ApiError("ASM companies request failed: HTTP 500: down"))
    debug = mocker.patch.object(ASM.demisto, "debug")
    result = router.route("gibasm-get-fetch-state", {})
    assert [(row["company_id"], row["company_name"], row["walk"]) for row in result.outputs] == [
        ("company-id-1", "", "not started")
    ]
    assert "The companies are the ones typed in `Company IDs`." in result.readable_output
    assert "2 more target(s) of the fetch are not kept in the state." in result.readable_output
    debug.assert_any_call(
        "[GIBASM][gibasm-get-fetch-state] the company names could not be read: ASM companies request failed: HTTP 500: down"
    )


def test_the_fetch_state_command_keeps_the_company_names_for_a_day_while_they_name_every_row(
    router, client, integration_context, mocker
):
    target = ASM.FetchTarget("anon-0001", "issues/updated")
    ASM.FetchStateStore.keep(lambda: ASM.FetchState.after({}, ASM.TargetRotation((target,)), 0, {}, {}, NOW))
    companies = mocker.patch.object(client, "list_companies", return_value=COMPANIES_RESPONSE["items"])
    clock = mocker.patch.object(ASM.time, "time", return_value=NOW)
    first = router.route("gibasm-get-fetch-state", {}).outputs[0]["company_name"]
    assert first
    assert router.route("gibasm-get-fetch-state", {}).outputs[0]["company_name"] == first
    assert companies.call_count == 1
    clock.return_value = NOW + ASM.SECONDS_IN_DAY
    router.route("gibasm-get-fetch-state", {})
    assert companies.call_count == 2
    other = ASM.FetchTarget("anon-0009", "issues/updated")
    ASM.FetchStateStore.keep(lambda: ASM.FetchState.after({}, ASM.TargetRotation((other,)), 0, {}, {}, NOW))
    router.route("gibasm-get-fetch-state", {})
    assert companies.call_count == 3
    companies.side_effect = ASM.ApiError("ASM companies request failed: HTTP 500: down")
    mocker.patch.object(ASM.demisto, "debug")
    assert router.route("gibasm-get-fetch-state", {}).outputs[0]["company_name"] == ""


@pytest.mark.parametrize("kept", [None, "not json", "[]", '{"targets": []}'], ids=["nothing", "not-json", "a-list", "no-targets"])
def test_the_fetch_state_command_says_so_when_no_fetch_has_left_its_state(router, client, integration_context, mocker, kept):
    if kept is not None:
        ASM.demisto.setIntegrationContext({ASM.FetchStateStore.CONTEXT_KEY: kept})
    companies = mocker.patch.object(client, "list_companies")
    result = router.route("gibasm-get-fetch-state", {})
    assert result.outputs is None
    assert result.readable_output == ASM.FetchStateCommands.NOT_FETCHED
    companies.assert_not_called()


@pytest.mark.parametrize("failing", ["write", "read"])
def test_a_fetch_whose_state_cannot_be_kept_still_delivers(client, mocker, failing):
    error = mocker.patch.object(ASM.demisto, "error")
    if failing == "write":
        mocker.patch.object(ASM, "set_to_integration_context_with_retries", side_effect=RuntimeError("context is locked"))
    else:
        mocker.patch.object(ASM.FetchStateStore, "load", side_effect=RuntimeError("context is locked"))
    set_last_run, emitted = _run_fetch_incidents(client, mocker, {"companyId": "company-id-1"})
    set_last_run.assert_called_once()
    assert emitted.call_args.args[0]
    error.assert_any_call(
        "[GIBASM][fetch-incidents] the fetch state could not be kept for `gibasm-get-fetch-state`: context is locked"
    )


LISTED = {"asset_ids": "asset-2", "company_id": "company-id-1", "asset": "shop.example.com", "asset_type": "domain"}
LISTED_RECORD = {"id": "asset-2", "asset": "shop.example.com", "type": "domain"}


def _feed_page(*records, seq_update=None):
    return {"count": f"{len(records)} of {len(records)}", "items": list(records), "seqUpdate": seq_update}


def _asset_writes(asset_commands, mocker, status_answer, list_answer=None, feed=None):
    """Answer the asset status change, the asset feed and the company list write; return the requests sent, in order.

    The feed lists `LISTED`'s asset under its value unless `feed` gives the pages, one per request.
    """
    answers = {"assets/status/change": status_answer, "assets/add": {"status": "ok"} if list_answer is None else list_answer}
    pages = iter(feed) if feed is not None else None

    def send(**kwargs):
        if "assets/updated" in kwargs["endpoint"]:
            if pages is not None:
                answer = next(pages)
            else:
                value = next(iter(v for k, v in kwargs["json"].items() if k == "filterString"))
                answer = _feed_page({"id": "asset-2", "asset": value.upper() + ".", "type": "domain"})
        else:
            answer = next(value for route, value in answers.items() if route in kwargs["endpoint"])
        if isinstance(answer, Exception):
            raise answer
        return answer

    return mocker.patch.object(asset_commands.client.poller, "send_request", side_effect=send)


@pytest.mark.parametrize(
    "status,asset_type,asset,listed,label",
    [
        ("confirmed", "domain", "shop.example.com", "confirmedDomain", "confirmed domains"),
        ("confirmed", "IP", "203.0.113.9", "confirmedIP", "confirmed IPs"),
        ("false", "Domain", "shop.example.com", "excludedDomain", "excluded domains"),
        ("false", "ip", "203.0.113.9", "excludedIP", "excluded IPs"),
    ],
)
def test_an_asset_asm_refuses_to_change_takes_its_status_through_the_company_s_list_when_asked_to(
    asset_commands, mocker, status, asset_type, asset, listed, label
):
    """ASM sets the status of a listed value's own asset; the route is taken only after the refusal."""
    mocker.patch.object(ASM.time, "time", return_value=NOW)
    send = _asset_writes(asset_commands, mocker, NO_ACCESS_TO_THE_ASSET)
    args = {**LISTED, "asset": asset, "asset_type": asset_type, "status": status, "use_company_lists": "true"}
    if status == "confirmed":
        args["acknowledge_license_impact"] = "true"
    result = asset_commands.change_asset_status(ASM.CommandArgs(args))
    status_change, lookup, list_write = [call.kwargs["json"] for call in send.call_args_list]
    assert status_change == {"assetsId": ["asset-2"], "status": status}
    assert (lookup["companyId"], lookup["type"], lookup["filterString"]) == ("company-id-1", [asset_type.lower()], asset)
    assert (lookup["dateFrom"], lookup["count"]) == ("2000-01-01", 5000)
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", lookup["dateTo"])
    assert list_write == {"companyId": "company-id-1", listed: [asset]}
    [row] = result.outputs
    assert (row["id"], row["status"], row["outcome"]) == ("asset-2", status, "written")
    assert row["reason"].startswith("ASM refused the status change (ASM asset status change failed: HTTP 400: ")
    assert row["reason"].endswith(f"`{asset}` was added to the company's {label}, which sets the status `{status}` on its asset.")
    assert result.readable_output.startswith(f"### Status `{status}` written to 1 of 1 asset(s)")
    assert ASM.StatusWriteLedger.load() == [ASM.StatusWrite("asset-2", ASM.Collection.ASSETS, status, NOW)]


@pytest.mark.parametrize(
    "pages",
    [
        [_feed_page()],
        [_feed_page({"id": "asset-9", "asset": "shop.example.com"}, {"id": "asset-2", "asset": "www.shop.example.com"})],
        [_feed_page({"id": "asset-9", "asset": "x.shop.example.com"}, seq_update=7)] * 5
        + [_feed_page({"id": "asset-2", "asset": "shop.example.com"})],
    ],
    ids=["nothing-found", "other-id-or-value", "past-the-page-cap"],
)
def test_a_value_the_company_does_not_list_under_the_asset_id_never_reaches_the_company_s_list(asset_commands, mocker, pages):
    """An unknown value on a list would become a new asset of the company; the row stays refused."""
    send = _asset_writes(asset_commands, mocker, NO_ACCESS_TO_THE_ASSET, feed=pages)
    rows = asset_commands.change_asset_status(ASM.CommandArgs({**LISTED, "status": "false", "use_company_lists": "true"}))
    assert not any("assets/add" in call.kwargs["endpoint"] for call in send.call_args_list)
    assert sum("assets/updated" in call.kwargs["endpoint"] for call in send.call_args_list) == min(len(pages), 5)
    [row] = rows.outputs
    assert row["outcome"] == "refused"
    assert row["reason"].startswith("ASM refused the status change (ASM asset status change failed: HTTP 400: ")
    assert row["reason"].endswith(
        "; the company `company-id-1` lists no domain asset `shop.example.com` with the ID `asset-2`, "
        "so `shop.example.com` was not added to the company's excluded domains."
    )
    assert rows.entry_type == ASM.EntryType.WARNING
    assert ASM.StatusWriteLedger.load() == []


def test_the_asset_is_looked_up_page_by_page_with_the_same_dates(asset_commands, mocker):
    pages = [_feed_page({"id": "asset-9", "asset": "a.shop.example.com"}, seq_update=11), _feed_page(LISTED_RECORD)]
    send = _asset_writes(asset_commands, mocker, NO_ACCESS_TO_THE_ASSET, feed=pages)
    rows = asset_commands.change_asset_status(ASM.CommandArgs({**LISTED, "status": "false", "use_company_lists": "true"}))
    first, second = [call.kwargs["json"] for call in send.call_args_list if "assets/updated" in call.kwargs["endpoint"]]
    assert "seqUpdate" not in first
    assert second == {**first, "seqUpdate": 11}
    assert rows.outputs[0]["outcome"] == "written"


def test_a_lookup_that_fails_leaves_the_row_failed_and_the_list_alone(asset_commands, mocker):
    mocker.patch.object(ASM.demisto, "error")
    send = _asset_writes(asset_commands, mocker, NO_ACCESS_TO_THE_ASSET, feed=[SERVER_ERROR])
    rows = asset_commands.change_asset_status(ASM.CommandArgs({**LISTED, "status": "false", "use_company_lists": "true"}))
    [row] = rows.outputs
    assert row["outcome"] == "failed"
    assert row["reason"].startswith("ASM refused the status change, and the asset `asset-2` could not be looked up: ")
    assert not any("assets/add" in call.kwargs["endpoint"] for call in send.call_args_list)


def test_the_company_s_list_is_left_alone_when_asm_takes_the_status_change(asset_commands, mocker):
    send = _asset_writes(asset_commands, mocker, {"status": "ok"})
    result = asset_commands.change_asset_status(ASM.CommandArgs({**LISTED, "status": "false", "use_company_lists": "true"}))
    assert [call.kwargs["endpoint"].rsplit("/", 2)[-2:] for call in send.call_args_list] == [["status", "change"]]
    assert result.outputs == [{"id": "asset-2", "status": "false", "outcome": "written", "reason": ""}]


def test_a_list_that_does_not_take_the_asset_leaves_the_row_refused_or_failed_by_the_list_s_own_answer(asset_commands, mocker):
    mocker.patch.object(ASM.demisto, "error")
    refused = ASM.ConnectionException("HTTP 403: Something is wrong with your account.")
    _asset_writes(asset_commands, mocker, NO_ACCESS_TO_THE_ASSET, refused)
    rows = asset_commands.change_asset_status(ASM.CommandArgs({**LISTED, "status": "false", "use_company_lists": "true"}))
    [row] = rows.outputs
    assert row["outcome"] == "refused"
    assert row["reason"].startswith(
        "ASM refused the status change, and the company's excluded domains did not take `shop.example.com`: "
        "ASM add-assets request failed: HTTP 403"
    )
    assert rows.entry_type == ASM.EntryType.WARNING
    _asset_writes(asset_commands, mocker, NO_ACCESS_TO_THE_ASSET, SERVER_ERROR)
    rows = asset_commands.change_asset_status(ASM.CommandArgs({**LISTED, "status": "false", "use_company_lists": "true"}))
    assert rows.outputs[0]["outcome"] == "failed"
    assert ASM.StatusWriteLedger.load() == []


def test_a_refusal_other_than_no_access_does_not_reach_the_company_s_list(asset_commands, mocker):
    send = _asset_writes(asset_commands, mocker, NO_SUCH_ISSUE)
    rows = asset_commands.change_asset_status(ASM.CommandArgs({**LISTED, "status": "false", "use_company_lists": "true"}))
    assert len(send.call_args_list) == 1
    assert rows.outputs[0]["reason"] == f"ASM asset status change failed: {NO_SUCH_ISSUE}"


def test_an_asset_whose_lists_were_not_asked_for_gets_the_refusal_with_the_way_out(asset_commands, mocker):
    send = _asset_writes(asset_commands, mocker, NO_ACCESS_TO_THE_ASSET)
    rows = asset_commands.change_asset_status(ASM.CommandArgs({**LISTED, "status": "false"}))
    assert len(send.call_args_list) == 1
    [row] = rows.outputs
    assert row["outcome"] == "refused"
    assert "You don't have an access to this asset" in row["reason"]
    assert row["reason"].endswith(ASM.CompanyListRoute.HINT)
    assert ASM.CompanyListRoute.HINT.split(": run")[0] in rows.readable_output


@pytest.mark.parametrize(
    "changed,why",
    [
        (
            {"asset_type": "software"},
            "the company's lists cannot give a `software` asset the status `false`; they take a "
            "`domain` or an `ip` to `confirmed` or `false`.",
        ),
        (
            {"asset_type": "typosq"},
            "the company's lists cannot give a `typosq` asset the status `false`; they take a "
            "`domain` or an `ip` to `confirmed` or `false`.",
        ),
        (
            {"status": "new", "acknowledge_license_impact": "true"},
            "the company's lists cannot give a `domain` asset the "
            "status `new`; they take a `domain` or an `ip` to `confirmed` or `false`.",
        ),
        ({"company_id": ""}, "the company's lists need `company_id`, which the command did not get."),
        ({"asset": "", "asset_type": ""}, "the company's lists need `asset`, `asset_type`, which the command did not get."),
        ({"asset": "shop.example.com,www.example.com"}, "the company's lists take one value in `asset`; got 2."),
    ],
    ids=["software", "look-alike", "status-new", "no-company", "no-asset", "two-values"],
)
def test_lists_asked_for_but_unusable_leave_the_refusal_saying_why_and_send_nothing_more(asset_commands, mocker, changed, why):
    """The lists' arguments are read only after the refusal, so a status change ASM takes needs none of them."""
    send = _asset_writes(asset_commands, mocker, NO_ACCESS_TO_THE_ASSET)
    rows = asset_commands.change_asset_status(
        ASM.CommandArgs({**LISTED, "status": "false", "use_company_lists": "true", **changed})
    )
    assert len(send.call_args_list) == 1
    [row] = rows.outputs
    assert row["outcome"] == "refused"
    assert row["reason"].startswith("ASM refused the status change (ASM asset status change failed: HTTP 400: ")
    assert row["reason"].endswith(f"); {why}")
    assert ASM.CompanyListRoute.HINT not in row["reason"]


def test_a_status_change_asm_takes_needs_none_of_the_lists_arguments(asset_commands, mocker):
    send = _asset_writes(asset_commands, mocker, {"status": "ok"})
    args = {"asset_ids": "asset-2", "status": "false", "use_company_lists": "true"}
    assert asset_commands.change_asset_status(ASM.CommandArgs(args)).outputs[0]["outcome"] == "written"
    assert len(send.call_args_list) == 1


@pytest.mark.parametrize(
    "changed,message",
    [
        ({"asset_ids": "asset-1,asset-2"}, ASM.CompanyListRoute.ONE_ASSET),
    ],
    ids=["two-assets"],
)
def test_the_company_s_list_route_is_refused_before_any_request_without_one_asset_and_what_names_it(
    asset_commands, mocker, changed, message
):
    send = _asset_writes(asset_commands, mocker, {"status": "ok"})
    with pytest.raises(ASM.ConfigurationError) as raised:
        asset_commands.change_asset_status(ASM.CommandArgs({**LISTED, "status": "false", "use_company_lists": "true", **changed}))
    assert str(raised.value) == message
    send.assert_not_called()


def test_the_asset_status_command_declares_the_arguments_of_the_company_s_list_route():
    arguments = {argument["name"]: argument for argument in YML_COMMANDS["gibasm-change-asset-status"]["arguments"]}
    assert list(arguments) == [
        "asset_ids",
        "status",
        "acknowledge_license_impact",
        "use_company_lists",
        "company_id",
        "asset",
        "asset_type",
    ]
    assert (arguments["use_company_lists"]["defaultValue"], arguments["use_company_lists"]["predefined"]) == (
        "false",
        ["true", "false"],
    )
    assert not any(arguments[name].get("required") for name in ("use_company_lists", "company_id", "asset", "asset_type"))


def test_the_asset_playbook_hands_both_writes_what_the_company_s_list_route_needs_and_turns_it_on_by_default():
    playbook = _playbooks()[_ASSET_CONFIRMATION]
    defaults = _input_defaults(playbook)
    assert defaults["UseCompanyLists"] == "false"
    writes = [task for task in playbook["tasks"].values() if task["task"].get("script") == "|||gibasm-change-asset-status"]
    assert len(writes) == 2
    for task in writes:
        arguments = task["scriptarguments"]
        assert arguments["use_company_lists"] == {"complex": {"root": "inputs.UseCompanyLists"}}
        assert arguments["company_id"] == {"complex": {"root": "incident", "accessor": "gibasmcompanyid"}}
        assert arguments["asset"] == {"complex": {"root": "incident", "accessor": "gibasmasset"}}
        assert arguments["asset_type"] == {"complex": {"root": "incident", "accessor": "gibasmassettype"}}
    fields = _incident_fields()
    mapping = _mapper()["mapping"]["GIB ASM Asset"]["internalMapping"]
    for name, source in (("GIB ASM Company ID", "company_id"), ("GIB ASM Asset", "asset"), ("GIB ASM Asset Type", "type")):
        assert mapping[name] == {"simple": source}
        assert fields[name]["cliName"] == name.replace(" ", "").lower()


def _state_after(last_run):
    target = ASM.FetchTarget("company-id-1", "issues/updated")
    return ASM.FetchState.after(last_run, ASM.TargetRotation((target,)), 0, {target: ASM.TargetReading(NOW)}, {}, NOW)


@pytest.mark.parametrize(
    "last_run,confirmed,line",
    [
        (
            {"rule_checked": NOW - 60, "rule_state": "checked by gibasm-check-preprocessing-rule"},
            NOW - 600,
            "At {when} the fetch could not read the pre-processing rules; `gibasm-check-preprocessing-rule` checked the rule "
            "`GIB ASM Rule All Types` at {confirmed}.",
        ),
        (
            {"rule_checked": NOW - 60, "rule_state": "checked by gibasm-check-preprocessing-rule"},
            None,
            "At {when} the fetch could not read the pre-processing rules; `gibasm-check-preprocessing-rule` checked the rule "
            "`GIB ASM Rule All Types` before.",
        ),
        (
            {"rule_checked": NOW - 60, "rule_state": "checked"},
            None,
            "The fetch last checked the pre-processing rule `GIB ASM Rule All Types` at {when}.",
        ),
        ({}, None, None),
    ],
    ids=["checked-by-the-test", "the-test-s-note-is-gone", "checked", "rule-not-checked-here"],
)
def test_the_fetch_state_says_what_the_fetch_s_last_look_at_the_rule_found(
    router, client, mocker, integration_context, last_run, confirmed, line
):
    state = _state_after(last_run)
    assert (state["rule_state"], state["rule_checked"]) == (last_run.get("rule_state"), last_run.get("rule_checked"))
    ASM.FetchStateStore.keep(lambda: state)
    if confirmed is not None:
        _command_checked_the_rule(integration_context, at=confirmed)
    mocker.patch.object(client, "list_companies", return_value=[])
    result = router.route("gibasm-get-fetch-state", {})
    assert result.raw_response["rule_state"] == last_run.get("rule_state")
    if line is None:
        assert "pre-processing rule" not in result.readable_output
    else:
        expected = line.format(when=ASM.FeedDate.of_epoch(NOW - 60), confirmed=ASM.FeedDate.of_epoch(NOW - 600))
        assert result.readable_output.endswith("\n" + expected)


def test_a_fetch_that_failed_is_kept_in_the_fetch_state_until_a_fetch_delivers(router, client, mocker, server_api):
    """The instance shows a failed fetch; the command and the widget show it beside the state the last good fetch left."""
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    mocker.patch.object(ASM.demisto, "debug")
    mocker.patch.object(ASM.time, "time", return_value=NOW)
    mocker.patch.object(ASM.demisto, "setLastRun")
    mocker.patch.object(ASM.demisto, "incidents")
    mocker.patch.object(client, "list_companies", return_value=[])
    server_api.return_value = {"statusCode": 403, "body": "forbidden"}
    _, errors = _run_main(mocker, "fetch-incidents", params={"companyId": "company-id-1"})
    refused = errors.call_args.args[0]
    assert refused.startswith("Failed to execute fetch-incidents. Error: The fetch could not read the pre-processing rules")
    first = router.route("gibasm-get-fetch-state", {})
    assert first.outputs is None
    assert first.readable_output == (
        f"**The last fetch failed** at {ASM.FeedDate.of_epoch(NOW)}: "
        + refused.removeprefix("Failed to execute fetch-incidents. ")
    )
    server_api.return_value = {"statusCode": 200, "body": "[]"}
    mocker.patch.object(ASM.ASMPoller, "create_update_generator", return_value=_portions())
    _run_main(mocker, "fetch-incidents", params={"companyId": "company-id-1"})
    delivered = ASM.FetchStateStore.load()
    assert "failed" not in delivered
    assert "failure" not in delivered
    assert "The last fetch failed" not in router.route("gibasm-get-fetch-state", {}).readable_output
    ASM.FetchStateStore.note_failure("Error: Every ASM fetch target failed in this iteration: company-id-1: HTTP 500", NOW + 60)
    later = router.route("gibasm-get-fetch-state", {})
    assert [row["company_id"] for row in later.outputs] == ["company-id-1"]
    assert (
        f"\n**The last fetch failed** at {ASM.FeedDate.of_epoch(NOW + 60)}: Error: Every ASM fetch target failed"
        in later.readable_output
    )


def test_a_failed_fetch_whose_state_cannot_be_read_is_still_reported_as_the_fetch_s_failure(mocker):
    mocker.patch.object(ASM.FetchStateStore, "load", side_effect=RuntimeError("context is locked"))
    error = mocker.patch.object(ASM.demisto, "error")
    keep = mocker.patch.object(ASM.FetchStateStore, "keep")
    ASM.FetchStateStore.note_failure("Error: down", NOW)
    keep.assert_not_called()
    error.assert_called_once_with(
        "[GIBASM][fetch-incidents] the fetch state could not be read to note the failed fetch: context is locked"
    )


def test_a_fetch_run_by_main_checks_the_rule_and_keeps_what_it_found_in_last_run_and_the_fetch_state(mocker, server_api):
    mocker.patch.object(ASM.ASMPoller, "create_update_generator", return_value=_portions())
    mocker.patch.object(ASM.demisto, "getLastRun", return_value={})
    mocker.patch.object(ASM.demisto, "demistoVersion", return_value=XSOAR_8)
    mocker.patch.object(ASM.time, "time", return_value=NOW)
    set_last_run = mocker.patch.object(ASM.demisto, "setLastRun")
    mocker.patch.object(ASM.demisto, "incidents")
    _, errors = _run_main(mocker, "fetch-incidents", params={"companyId": "company-id-1"})
    errors.assert_not_called()
    server_api.assert_called_once_with("GET", "/preprocess/rules", None)
    stored = set_last_run.call_args.args[0]
    assert (stored["rule_checked"], stored["rule_state"]) == (NOW, "checked")
    assert ASM.FetchStateStore.load()["rule_state"] == "checked"


def test_the_dashboard_ends_with_the_fetch_state_widget_across_its_width():
    dashboard = _load_pack_json(os.path.join("Dashboards", "dashboard-GIB_ASM_Overview.json"))
    last = max(dashboard["layout"], key=lambda item: item["y"])
    widget = _load_pack_json(os.path.join("Widgets", "widget-GIB_ASM_Fetch_State.json"))
    assert (last["id"], last["x"], last["w"]) == ("gib-asm-fetch-state", 0, 12)
    assert last["y"] == max(item["y"] + item["h"] for item in dashboard["layout"] if item is not last)
    assert (widget["dataType"], widget["widgetType"], widget["query"]) == ("scripts", "text", "GIBASMFetchStateWidget")
    for key in ("id", "name", "dataType", "widgetType", "query", "description", "dateRange"):
        assert last["widget"][key] == widget[key], key
    assert os.path.isdir(os.path.join(PACK_ROOT, "Scripts", widget["query"]))


def test_a_refusal_other_than_no_access_gets_no_word_about_the_company_s_lists(asset_commands, mocker):
    _asset_writes(asset_commands, mocker, NO_SUCH_ISSUE)
    rows = asset_commands.change_asset_status(ASM.CommandArgs({"asset_ids": "asset-9", "status": "false"}))
    assert rows.outputs[0]["reason"] == f"ASM asset status change failed: {NO_SUCH_ISSUE}"
