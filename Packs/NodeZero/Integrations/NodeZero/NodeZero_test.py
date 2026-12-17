"""Unit tests for the NodeZero integration (weakness series incidents). Every value in these tests and in test_data is
synthetic. No test reads the real clock through NodeZero: the `clock` fixture injects a fixed time."""

import base64
import copy
import json
import math
import random
import re
from collections import defaultdict
from datetime import UTC, date, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import demistomock as demisto
import pytest
import requests
import yaml
from CommonServerPython import (
    CommandResults,
    DemistoException,
    EntryFormat,
    EntryType,
    GetModifiedRemoteDataResponse,
    GetRemoteDataResponse,
)

import NodeZero

INTEGRATION_DIR = Path(__file__).parent
TEST_DATA = INTEGRATION_DIR / "test_data"
PACK_DIR = INTEGRATION_DIR.parents[1]
INTEGRATION_YML = INTEGRATION_DIR / "NodeZero.yml"
INCOMING_MAPPER = PACK_DIR / "Classifiers" / "classifier-mapper-incoming-NodeZero.json"
CLASSIFIER = PACK_DIR / "Classifiers" / "classifier-NodeZero.json"
INCIDENT_FIELDS_DIR = PACK_DIR / "IncidentFields"

BASE_URL = "https://nodezero.example.com"
API_KEY = "nz-unit-test-api-key-0001"
INSTANCE = "NodeZero_instance_1"
NOW = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
FIRST_FETCH = datetime(2026, 11, 3, 0, 0, tzinfo=UTC)  # the first fetch reads last-seen dates from 2026-11-02
DEFAULT_SEVERITIES = ["CRITICAL", "HIGH"]
# The processing marker of an account with nothing waiting, whose last pentest finished ETL at 09:00 (processing_data()).
SETTLED_MARKER = {"latest_pentest": "op-a 2026-11-10T09:00:00", "last_processed": "op-a", "unprocessed": []}
# The marker FakeNodeZero reports on its first check when the test sets no processing data.
FIRST_DEFAULT_MARKER = {"latest_pentest": "op-1 2026-11-10T11:00:00", "last_processed": None, "unprocessed": []}
RAW_EXTRAS = {"incident_type", "mirror_direction", "mirror_instance"}  # rawJSON keys that build_series_record doesn't add


def load_json(name: str) -> Any:
    return json.loads((TEST_DATA / name).read_text())


SERIES_ROWS: list[dict[str, Any]] = load_json("weakness_series_page.json")["data"]["weakness_series_page"]["weakness_series"]
S1, S2, S3 = SERIES_ROWS
WEAKNESS_DETAILS: dict[str, dict[str, Any]] = load_json("weakness_details.json")["weaknesses"]
W1 = WEAKNESS_DETAILS[S1["last_weakness_uuid"]]
V1_WEAKNESSES: list[dict[str, Any]] = load_json("weaknesses_page_v1.json")["data"]["weaknesses_page"]["weaknesses"]
HOST_NAME_CASES: list[dict[str, Any]] = load_json("host_name_cases.json")["cases"]

# Known answers: the Weakness Series IDs of S1, S2 and S3, sha256(finding_series_uuid)[:32]. They were computed with
# data-platform's _build_vi_external_id (the ServiceNow VR connector) and are written out by hand, never recomputed.
S1_SERIES_ID = "ec1567267ef50e14df6766f8e0b99950"
S2_SERIES_ID = "9113c1e30d2f9e06d20295c028c53ef6"
S3_SERIES_ID = "2720ffc682ba8108adf7d06aaf774152"
S1_PATH = (
    "00000000-0000-4000-8000-0000000000a1/HostTab/00000000-0000-4000-8000-0000000000b1/ServiceTab/tcp/443"
    "/FindingEvidenceEdgeTab/CVE-2021-44228"
)
S2_PATH = (
    "00000000-0000-4000-8000-0000000000a2/HostTab/00000000-0000-4000-8000-0000000000b2/ServiceTab/tcp/8443"
    "/FindingEvidenceEdgeTab/H3-2026-0040 Default Credentials"
)

# The record of S1 joined with W1, written out by hand from the fixtures.
EXPECTED_S1_RECORD: dict[str, Any] = {
    "weakness_series_id": S1_SERIES_ID,
    "finding_series_uuid": S1_PATH,
    "weakness_series_uuid": "5e1e5000-0001-4000-8000-000000000001",
    "name": "CVE-2021-44228 on dc01.corp.example.com",
    "status": "OPEN",
    "is_open": True,
    "severity": "CRITICAL",
    "score": 10.0,
    "vuln_id": "CVE-2021-44228",
    "cve_id": "CVE-2021-44228",
    "vuln_name": "Apache Log4j2 Remote Code Execution",
    "vuln_short_name": "Log4Shell",
    "vuln_category": "SECURITY_MISCONFIGURATION",
    "first_seen_at": "2026-10-01T08:15:30.123Z",
    "last_seen_at": "2026-11-03T09:30:00.000Z",
    "first_found_op_id": "0b000000-0001-4000-8000-000000000001",
    "last_found_op_id": "0b000000-0003-4000-8000-000000000003",
    "last_pentested_op_id": "0b000000-0003-4000-8000-000000000003",
    "last_weakness_uuid": "3e000000-0001-4000-8000-000000000001",
    "weakness_series_found_count": 3,
    "attack_paths_count": 2,
    "total_impacts_count": 5,
    "critical_impacts_count": 1,
    "credentials_count": 0,
    "downstream_impact_types_and_counts": ["DomainCompromise,1", "SensitiveDataExposure,4"],
    "affected_asset_name": "dc01.corp.example.com (192.0.2.8)",
    "affected_asset_short_name": "dc01",
    "affected_asset_type": "HOST",
    "ip": "192.0.2.8",
    "port": 443,
    "protocol": "tcp",
    "portal_url": "https://portal.example.com/weaknesses/3e000000-0001-4000-8000-000000000001",
    "has_proof": True,
    "proof_types": ["COMMAND_OUTPUT", "SCREENSHOT"],
    "context_score": 9.0,
    "context_score_description": "Remote code execution on a domain controller.",
    "vuln_cisa_kev": True,
    "vuln_known_ransomware_campaign_use": True,
    "vuln_description": "The JNDI lookup feature of Log4j allows remote code execution.",
    "remediation": (
        "- Upgrade Log4j to 2.17.1 or later.\n- Remove the JndiLookup class.\n\n**References**\n"
        "- [Vendor advisory](https://www.example.com/log4j)\n"
        "- [https://example.net/cve-2021-44228](https://example.net/cve-2021-44228)"
    ),
    "target_hostname": "dc01.corp.example.com",
    "target_fqdn": "dc01.corp.example.com",
    "target_ipv4_addresses": ["192.0.2.8"],
    "target_ipv6_addresses": ["2001:db8::1"],
    "target_mac_addresses": ["00:00:5e:00:53:01"],
    "target_os": "Windows Server 2019, Windows",
    "source_ip": "192.0.2.8",
}


# ----- helpers -----


def make_jwt(expires_at: int | None, subject: str = "unit-test") -> str:
    """An unsigned, synthetic JWT. Only its claims matter to the integration."""

    def segment(payload: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")

    claims: dict[str, Any] = {"sub": subject}
    if expires_at is not None:
        claims["exp"] = expires_at
    return f"{segment({'alg': 'HS256', 'typ': 'JWT'})}.{segment(claims)}.signature"


def finding_path(index: int) -> str:
    """A synthetic finding_series_uuid: the path of one finding on one service of one host, with a space in its last
    part. The first 8 characters hold the index."""
    return (
        f"{index:08x}-0000-4000-8000-{index:012x}/HostTab/{index:08x}-0405-4000-8000-{index:012x}/ServiceTab/tcp/443"
        "/FindingEvidenceEdgeTab/H3-2026-0040 Default Credentials"
    )


def series_id(index: int) -> str:
    """The Weakness Series ID of make_series(index). The known-answer tests pin weakness_series_id itself."""
    return NodeZero.weakness_series_id(finding_path(index))


def seen_key(index: int) -> str:
    """The key that lastRun and the mirror state store for make_series(index)."""
    return NodeZero.created_key(series_id(index))


def key_of(row: dict[str, Any]) -> str:
    return NodeZero.created_key(NodeZero.weakness_series_id(row["finding_series_uuid"]))


def weakness_id(index: int) -> str:
    return f"{index:08x}-3e00-4000-8000-{index:012x}"


def make_series(
    index: int, last_seen_date: str = "2026-11-05", severity: str = "HIGH", status: str = "OPEN", **fields: Any
) -> dict[str, Any]:
    """A copy of fixture series S1 with its own keys. Series uuids sort in index order."""
    row = copy.deepcopy(S1)
    row.update(
        finding_series_uuid=finding_path(index),
        uuid=f"{index:08x}-5e1e-4000-8000-{index:012x}",
        name=f"Series {index}",
        last_weakness_uuid=weakness_id(index),
        last_seen_date=last_seen_date,
        last_seen_at=f"{last_seen_date}T12:00:00Z",
        severity=severity,
        status=status,
        is_open=status in ("OPEN", "REGRESSED"),
    )
    row.update(fields)
    return row


def make_weakness(index: int) -> dict[str, Any]:
    detail = copy.deepcopy(W1)
    detail.update(uuid=weakness_id(index), portal_url=f"https://portal.example.com/weaknesses/{weakness_id(index)}")
    return detail


SERIES_SCHEMA = frozenset(S1)  # the weakness_series fields the fake API serves: those of the fixture rows


def selected_fields(query: str) -> list[str]:
    """The fields a weakness_series_page query selects."""
    block = re.search(r"weakness_series \{([^{}]*)\}", query)
    assert block, query
    return block.group(1).split()


def operation_name(query: str) -> str:
    match = re.search(r"query\s+(\w+)", query)
    assert match, query
    return match.group(1)


def sort_key(row: dict[str, Any], sort_inputs: list[dict[str, Any]]) -> tuple:
    key: list[Any] = []
    for sort_input in sort_inputs:
        value = row.get(sort_input["order_by"])
        key.append((value is None, value or ""))
    return tuple(key)


def query_series(rows: list[dict[str, Any]], page_input: dict[str, Any], errors: list[str]) -> list[dict[str, Any]]:
    """The weakness_series_page semantics the integration relies on: filters, sorting and 1-based pages."""
    unknown_keys = set(page_input) - {"page_num", "page_size", "filter_by_inputs", "sort_inputs"}
    if unknown_keys:
        errors.append(f"unknown page_input keys {sorted(unknown_keys)}")
    selected = []
    for row in rows:
        keep = True
        for row_filter in page_input.get("filter_by_inputs", []):
            value = row.get(row_filter["field_name"])
            if "greater_than_or_equal" in row_filter:
                keep = keep and value is not None and value >= row_filter["greater_than_or_equal"]
            elif "values" in row_filter:
                keep = keep and value in row_filter["values"]
            else:
                errors.append(f"unknown filter {row_filter}")
        if keep:
            selected.append(row)
    sort_inputs = page_input.get("sort_inputs") or []
    for sort_input in sort_inputs:
        if sort_input.get("sort_order") != "ASC":
            errors.append(f"unexpected sort {sort_input}")
    selected.sort(key=lambda row: sort_key(row, sort_inputs))
    size = page_input["page_size"]
    start = (page_input["page_num"] - 1) * size
    return copy.deepcopy(selected[start : start + size])


class FakeClock:
    """The clock NodeZero reads through time.time() and time.monotonic(). It only moves when a test, or the fake
    server's seconds_per_request, moves it."""

    def __init__(self, now: float) -> None:
        self.now = now
        self.elapsed = 0.0

    def time(self) -> float:
        return self.now

    def monotonic(self) -> float:
        return self.elapsed

    def advance(self, seconds: float) -> None:
        self.now += seconds
        self.elapsed += seconds


class FixedDatetime(datetime):
    """datetime with a now() that returns the test's time."""

    current = NOW

    @classmethod
    def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
        return cls.current.astimezone(tz) if tz else cls.current.replace(tzinfo=None)


class FakeNodeZero:
    """The NodeZero auth and GraphQL endpoints, served through requests_mock."""

    def __init__(self, requests_mock: Any, clock: FakeClock) -> None:
        self.clock = clock
        self.series: list[dict[str, Any]] = []
        self.weaknesses: dict[str, dict[str, Any]] = {}
        self.v1_weaknesses: list[dict[str, Any]] = []
        self.calls: list[dict[str, Any]] = []  # every request, auth included, in order
        self.issued_tokens: list[str] = []
        self.valid_tokens: set[str] = set()
        self.queued: dict[str, list[tuple[int, Any]]] = defaultdict(list)
        self.errors: list[str] = []
        self.token_lifetime = 3600
        self.failing_weaknesses: set[str] = set()  # a detail batch with one of these fails with HTTP 500
        self.failing_once: set[str] = set()  # like failing_weaknesses, but only the first time
        self.seconds_per_request = 0.0  # how long each GraphQL request takes, on the test clock
        # The processing marker's response data. None reports a newly processed pentest on every check, so a test that
        # doesn't set it reads the series on every fetch and scan, as before the read gate.
        self.processing: dict[str, Any] | None = None
        self.marker_checks = 0
        requests_mock.post(f"{BASE_URL}/v1/auth", text=self._auth)
        requests_mock.post(f"{BASE_URL}/v1/graphql", text=self._graphql)

    def queue(self, operation: str, status: int, body: Any = None) -> None:
        """Answer the next `operation` request (or "auth") with this status and body instead of serving it."""
        self.queued[operation].append((status, body))

    def revoke_tokens(self) -> None:
        self.valid_tokens.clear()

    def add_series(self, rows: list[dict[str, Any]], with_weaknesses: bool = True) -> None:
        self.series.extend(rows)
        if with_weaknesses:
            for row in rows:
                index = int(row["finding_series_uuid"][:8], 16) if row.get("finding_series_uuid") else None
                if index is not None and row.get("last_weakness_uuid") == weakness_id(index):
                    self.weaknesses[weakness_id(index)] = make_weakness(index)

    def graphql_calls(self, operation: str | None = None) -> list[dict[str, Any]]:
        return [call for call in self.calls if call["operation"] != "auth" and operation in (None, call["operation"])]

    def page_inputs(self, operation: str = "CortexXsoarWeaknessSeriesPage") -> list[dict[str, Any]]:
        return [call["variables"]["page_input"] for call in self.graphql_calls(operation)]

    @staticmethod
    def _answer(context: Any, status: int, body: Any) -> str:
        context.status_code = status
        if status >= 400:
            context.reason = {401: "Unauthorized", 403: "Forbidden", 500: "Internal Server Error"}.get(status, "Error")
        return body if isinstance(body, str) else json.dumps(body)

    def _auth(self, request: Any, context: Any) -> str:
        self.calls.append({"operation": "auth", "headers": dict(request.headers), "body": request.json()})
        if self.queued["auth"]:
            return self._answer(context, *self.queued["auth"].pop(0))
        if request.json().get("key") != API_KEY:
            return self._answer(context, 401, {"message": "Unauthorized"})
        token = make_jwt(int(self.clock.now) + self.token_lifetime, subject=f"token-{len(self.issued_tokens)}")
        self.issued_tokens.append(token)
        self.valid_tokens.add(token)
        return self._answer(context, 200, {"token": token})

    def _graphql(self, request: Any, context: Any) -> str:
        body = request.json()
        operation = operation_name(body["query"])
        self.clock.advance(self.seconds_per_request)
        self.calls.append(
            {"operation": operation, "headers": dict(request.headers), "variables": body["variables"], "query": body["query"]}
        )
        if self.queued[operation]:
            return self._answer(context, *self.queued[operation].pop(0))
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if token not in self.valid_tokens:
            return self._answer(context, 401, {"message": "Unauthorized"})
        if operation == "CortexXsoarWeaknessDetails":
            requested = set(body["variables"].values())
            fail_now = self.failing_once & requested
            self.failing_once -= fail_now
            if fail_now or self.failing_weaknesses & requested:
                return self._answer(context, 500, {"errors": [{"message": "Weakness lookup timed out."}]})
        return self._answer(context, 200, {"data": self._data(operation, body["query"], body["variables"])})

    def _data(self, operation: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        if operation in ("CortexXsoarWeaknessSeriesPage", "CortexXsoarWeaknessSeriesScan", "CortexXsoarConnectivity"):
            # Only the selected fields come back, as from GraphQL, so a query that selects a field the API doesn't
            # have, or misses one the integration reads, fails here.
            fields = selected_fields(query)
            unknown = [field for field in fields if field not in SERIES_SCHEMA]
            if unknown:
                self.errors.append(f"{operation} selects unknown weakness_series fields {unknown}")
            rows = query_series(self.series, variables["page_input"], self.errors)
            return {"weakness_series_page": {"weakness_series": [{field: row.get(field) for field in fields} for row in rows]}}
        if operation == "CortexXsoarWeaknessDetails":
            declared = re.findall(r"\$(u\d+): String!", query)
            lookups = re.findall(r"(w\d+): weakness\(uuid: \$(u\d+)\)", query)
            if sorted(declared) != sorted(variables) or [var for _, var in lookups] != declared:
                self.errors.append(f"aliases {lookups} do not match variables {sorted(variables)}")
            return {alias: copy.deepcopy(self.weaknesses.get(variables[var])) for alias, var in lookups}
        if operation == "CortexXsoarWeaknessesPage":
            page_input = variables["page_input"]
            rows = [
                row
                for row in self.v1_weaknesses
                if all(
                    row.get(item["field_name"]) in item["values"]
                    if "values" in item
                    else row.get(item["field_name"]) >= item["greater_than_or_equal"]
                    for item in page_input["filter_by_inputs"]
                )
            ]
            start = (page_input["page_num"] - 1) * page_input["page_size"]
            return {"weaknesses_page": {"weaknesses": copy.deepcopy(rows[start : start + page_input["page_size"]])}}
        if operation == "CortexXsoarProcessingMarker":
            return self._processing_marker(variables["page_input"])
        self.errors.append(f"unknown operation {operation}")
        return {}

    def _processing_marker(self, page_input: dict[str, Any]) -> dict[str, Any]:
        expected = {"page_num": 1, "page_size": 1, "sort_inputs": [{"order_by": "etl_completed_at", "sort_order": "DESC"}]}
        if page_input != expected:
            self.errors.append(f"unexpected processing marker page_input {page_input}")
        self.marker_checks += 1
        if self.processing is not None:
            return copy.deepcopy(self.processing)
        latest = {"op_id": f"op-{self.marker_checks}", "etl_completed_at": "2026-11-10T11:00:00"}
        return {
            "weakness_series_metadata": {"last_processed_op_id": None, "unprocessed_ops": []},
            "pentests_page": {"pentests": [latest]},
        }


class FakeSeriesClient:
    """A Client stand-in without HTTP, for the fetch simulation."""

    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows
        self.errors: list[str] = []
        self.page_calls = 0

    def get_series_page(self, page_input: dict[str, Any]) -> list[dict[str, Any]]:
        self.page_calls += 1
        return query_series(self.rows, page_input, self.errors)

    def get_weaknesses(self, weakness_uuids: list[str]) -> dict[str, dict[str, Any]]:
        return {}

    def get_processing_marker(self) -> None:
        return None  # as when the check fails: every run reads


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    """Inject the test clock into NodeZero's time.time() and datetime.now()."""
    fake = FakeClock(NOW.timestamp())
    monkeypatch.setattr(NodeZero, "time", SimpleNamespace(time=fake.time, monotonic=fake.monotonic))
    monkeypatch.setattr(NodeZero, "datetime", FixedDatetime)
    return fake


@pytest.fixture(autouse=True)
def integration_context(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    store: dict[str, Any] = {}

    def set_context(context: dict[str, Any]) -> None:
        store.clear()
        store.update(copy.deepcopy(context))

    monkeypatch.setattr(demisto, "getIntegrationContext", lambda: copy.deepcopy(store))
    monkeypatch.setattr(demisto, "setIntegrationContext", set_context)
    return store


@pytest.fixture(autouse=True)
def logs(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    messages: list[tuple[str, str]] = []
    for level in ("debug", "info", "error"):
        monkeypatch.setattr(demisto, level, lambda message, *args, level=level: messages.append((level, str(message))))
    monkeypatch.setattr(demisto, "integrationInstance", lambda: INSTANCE)
    return messages


@pytest.fixture
def fake(requests_mock: Any, clock: FakeClock) -> Any:
    server = FakeNodeZero(requests_mock, clock)
    yield server
    assert server.errors == []


@pytest.fixture
def client(fake: FakeNodeZero) -> NodeZero.Client:
    return NodeZero.Client(BASE_URL, API_KEY, verify=True, proxy=False)


def fetch(
    client: Any, last_run: Any, severities: list[str] | None = None, max_fetch: int = 200, mirror: str | None = "In"
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """One fetch-incidents run, with the lastRun loaded the way main() loads it."""
    loaded = NodeZero.load_last_run(last_run, FIRST_FETCH)
    return NodeZero.fetch_incidents(client, loaded, severities or DEFAULT_SEVERITIES, max_fetch, mirror)


def fetch_runs(client: Any, last_run: Any, runs: int, **kwargs: Any) -> tuple[list[list[dict[str, Any]]], list[dict[str, Any]]]:
    """`runs` fetch runs, each fed the previous lastRun. Returns the incidents and the lastRun of each run.

    A lastRun alone can't say whether a run finished its window: a run stopped by max_fetch on page 1 also saves page 1.
    """
    incidents_per_run: list[list[dict[str, Any]]] = []
    last_runs: list[dict[str, Any]] = []
    for _ in range(runs):
        incidents, last_run = fetch(client, last_run, **kwargs)
        incidents_per_run.append(incidents)
        last_runs.append(last_run)
    return incidents_per_run, last_runs


def without_gate(last_run: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in last_run.items() if key != "gate"}


def host_fields(series: dict[str, Any], weakness: dict[str, Any]) -> dict[str, Any]:
    """Every host field of a record: the weakness-only ones and the address ones."""
    return {**NodeZero.host_detail_fields(weakness), **NodeZero.address_fields(series, weakness)}


def mirror_scan(client: Any, last_update: str = "2026-11-10T11:00:00Z") -> list[str]:
    return NodeZero.get_modified_remote_data_command(client, {"lastUpdate": last_update}).modified_incident_ids


@pytest.fixture
def mirror_run(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The mirror run state of Cortex XSOAR 6.6 and later. Each save goes through JSON, as the server stores it."""
    store: dict[str, Any] = {"state": {}, "saves": 0}

    def save(state: dict[str, Any]) -> None:
        store["state"] = json.loads(json.dumps(state))
        store["saves"] += 1

    monkeypatch.setattr(NodeZero, "get_last_mirror_run", lambda: copy.deepcopy(store["state"]))
    monkeypatch.setattr(NodeZero, "set_last_mirror_run", save)
    return store


def set_now(monkeypatch: pytest.MonkeyPatch, now: datetime) -> None:
    monkeypatch.setattr(FixedDatetime, "current", now)


def mirror_ids(incidents: list[dict[str, Any]]) -> list[str]:
    return [incident["dbotMirrorId"] for incident in incidents]


def raw(incident: dict[str, Any]) -> dict[str, Any]:
    return json.loads(incident["rawJSON"])


def make_response(status: int, body: Any = None, reason: str = "", request_id: str | None = "run-7") -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response.reason = reason
    response._content = (body if isinstance(body, str) else json.dumps(body)).encode() if body is not None else b""
    if request_id is not None:
        response.request = requests.Request("POST", f"{BASE_URL}/v1/graphql", headers={"X-Request-ID": request_id}).prepare()
    return response


# ----- constants and parameter defaults -----


def test_shipped_constants() -> None:
    assert NodeZero.PAGE_SIZE == 100
    assert NodeZero.JOIN_BATCH_SIZE == 25
    assert NodeZero.MAX_PAGES_PER_FETCH == 50
    assert NodeZero.MAX_MODIFIED_PAGES == 50
    assert timedelta(days=1) == NodeZero.LOOKBACK
    assert NodeZero.LAST_RUN_VERSION == 2
    assert NodeZero.SERIES_ID_LENGTH == 32
    assert NodeZero.CREATED_KEY_LENGTH == 16
    assert NodeZero.DATE_FORMAT == "%Y-%m-%d"
    assert NodeZero.DEFAULT_FIRST_FETCH == "7 days"
    assert NodeZero.DEFAULT_MAX_FETCH == 200
    assert NodeZero.MAX_FETCH_LIMIT == 1000
    assert NodeZero.DEFAULT_COMMAND_LIMIT == 50
    assert NodeZero.DEFAULT_COMMAND_SINCE == "7 days"
    assert NodeZero.REQUEST_TIMEOUT_SECONDS == 60
    assert NodeZero.MAX_RETRIES == 3
    assert NodeZero.RETRY_STATUSES == [429, 500, 502, 503, 504]
    assert NodeZero.BACKOFF_FACTOR == 2
    assert NodeZero.MAX_ERROR_DETAIL_LENGTH == 500
    assert NodeZero.TOKEN_REFRESH_MARGIN_SECONDS == 300
    assert NodeZero.DEFAULT_TOKEN_LIFETIME_SECONDS == 3540
    assert NodeZero.TOKEN_OWNER_HASH_ITERATIONS == 100_000
    assert NodeZero.SEVERITIES == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    assert NodeZero.DEFAULT_SEVERITIES == ["CRITICAL", "HIGH"]
    assert NodeZero.INCIDENT_STATUSES == ["OPEN", "REGRESSED"]
    assert NodeZero.INCIDENT_TYPE == "NodeZero Weakness"
    assert NodeZero.MIRROR_DIRECTIONS == {"None": None, "Incoming": "In"}
    assert NodeZero.MIRROR_DIRECTION_DEFAULT == "Incoming"
    assert NodeZero.LAST_RUN_ERROR_BYTES == 1024 * 1024
    assert NodeZero.MIRROR_STATE_VERSION == 2
    assert NodeZero.MIRROR_SCAN_BUDGET_SECONDS == 120
    assert NodeZero.FETCH_PAGE_BUDGET_SECONDS == 120
    assert timedelta(minutes=15) == NodeZero.MIRROR_SCAN_INTERVAL
    assert timedelta(days=1) == NodeZero.MIRROR_SCAN_LOOKBACK
    assert timedelta(days=1) == NodeZero.MIRROR_SEEN_SLACK
    assert timedelta(days=1) == NodeZero.MIRROR_LAG
    assert NodeZero.LIFECYCLE_STATUSES == ["OPEN", "REGRESSED", "MITIGATED", "NO_LONGER_FOUND"]
    assert timedelta(days=7) == NodeZero.DEPRECATED_COMMAND_LOOKBACK
    assert NodeZero.DEPRECATED_COMMAND_TIME_FORMAT == "%Y-%m-%dT%H:%M:%S"
    assert NodeZero.WEAKNESS_DETAIL_KEYS == [
        "portal_url",
        "has_proof",
        "proof_types",
        "context_score",
        "context_score_description",
        "vuln_cisa_kev",
        "vuln_known_ransomware_campaign_use",
        "vuln_description",
        "remediation",
        "target_hostname",
        "target_fqdn",
        "target_mac_addresses",
        "target_os",
    ]
    assert NodeZero.MAX_HOSTNAME_LENGTH == 253
    assert NodeZero.USER_AGENT_PRODUCT == "NodeZero-Cortex"
    assert NodeZero.VERSION == "1"
    assert NodeZero.AUTH_SUFFIX == "/v1/auth"
    assert NodeZero.GRAPHQL_SUFFIX == "/v1/graphql"


def test_yml_defaults_match_the_code() -> None:
    integration = yaml.safe_load(INTEGRATION_YML.read_text())
    params = {param["name"]: param for param in integration["configuration"]}
    assert params["severity"]["defaultvalue"].split(",") == NodeZero.DEFAULT_SEVERITIES
    assert params["severity"]["options"] == NodeZero.SEVERITIES
    assert params["max_fetch"]["defaultvalue"] == str(NodeZero.DEFAULT_MAX_FETCH)
    assert params["first_fetch"]["defaultvalue"] == NodeZero.DEFAULT_FIRST_FETCH
    assert params["mirror_direction"]["defaultvalue"] == NodeZero.MIRROR_DIRECTION_DEFAULT
    assert params["mirror_direction"]["options"] == list(NodeZero.MIRROR_DIRECTIONS)
    assert params["url"]["defaultvalue"] == "https://api.horizon3ai.com"
    assert params["credentials"]["type"] == 9
    assert params["credentials"]["hiddenusername"] is True
    commands = {command["name"]: command for command in integration["script"]["commands"]}
    for name in ("nodezero-weakness-series-fetch", "nodezero-get-weaknesses"):
        limit = next(arg for arg in commands[name]["arguments"] if arg["name"] == "limit")
        assert limit["defaultValue"] == str(NodeZero.DEFAULT_COMMAND_LIMIT)
    severity_arg = next(arg for arg in commands["nodezero-weakness-series-fetch"]["arguments"] if arg["name"] == "severity")
    assert severity_arg["predefined"] == NodeZero.SEVERITIES
    assert commands["nodezero-get-weaknesses"]["deprecated"] is True
    assert integration["script"]["isfetch"] is True
    assert integration["script"]["isremotesyncin"] is True


# ----- value helpers -----


@pytest.mark.parametrize(
    "value, expected",
    [(10, 10.0), (7.5, 7.5), (True, None), (math.nan, None), (math.inf, None), ("7.5", None), (None, None)],
)
def test_as_float(value: Any, expected: float | None) -> None:
    assert NodeZero.as_float(value) == expected
    if expected is not None:
        assert isinstance(NodeZero.as_float(value), float)


@pytest.mark.parametrize("value, expected", [(3, 3), (3.0, 3), (3.5, None), (True, None), ("3", None), (None, None)])
def test_as_int(value: Any, expected: int | None) -> None:
    assert NodeZero.as_int(value) == expected


def test_text_and_list_helpers() -> None:
    assert NodeZero.as_text("") is None
    assert NodeZero.as_text(5) is None
    assert NodeZero.as_text("x") == "x"
    assert NodeZero.as_bool(1) is None
    assert NodeZero.as_bool(False) is False
    assert NodeZero.as_text_list(["a", "", None, 3, "b"]) == ["a", "b"]
    assert NodeZero.as_text_list("a") == []
    assert NodeZero.dict_items([{"a": 1}, "x", None]) == [{"a": 1}]
    assert NodeZero.dict_items(None) == []
    assert NodeZero.unique(["b", "a", "b"]) == ["b", "a"]


@pytest.mark.parametrize(
    "value, expected",
    [
        ("2026-11-03T09:30:00Z", "2026-11-03T09:30:00.000Z"),
        ("2026-11-03T09:30:00z", "2026-11-03T09:30:00.000Z"),
        ("2026-11-03T09:30:00.123456", "2026-11-03T09:30:00.123Z"),
        ("2026-11-03T11:30:00+02:00", "2026-11-03T09:30:00.000Z"),
        (" 2026-11-03T09:30:00 ", "2026-11-03T09:30:00.000Z"),
        ("not a time", None),
        ("", None),
        ("   ", None),
        (None, None),
        (1700000000, None),
    ],
)
def test_to_iso_utc(value: Any, expected: str | None) -> None:
    assert NodeZero.to_iso_utc(value) == expected


def test_parse_date() -> None:
    assert NodeZero.parse_date("2026-11-03") == date(2026, 11, 3)
    assert NodeZero.parse_date(" 2026-11-03 ") == date(2026, 11, 3)
    assert NodeZero.parse_date("2026-11-03T00:00:00") is None
    assert NodeZero.parse_date(None) is None
    assert NodeZero.to_api_date(datetime(2026, 1, 2, 23, 59)) == "2026-01-02"


# ----- host fields -----


@pytest.mark.parametrize(
    "case", HOST_NAME_CASES, ids=[f"{index:02d}-{case['reason']}" for index, case in enumerate(HOST_NAME_CASES)]
)
def test_hostname_cases(case: dict[str, Any]) -> None:
    value = case["value"]
    assert NodeZero.is_valid_hostname(value) is case["valid_hostname"]
    assert NodeZero.is_ip_literal(value) is case["ip_literal"]
    fields = host_fields({"ip": None}, {"affected_host": {"host_name": value}})
    assert fields["target_hostname"] == case["target_hostname"]
    assert fields["target_fqdn"] == case["target_fqdn"]
    assert fields["target_ipv4_addresses"] == case["target_ipv4_addresses"]
    assert fields["target_ipv6_addresses"] == case["target_ipv6_addresses"]


def test_6_7_0_is_never_a_host_name() -> None:
    """A version string must not reach target_hostname or target_fqdn, from host_name or host_names."""
    assert NodeZero.is_valid_hostname("6.7.0") is False
    assert NodeZero.is_ip_literal("6.7.0") is False
    fields = host_fields({"ip": None}, {"affected_host": {"host_name": "6.7.0", "host_names": ["6.7.0", "1.2.3"]}})
    assert fields["target_hostname"] is None
    assert fields["target_fqdn"] is None


def test_host_fields_from_fixture_weakness() -> None:
    record = NodeZero.build_series_record(S1, W1)
    assert {key: record[key] for key in record if key.startswith("target_")} == {
        key: EXPECTED_S1_RECORD[key] for key in EXPECTED_S1_RECORD if key.startswith("target_")
    }


def test_host_name_selection_and_address_order() -> None:
    weakness = {
        "affected_host": {
            "host_name": "dc01",
            "host_names": ["DC01.corp.example.com", "203.0.113.0", "[2001:db8::2]", "dc01", 7],
            "ip": "8.8.8.8",
            "mac": "  ",
            "os_names": "Linux",
        }
    }
    fields = host_fields({"ip": "1.1.1.1"}, weakness)
    assert fields["target_hostname"] == "dc01"  # the first valid name
    assert fields["target_fqdn"] == "DC01.corp.example.com"  # the first valid name with a dot
    assert fields["target_ipv4_addresses"] == ["8.8.8.8", "1.1.1.1", "203.0.113.0"]  # host ip, series ip, then names
    assert fields["target_ipv6_addresses"] == ["2001:db8::2"]
    assert fields["target_mac_addresses"] == []
    assert fields["target_os"] is None


def test_web_weakness_without_host_has_no_host_names() -> None:
    record = NodeZero.build_series_record(S2, WEAKNESS_DETAILS[S2["last_weakness_uuid"]])
    assert record["target_hostname"] is None
    assert record["target_fqdn"] is None
    assert record["target_ipv4_addresses"] == []
    assert record["source_ip"] is None


def test_source_ip_falls_back_to_ipv6() -> None:
    record = NodeZero.build_series_record(S3, None)
    assert record["target_ipv6_addresses"] == ["2001:db8::100f"]
    assert record["source_ip"] == "2001:db8::100f"


# ----- records -----


def test_series_record_of_fixture() -> None:
    assert NodeZero.build_series_record(S1, W1) == EXPECTED_S1_RECORD


def test_series_record_without_join_has_null_detail_fields() -> None:
    record = NodeZero.build_series_record(S1, None)
    for key in (
        "portal_url",
        "has_proof",
        "context_score",
        "context_score_description",
        "vuln_cisa_kev",
        "vuln_description",
        "remediation",
    ):
        assert record[key] is None, key
    assert record["proof_types"] == []
    assert record["target_hostname"] is None
    assert record["target_ipv4_addresses"] == ["192.0.2.8"]  # the series ip still reaches the address field
    assert set(record) == set(EXPECTED_S1_RECORD)


def test_series_record_types_and_empty_strings() -> None:
    record = NodeZero.build_series_record(S2, WEAKNESS_DETAILS[S2["last_weakness_uuid"]])
    assert record["name"] == "Default Credentials on Web Application on app.example.com"
    assert record["vuln_short_name"] is None  # "" becomes null
    assert record["context_score"] == 6.25
    assert record["context_score_description"] is None
    assert record["first_seen_at"] == "2026-09-12T08:00:00.000Z"
    assert record["last_seen_at"] == "2026-11-04T23:59:59.999Z"
    assert record["remediation"] == "**References**\n- [Hardening guide](https://www.example.com/hardening)"
    assert record["proof_types"] == []
    assert record["downstream_impact_types_and_counts"] == []


@pytest.mark.parametrize(
    "fields, expected",
    [
        ({"name": "Given"}, "Given"),
        ({"name": "", "vuln_short_name": "Short", "affected_asset_short_name": "host"}, "Short on host"),
        (
            {
                "name": None,
                "vuln_short_name": None,
                "vuln_name": "Long",
                "affected_asset_short_name": None,
                "affected_asset_name": "asset",
            },
            "Long on asset",
        ),
        ({"name": None, "vuln_short_name": None, "vuln_name": None, "vuln_id": "CVE-1"}, "CVE-1 on an unknown asset"),
        ({}, "NodeZero weakness on an unknown asset"),
    ],
)
def test_series_name(fields: dict[str, Any], expected: str) -> None:
    assert NodeZero.series_name(fields) == expected


@pytest.mark.parametrize(
    "fields, expected",
    [
        (
            {"vuln_name": "Long", "vuln_short_name": "Short", "vuln_id": "CVE-1", "affected_asset_short_name": "host"},
            "Long (CVE-1) - host",
        ),
        ({"vuln_short_name": "Short", "vuln_id": "H3-2026-0040", "affected_asset_name": "asset"}, "Short (H3-2026-0040) - asset"),
        ({"vuln_name": "Long", "affected_asset_short_name": "host", "affected_asset_name": "asset"}, "Long - host"),
        ({"vuln_id": "CVE-1", "affected_asset_name": "asset"}, "CVE-1 - asset"),
        ({"vuln_name": "CVE-1", "vuln_id": "CVE-1", "affected_asset_name": "asset"}, "CVE-1 - asset"),  # no repeat
        ({"vuln_name": "Long", "vuln_id": "CVE-1"}, "Long (CVE-1)"),
        ({"name": "Series name", "affected_asset_name": "asset"}, "Series name"),
    ],
)
def test_incident_name(fields: dict[str, Any], expected: str) -> None:
    record = {key: None for key in NodeZero.build_series_record({}, None)} | fields
    assert NodeZero.incident_name(record) == expected


@pytest.mark.parametrize(
    "vuln_id, expected",
    [
        ("CVE-2021-44228", "CVE-2021-44228"),
        ("cve-2024-123456", "CVE-2024-123456"),
        ("H3-2026-0040", None),
        ("CVE-2021-44228 extra", None),
        ("CVE-21-1", None),
        (None, None),
    ],
)
def test_cve_id_of(vuln_id: str | None, expected: str | None) -> None:
    assert NodeZero.cve_id_of(vuln_id) == expected


def test_remediation_markdown() -> None:
    assert NodeZero.remediation_markdown({}) is None
    assert NodeZero.remediation_markdown({"mitigations": [{"description": "Patch."}]}) == "- Patch."
    assert (
        NodeZero.remediation_markdown({"references": [{"url": "https://example.com/a"}]})
        == "**References**\n- [https://example.com/a](https://example.com/a)"
    )


@pytest.mark.parametrize(
    ("reference", "expected"),
    [
        ({"name": "NVD", "url": "HTTPS://example.com/a"}, "[NVD](HTTPS://example.com/a)"),
        ({"name": "a] [b\\c", "url": "http://example.com/a"}, "[a\\] \\[b\\\\c](http://example.com/a)"),
        ({"name": "x\n\n# <b>y</b>", "url": "http://example.com/a"}, "[x # \\<b\\>y\\</b\\>](http://example.com/a)"),
        ({"name": "Wiki", "url": "https://example.com/a_(b) c\nd"}, "[Wiki](https://example.com/a_%28b%29%20c%0Ad)"),
    ],
)
def test_remediation_reference_link_cant_be_broken_by_its_name_or_url(reference: dict[str, str], expected: str) -> None:
    assert NodeZero.remediation_markdown({"references": [reference]}) == f"**References**\n- {expected}"


@pytest.mark.parametrize(
    "url", ["javascript:alert(1)", "data:text/html,x", "ftp://example.com/a", "example.com/a", "http://[", "http://[::1"]
)
def test_remediation_leaves_out_references_that_arent_http(url: str) -> None:
    assert NodeZero.remediation_markdown({"references": [{"name": "x", "url": url}]}) is None
    vuln = {"mitigations": [{"description": "Patch."}], "references": [{"url": url}, {"url": "https://example.com/a"}]}
    assert NodeZero.remediation_markdown(vuln) == "- Patch.\n\n**References**\n- [https://example.com/a](https://example.com/a)"


def test_build_incident_and_occurred_fallback() -> None:
    incident = NodeZero.build_incident(NodeZero.build_series_record(S3, None), "In")
    assert incident["name"] == "Netlogon Elevation of Privilege (CVE-2020-1472) - 2001:db8::100f"
    assert incident["occurred"] == "2026-11-05T01:02:03.000Z"  # no first_seen_at, so last_seen_at
    assert incident["dbotMirrorId"] == (
        "00000000-0000-4000-8000-0000000000a3/HostTab/00000000-0000-4000-8000-0000000000b3/FindingEvidenceEdgeTab/CVE-2020-1472"
    )
    assert raw(incident)["weakness_series_id"] == S3_SERIES_ID  # what the mapper puts in NodeZero Weakness Series ID
    assert raw(incident)["mirror_instance"] == INSTANCE
    no_mirror = NodeZero.build_incident(NodeZero.build_series_record(S1, W1), None)
    assert raw(no_mirror)["mirror_direction"] is None
    assert raw(no_mirror)["mirror_instance"] is None
    assert no_mirror["occurred"] == "2026-10-01T08:15:30.123Z"


def test_to_context_camel_case() -> None:
    context = NodeZero.to_context(EXPECTED_S1_RECORD)
    assert context["WeaknessSeriesId"] == S1_SERIES_ID
    assert context["FindingSeriesUuid"] == S1_PATH
    assert context["WeaknessSeriesUuid"] == "5e1e5000-0001-4000-8000-000000000001"
    assert "DurableId" not in context
    assert context["FoundCount"] == 3
    assert context["VulnId"] == "CVE-2021-44228"
    assert context["TargetIpv4Addresses"] == ["192.0.2.8"]
    assert context["Ip"] == "192.0.2.8"
    assert len(context) == len(EXPECTED_S1_RECORD)
    assert all(key[0].isupper() and "_" not in key for key in context)


# ----- Weakness Series ID: sha256(finding_series_uuid)[:32], as data-platform's ServiceNow VR connector builds it -----


@pytest.mark.parametrize(
    "finding_series_uuid, expected",
    [
        ("", "e3b0c44298fc1c149afbf4c8996fb924"),  # the well-known SHA-256 of nothing, cut to 32 characters
        (
            "00000000-0000-4000-8000-000000000001/HostTab/00000000-0000-4000-8000-000000000002/ServiceTab/tcp/8080"
            "/FindingEvidenceEdgeTab/CVE-2021-44228",
            "260ecf989a1fb65caf3fcb054d0ce6c1",
        ),
        (  # the same path with a trailing space: the path is hashed as it is, never trimmed
            "00000000-0000-4000-8000-000000000001/HostTab/00000000-0000-4000-8000-000000000002/ServiceTab/tcp/8080"
            "/FindingEvidenceEdgeTab/CVE-2021-44228 ",
            "39ba5af9232512872a459aeb6870606f",
        ),
        (  # spaces and a non-ASCII character, hashed as UTF-8
            "00000000-0000-4000-8000-000000000001/HostTab/00000000-0000-4000-8000-000000000002/ServiceTab/tcp/8080"
            "/FindingEvidenceEdgeTab/Café Admin Default Credentials",
            "eb1d359f032ef2903f25e6af321cfece",
        ),
        (S1_PATH, S1_SERIES_ID),
        (S2_PATH, S2_SERIES_ID),
    ],
)
def test_weakness_series_id_known_answers(finding_series_uuid: str, expected: str) -> None:
    """Fixed vectors computed with data-platform's _build_vi_external_id, so an incident's Weakness Series ID equals
    the ID ServiceNow VR gives the same weakness."""
    assert NodeZero.weakness_series_id(finding_series_uuid) == expected


def test_fixture_paths_are_the_known_answer_paths() -> None:
    assert S1["finding_series_uuid"] == S1_PATH
    assert S2["finding_series_uuid"] == S2_PATH
    assert " " in S2["finding_series_uuid"]


@pytest.mark.parametrize(
    "row",
    [{}, {"finding_series_uuid": None}, {"finding_series_uuid": ""}, {"finding_series_uuid": 5}, {"uuid": S1["uuid"]}],
)
def test_series_id_of_a_row_without_finding_series_uuid_is_none(row: dict[str, Any]) -> None:
    assert NodeZero.series_id_of(row) is None
    assert NodeZero.series_fields(row)["weakness_series_id"] is None
    assert NodeZero.series_fields(row)["finding_series_uuid"] is None


def test_series_records_carry_the_three_series_ids() -> None:
    """The hash, the path it hashes, and the unstable series uuid, for each fixture row."""
    records = [NodeZero.build_series_record(row, None) for row in SERIES_ROWS]
    assert [record["weakness_series_id"] for record in records] == [S1_SERIES_ID, S2_SERIES_ID, S3_SERIES_ID]
    assert [NodeZero.series_id_of(row) for row in SERIES_ROWS] == [S1_SERIES_ID, S2_SERIES_ID, S3_SERIES_ID]
    assert [record["finding_series_uuid"] for record in records] == [
        S1_PATH,
        S2_PATH,
        "00000000-0000-4000-8000-0000000000a3/HostTab/00000000-0000-4000-8000-0000000000b3/FindingEvidenceEdgeTab/CVE-2020-1472",
    ]
    assert [record["weakness_series_uuid"] for record in records] == [
        "5e1e5000-0001-4000-8000-000000000001",
        "5e1e5000-0002-4000-8000-000000000002",
        "5e1e5000-0003-4000-8000-000000000003",
    ]
    assert "durable_uuid" not in NodeZero.build_series_record(S1, W1)


def test_series_queries_select_finding_series_uuid() -> None:
    """The fixture rows have exactly the fields the page query selects. The scan query selects the same fields, because
    get-remote-data builds its record from the rows the scan cached."""
    assert sorted(selected_fields(NodeZero.SERIES_PAGE_QUERY)) == sorted(SERIES_SCHEMA)
    assert selected_fields(NodeZero.SERIES_PAGE_QUERY)[0] == "finding_series_uuid"
    assert selected_fields(NodeZero.SERIES_SCAN_QUERY) == selected_fields(NodeZero.SERIES_PAGE_QUERY)
    assert operation_name(NodeZero.SERIES_SCAN_QUERY) == "CortexXsoarWeaknessSeriesScan"
    for query in (NodeZero.SERIES_PAGE_QUERY, NodeZero.SERIES_SCAN_QUERY, NodeZero.CONNECTIVITY_QUERY):
        assert "durable" not in query


def test_mapper_maps_the_mirror_id_and_the_series_id() -> None:
    """dbotMirrorId is the path (the API can filter on it); NodeZero Weakness Series ID is its hash."""
    sources = mapper_source_keys()
    assert sources["dbotMirrorId"] == "finding_series_uuid"
    assert sources["NodeZero Weakness Series ID"] == "weakness_series_id"
    incident = NodeZero.build_incident(NodeZero.build_series_record(S2, None), "In")
    assert incident["dbotMirrorId"] == raw(incident)[sources["dbotMirrorId"]] == S2_PATH
    assert raw(incident)[sources["NodeZero Weakness Series ID"]] == S2_SERIES_ID


def test_mapper_maps_the_vulnerability_id_and_only_cves_to_cve_id() -> None:
    """NodeZero Vulnerability ID holds the CVE or NodeZero ID; the Common Types CVE ID field gets CVEs only. External ID
    isn't mapped: it isn't on the NodeZero Weakness type, and other packs use it for the source record's ID."""
    sources = mapper_source_keys()
    assert sources["NodeZero Vulnerability ID"] == "vuln_id"
    assert sources["CVE ID"] == "cve_id"
    assert "External ID" not in sources
    cve = raw(NodeZero.build_incident(NodeZero.build_series_record(S1, None), "In"))
    nodezero_id = raw(NodeZero.build_incident(NodeZero.build_series_record(S2, None), "In"))
    assert (cve["vuln_id"], cve["cve_id"]) == ("CVE-2021-44228", "CVE-2021-44228")
    assert (nodezero_id["vuln_id"], nodezero_id["cve_id"]) == ("H3-2026-0040", None)


# ----- client: headers, token cache, re-authentication, errors -----


def test_user_agent_and_request_ids_on_every_request(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([S1])
    client.check_connectivity()
    client.get_series_page(NodeZero.series_page_input(1, []))
    assert [call["operation"] for call in fake.calls] == ["auth", "CortexXsoarConnectivity", "CortexXsoarWeaknessSeriesPage"]
    for number, call in enumerate(fake.calls, start=1):
        assert call["headers"]["User-Agent"] == "NodeZero-Cortex/1 (NodeZero; Cortex 5.5.0)"
        assert call["headers"]["X-Request-ID"] == f"{client.run_id}-{number}"
    assert re.fullmatch(r"[0-9a-f]{32}", client.run_id)
    assert fake.calls[1]["headers"]["Authorization"] == f"Bearer {fake.issued_tokens[0]}"
    assert fake.calls[1]["variables"] == {"page_input": {"page_num": 1, "page_size": 1}}


def test_user_agent_uses_the_pack_version(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(NodeZero, "CONSTANT_PACK_VERSION", "1.1.0", raising=False)
    monkeypatch.setattr(demisto, "demistoVersion", lambda: {"version": "8.9.0"})
    assert NodeZero.build_user_agent() == "NodeZero-Cortex/1.1.0 (NodeZero; Cortex 8.9.0)"


@pytest.mark.parametrize(
    "value, expected",
    [("2.0.1", "2.0.1"), (" 2.0.1 ", "2.0.1"), ("", "1"), (None, "1"), ("1.0\r\nX-Evil: 1", "1"), ("v" * 65, "1"), (3, "1")],
)
def test_version_text(value: Any, expected: str) -> None:
    assert NodeZero.version_text(lambda: value) == expected


def test_version_text_when_read_raises() -> None:
    def broken() -> str:
        raise RuntimeError("no version")

    assert NodeZero.version_text(broken) == "1"


def test_http_request_settings(fake: FakeNodeZero, client: NodeZero.Client, mocker: Any) -> None:
    spy = mocker.spy(NodeZero.BaseClient, "_http_request")
    client.check_connectivity()
    assert spy.call_count == 2
    for call in spy.call_args_list:
        assert call.kwargs["timeout"] == 60
        assert call.kwargs["retries"] == 3
        assert call.kwargs["status_list_to_retry"] == [429, 500, 502, 503, 504]
        assert call.kwargs["backoff_factor"] == 2
        assert call.kwargs["error_handler"] is NodeZero.raise_http_error
        assert call.kwargs["resp_type"] == "response"


def test_token_cached_in_integration_context(fake: FakeNodeZero, integration_context: dict[str, Any], clock: FakeClock) -> None:
    first = NodeZero.Client(BASE_URL, API_KEY, verify=True, proxy=False)
    first.check_connectivity()
    owner = NodeZero.token_owner(BASE_URL, API_KEY)
    assert integration_context == {
        "auth_token": fake.issued_tokens[0],
        "auth_token_expires_at": int(clock.now) + 3600,
        "auth_token_owner": owner,
    }
    assert re.fullmatch(r"[0-9a-f]{16}", owner)
    assert API_KEY not in json.dumps(integration_context)
    second = NodeZero.Client(f"{BASE_URL}/", API_KEY, verify=True, proxy=False)  # a trailing slash is the same server
    second.check_connectivity()
    assert len(fake.issued_tokens) == 1
    assert [call["operation"] for call in fake.calls].count("auth") == 1


def test_token_owner_hash() -> None:
    assert NodeZero.token_owner(BASE_URL, API_KEY) == NodeZero.token_owner(BASE_URL, API_KEY)
    assert NodeZero.token_owner(BASE_URL, API_KEY) != NodeZero.token_owner(BASE_URL, API_KEY + "x")
    assert NodeZero.token_owner(BASE_URL, API_KEY) != NodeZero.token_owner("https://other.example.com", API_KEY)
    import hashlib

    expected = hashlib.pbkdf2_hmac("sha256", API_KEY.encode(), BASE_URL.encode(), 100_000).hex()[:16]
    assert NodeZero.token_owner(BASE_URL, API_KEY) == expected


def test_cached_token_of_another_key_is_not_used(
    fake: FakeNodeZero, integration_context: dict[str, Any], clock: FakeClock
) -> None:
    integration_context.update(auth_token="other-token", auth_token_expires_at=int(clock.now) + 3600, auth_token_owner="0" * 16)
    NodeZero.Client(BASE_URL, API_KEY, verify=True, proxy=False).check_connectivity()
    assert len(fake.issued_tokens) == 1
    assert fake.calls[1]["headers"]["Authorization"] == f"Bearer {fake.issued_tokens[0]}"


@pytest.mark.parametrize("seconds_to_expiry, refreshed", [(300, True), (301, False)])
def test_cached_token_refreshed_inside_the_margin(
    fake: FakeNodeZero, integration_context: dict[str, Any], clock: FakeClock, seconds_to_expiry: int, refreshed: bool
) -> None:
    cached = make_jwt(int(clock.now) + seconds_to_expiry)
    fake.valid_tokens.add(cached)
    integration_context.update(
        auth_token=cached,
        auth_token_expires_at=int(clock.now) + seconds_to_expiry,
        auth_token_owner=NodeZero.token_owner(BASE_URL, API_KEY),
    )
    NodeZero.Client(BASE_URL, API_KEY, verify=True, proxy=False).check_connectivity()
    assert (len(fake.issued_tokens) == 1) is refreshed


def test_in_memory_token_replaced_near_expiry(fake: FakeNodeZero, client: NodeZero.Client, clock: FakeClock) -> None:
    client.check_connectivity()
    clock.advance(3600 - 301)
    client.check_connectivity()
    assert len(fake.issued_tokens) == 1  # 301 seconds left: still used
    clock.advance(1)
    client.check_connectivity()
    assert len(fake.issued_tokens) == 2


def test_cached_token_with_bad_expiry_is_not_used(
    fake: FakeNodeZero, integration_context: dict[str, Any], clock: FakeClock
) -> None:
    integration_context.update(
        auth_token="cached", auth_token_expires_at="soon", auth_token_owner=NodeZero.token_owner(BASE_URL, API_KEY)
    )
    NodeZero.Client(BASE_URL, API_KEY, verify=True, proxy=False).check_connectivity()
    assert len(fake.issued_tokens) == 1


def test_read_token_expiry(clock: FakeClock) -> None:
    now = int(clock.now)
    assert NodeZero.read_token_expiry(make_jwt(now + 100), now) == now + 100
    assert NodeZero.read_token_expiry(make_jwt(None), now) == now + 3540
    assert NodeZero.read_token_expiry(make_jwt(now - 1), now) == now + 3540
    assert NodeZero.read_token_expiry(make_jwt(now), now) == now + 3540  # an exp of now is not in the future
    assert NodeZero.read_token_expiry(make_jwt(now + 1), now) == now + 1
    assert NodeZero.read_token_expiry(make_jwt(True), now) == now + 3540  # type: ignore[arg-type]
    assert NodeZero.read_token_expiry("not-a-jwt", now) == now + 3540
    assert NodeZero.read_token_expiry("a.!!!.c", now) == now + 3540
    assert NodeZero.read_token_expiry("a.W10.c", now) == now + 3540  # the claims are a list, not an object


def test_token_without_exp_uses_default_lifetime(
    fake: FakeNodeZero, integration_context: dict[str, Any], clock: FakeClock
) -> None:
    fake.queue("auth", 200, {"token": "opaque-token"})
    fake.valid_tokens.add("opaque-token")
    NodeZero.Client(BASE_URL, API_KEY, verify=True, proxy=False).check_connectivity()
    assert integration_context["auth_token_expires_at"] == int(clock.now) + 3540


def test_reauth_once_on_401(fake: FakeNodeZero, client: NodeZero.Client, integration_context: dict[str, Any]) -> None:
    client.check_connectivity()
    fake.revoke_tokens()
    client.check_connectivity()
    assert [call["operation"] for call in fake.calls] == [
        "auth",
        "CortexXsoarConnectivity",
        "CortexXsoarConnectivity",
        "auth",
        "CortexXsoarConnectivity",
    ]
    assert integration_context["auth_token"] == fake.issued_tokens[1]
    assert fake.calls[-1]["headers"]["Authorization"] == f"Bearer {fake.issued_tokens[1]}"


def test_reauth_only_once(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.queue("CortexXsoarConnectivity", 401, {"message": "Unauthorized"})
    fake.queue("CortexXsoarConnectivity", 401, {"message": "Unauthorized"})
    with pytest.raises(DemistoException, match="HTTP 401 .Unauthorized.*Verify that the API key is valid"):
        client.check_connectivity()
    assert [call["operation"] for call in fake.calls].count("auth") == 2
    assert len(fake.graphql_calls()) == 2


@pytest.mark.parametrize("status", [403, 500])
def test_no_reauth_on_other_errors(fake: FakeNodeZero, client: NodeZero.Client, status: int) -> None:
    fake.queue("CortexXsoarConnectivity", status, {"errors": [{"message": "nope"}]})
    with pytest.raises(DemistoException, match=f"HTTP {status}"):
        client.check_connectivity()
    assert [call["operation"] for call in fake.calls].count("auth") == 1


def test_auth_failure_message(fake: FakeNodeZero) -> None:
    client = NodeZero.Client(BASE_URL, "wrong-key", verify=True, proxy=False)
    with pytest.raises(DemistoException) as error:
        client.check_connectivity()
    assert str(error.value) == (
        "NodeZero API request failed with HTTP 401 (Unauthorized). Verify that the API key is valid and has read access to"
        f" weakness series. Request ID: {client.run_id}-1."
    )
    assert "wrong-key" not in str(error.value)


def test_auth_response_without_token_raises(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.queue("auth", 200, {"token": ""})
    with pytest.raises(DemistoException, match="did not include a token. Request ID: "):
        client.check_connectivity()


def test_graphql_errors_on_http_200_raise(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.queue(
        "CortexXsoarWeaknessSeriesPage",
        200,
        {"data": None, "errors": [{"message": " Field 'x' is unknown. "}, {"message": "Second."}]},
    )
    with pytest.raises(DemistoException) as error:
        client.get_series_page(NodeZero.series_page_input(1, []))
    assert str(error.value) == f"NodeZero GraphQL request failed: Field 'x' is unknown.; Second. Request ID: {client.run_id}-2."


@pytest.mark.parametrize(
    "body, message",
    [
        ("not json", "is not a JSON object"),
        ([1, 2], "is not a JSON object"),
        ({"data": None}, "without data"),
        ({"data": {"weakness_series_page": None}}, "without a weakness_series list"),
        ({"data": {"weakness_series_page": {"weakness_series": None}}}, "without a weakness_series list"),
    ],
)
def test_malformed_graphql_responses_raise(fake: FakeNodeZero, client: NodeZero.Client, body: Any, message: str) -> None:
    fake.queue("CortexXsoarWeaknessSeriesPage", 200, body)
    with pytest.raises(DemistoException, match=message):
        client.get_series_page(NodeZero.series_page_input(1, []))


def test_non_dict_rows_are_dropped(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.queue("CortexXsoarWeaknessSeriesPage", 200, {"data": {"weakness_series_page": {"weakness_series": [S1, None, "x"]}}})
    assert client.get_series_page(NodeZero.series_page_input(1, [])) == [S1]


def test_http_error_messages() -> None:
    with pytest.raises(DemistoException) as error:
        NodeZero.raise_http_error(make_response(500, {"errors": [{"message": "boom."}]}, reason="Internal Server Error"))
    assert str(error.value) == "NodeZero API request failed with HTTP 500 (Internal Server Error): boom. Request ID: run-7."
    assert error.value.res.status_code == 500
    with pytest.raises(DemistoException) as error:
        NodeZero.raise_http_error(make_response(502, "<html>bad gateway</html>", request_id=None))
    assert str(error.value) == "NodeZero API request failed with HTTP 502."
    with pytest.raises(DemistoException) as error:
        NodeZero.raise_http_error(make_response(403, {"errors": [{}]}, reason="Forbidden"))
    assert str(error.value) == (
        "NodeZero API request failed with HTTP 403 (Forbidden): no error message was returned. Verify that the API key is"
        " valid and has read access to weakness series. Request ID: run-7."
    )
    with pytest.raises(DemistoException) as error:
        NodeZero.raise_http_error(make_response(401, {"message": "Unauthorized"}, reason="Unauthorized", request_id=None))
    assert str(error.value) == (
        "NodeZero API request failed with HTTP 401 (Unauthorized). Verify that the API key is valid and has read access to"
        " weakness series."
    )


def test_graphql_error_text_is_bounded() -> None:
    assert NodeZero.graphql_error_text([{"message": "x" * 600}]) == "x" * 500
    assert NodeZero.graphql_error_text([{"message": "y" * 499 + " z"}]) == "y" * 499
    assert NodeZero.graphql_error_text("not a list") == "no error message was returned"
    assert NodeZero.graphql_error_text([{"message": "  "}]) == "no error message was returned"


def test_request_id_of_responses_without_requests() -> None:
    assert NodeZero.request_id_of(None) is None
    assert NodeZero.request_id_of(make_response(500, request_id=None)) is None
    assert NodeZero.with_request_id("Failed.", make_response(500, request_id="r-1")) == "Failed. Request ID: r-1."
    assert NodeZero.with_request_id("Failed", make_response(500, request_id="r-1")) == "Failed. Request ID: r-1."


def test_http_status_of_errors() -> None:
    assert NodeZero.http_status(DemistoException("x", res=make_response(401))) == 401
    assert NodeZero.http_status(DemistoException("x")) is None
    assert NodeZero.http_status(ValueError("x")) is None


def test_api_key_and_tokens_never_logged(
    fake: FakeNodeZero, logs: list[tuple[str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    masked: list[str] = []
    real_mask = NodeZero.add_sensitive_log_strs

    def mask_spy(value: str) -> None:
        masked.append(value)
        real_mask(value)

    monkeypatch.setattr(NodeZero, "add_sensitive_log_strs", mask_spy)
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    fake.weaknesses.update(copy.deepcopy(WEAKNESS_DETAILS))
    errors: list[str] = []
    client = NodeZero.Client(BASE_URL, API_KEY, verify=True, proxy=False)
    assert NodeZero.test_module(client, {"isFetch": True}) == "ok"
    incidents, last_run = fetch(client, None)
    NodeZero.get_modified_remote_data_command(client, {"lastUpdate": "2026-11-04T00:00:00Z"})
    fake.revoke_tokens()
    NodeZero.get_remote_data_command(client, {"id": S2_PATH, "lastUpdate": "2026-11-01T00:00:00Z"}, "In")
    NodeZero.weakness_series_fetch_command(client, {"since": "2026-11-01"}, DEFAULT_SEVERITIES)
    fake.queue("CortexXsoarWeaknessSeriesPage", 401)
    fake.queue("CortexXsoarWeaknessSeriesPage", 401)
    with pytest.raises(DemistoException) as error:
        fetch(client, last_run)
    errors.append(str(error.value))
    second = NodeZero.Client(BASE_URL, API_KEY, verify=True, proxy=False)
    second.check_connectivity()  # from the cached token
    assert len(fake.issued_tokens) == 3
    assert logs
    texts = [message for _, message in logs] + errors + [json.dumps(last_run), json.dumps(incidents)]
    for secret in [API_KEY, *fake.issued_tokens]:
        assert all(secret not in text for text in texts)
        assert secret in masked  # registered for masking in the platform logger


# ----- page inputs and lastRun -----


def test_series_page_input_shape() -> None:
    assert NodeZero.series_page_input(3, [{"f": 1}]) == {
        "page_num": 3,
        "page_size": 100,
        "filter_by_inputs": [{"f": 1}],
        "sort_inputs": [{"order_by": "last_seen_date", "sort_order": "ASC"}, {"order_by": "uuid", "sort_order": "ASC"}],
    }


def test_fetch_filters() -> None:
    assert NodeZero.fetch_filters("2026-11-02", ["INFO"]) == [
        {"field_name": "last_seen_date", "greater_than_or_equal": "2026-11-02"},
        {"field_name": "severity", "values": ["INFO"]},
        {"field_name": "status", "values": ["OPEN", "REGRESSED"]},
    ]


def test_window_start_is_one_day_behind_the_cursor() -> None:
    assert NodeZero.window_start("2026-11-05") == "2026-11-04"
    assert NodeZero.window_start("2026-03-01") == "2026-02-28"
    assert NodeZero.window_start("garbage") == "2026-11-09"  # today, from the injected clock, minus one day


@pytest.mark.parametrize(
    "raw_last_run",
    [
        None,
        "not a dict",
        {},
        {"last_fetch_date": "2026-10-01T00:00:00", "last_ids": ["3e000000-0001-4000-8000-000000000001"]},  # version 1
        {"version": 1, "cursor_date": "2026-11-09", "page": 4, "created": ["abc"]},
        {"version": 3, "cursor_date": "2026-11-09", "page": 4, "created": ["abc"]},
        {"version": "2", "cursor_date": "2026-11-09", "page": 4, "created": ["abc"]},
    ],
)
def test_unknown_or_version_1_last_run_starts_fresh(raw_last_run: Any) -> None:
    assert NodeZero.load_last_run(raw_last_run, FIRST_FETCH) == {
        "version": 2,
        "cursor_date": "2026-11-03",
        "page": 1,
        "created": [],
        "gate": None,
    }


def test_version_2_last_run_kept_and_repaired() -> None:
    kept = {
        "version": 2,
        "cursor_date": "2026-11-09",
        "page": 4,
        "created": ["00000001aaaa4000", "00000002aaaa4000"],
        "gate": {"marker": SETTLED_MARKER, "severities": ["CRITICAL", "HIGH"], "read_at": "2026-11-10T11:00:00.000Z"},
    }
    assert NodeZero.load_last_run(copy.deepcopy(kept), FIRST_FETCH) == kept
    repaired = NodeZero.load_last_run(
        {"version": 2, "cursor_date": "11/09/2026", "page": 0, "created": ["a", "", None, 5]}, FIRST_FETCH
    )
    assert repaired == {"version": 2, "cursor_date": "2026-11-03", "page": 1, "created": ["a"], "gate": None}
    assert (
        NodeZero.load_last_run({"version": 2, "cursor_date": "2026-11-09", "page": "x", "created": "a"}, FIRST_FETCH)["page"] == 1
    )
    assert NodeZero.load_last_run({"version": 2, "page": -3}, FIRST_FETCH) == {
        "version": 2,
        "cursor_date": "2026-11-03",
        "page": 1,
        "created": [],
        "gate": None,
    }


def test_created_key_is_the_first_16_characters_of_the_series_id() -> None:
    assert NodeZero.created_key(S1_SERIES_ID) == "ec1567267ef50e14"
    assert NodeZero.created_key("0123456789abcdef0123456789abcdef") == "0123456789abcdef"
    assert len(seen_key(5)) == 16


def test_created_key_of_a_series_id_holds_64_random_bits() -> None:
    """The docstring's collision figure: a Weakness Series ID is a SHA-256 prefix, so every one of the 16 hex
    characters kept varies (a uuid5 kept a fixed version character)."""
    keys = [NodeZero.created_key(NodeZero.weakness_series_id(f"series/{index}")) for index in range(2000)]
    assert all(len({key[position] for key in keys}) == 16 for position in range(16))
    assert len(set(keys)) == len(keys)
    assert 2.5e-10 < 100_000**2 / 2**65 < 3.5e-10  # "about 3 in 10 billion"


def test_version_1_last_run_migrates_to_a_fresh_series_fetch(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    v1_last_run = {"last_fetch_date": "2026-11-09T10:00:00", "last_ids": ["3e000000-0001-4000-8000-000000000001"]}
    incidents, last_run = fetch(client, v1_last_run)
    assert mirror_ids(incidents) == [row["finding_series_uuid"] for row in SERIES_ROWS]
    assert fake.page_inputs()[0]["filter_by_inputs"][0] == {"field_name": "last_seen_date", "greater_than_or_equal": "2026-11-02"}
    assert last_run["version"] == 2


# ----- fetch-incidents -----


def test_fetch_creates_one_incident_per_series(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    fake.weaknesses.update(copy.deepcopy(WEAKNESS_DETAILS))
    incidents, last_run = fetch(client, None)
    assert mirror_ids(incidents) == [S1_PATH, S2_PATH, S3["finding_series_uuid"]]
    assert [raw(incident)["weakness_series_id"] for incident in incidents] == [S1_SERIES_ID, S2_SERIES_ID, S3_SERIES_ID]
    first = incidents[0]
    assert first["name"] == "Apache Log4j2 Remote Code Execution (CVE-2021-44228) - dc01"
    assert [incident["name"] for incident in incidents[1:]] == [
        "Default Credentials on Web Application (H3-2026-0040) - app.example.com",
        "Netlogon Elevation of Privilege (CVE-2020-1472) - 2001:db8::100f",
    ]
    assert [raw(incident)["cve_id"] for incident in incidents] == ["CVE-2021-44228", None, "CVE-2020-1472"]
    assert first["occurred"] == "2026-10-01T08:15:30.123Z"
    assert raw(first) == {
        **EXPECTED_S1_RECORD,
        "incident_type": "NodeZero Weakness",
        "mirror_direction": "In",
        "mirror_instance": INSTANCE,
    }
    assert raw(incidents[2])["portal_url"] is None  # its weakness is missing from the join
    assert last_run == {
        "version": 2,
        "cursor_date": "2026-11-05",
        "page": 1,
        "created": ["2720ffc682ba8108", "9113c1e30d2f9e06", "ec1567267ef50e14"],  # each Weakness Series ID's first 16
        "gate": {"marker": FIRST_DEFAULT_MARKER, "severities": DEFAULT_SEVERITIES, "read_at": "2026-11-10T12:00:00.000Z"},
    }
    assert fake.page_inputs() == [
        {
            "page_num": 1,
            "page_size": 100,
            "filter_by_inputs": [
                {"field_name": "last_seen_date", "greater_than_or_equal": "2026-11-02"},
                {"field_name": "severity", "values": ["CRITICAL", "HIGH"]},
                {"field_name": "status", "values": ["OPEN", "REGRESSED"]},
            ],
            "sort_inputs": [{"order_by": "last_seen_date", "sort_order": "ASC"}, {"order_by": "uuid", "sort_order": "ASC"}],
        }
    ]
    details_calls = fake.graphql_calls("CortexXsoarWeaknessDetails")
    assert len(details_calls) == 1
    assert details_calls[0]["variables"] == {f"u{index}": row["last_weakness_uuid"] for index, row in enumerate(SERIES_ROWS)}


def test_rerun_creates_no_duplicates(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    incidents, last_run = fetch(client, None)
    assert len(incidents) == 3
    again, next_run = fetch(client, last_run)
    assert again == []
    assert without_gate(next_run) == without_gate(last_run)
    assert fake.graphql_calls("CortexXsoarWeaknessDetails")[1:] == []  # nothing new, nothing joined


def test_series_reappearing_weeks_later_gets_no_second_incident(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1, "2026-11-05")])
    incidents, last_run = fetch(client, None)
    assert mirror_ids(incidents) == [finding_path(1)]
    for day, index in (("2026-11-12", 2), ("2026-11-19", 3), ("2026-11-26", 4)):
        fake.add_series([make_series(index, day)])
        incidents, last_run = fetch(client, last_run)
        assert mirror_ids(incidents) == [finding_path(index)]
    assert last_run["cursor_date"] == "2026-11-26"
    # Mitigated, then found again a month after its incident was created: same key, new weakness, REGRESSED.
    fake.series[0].update(
        last_seen_date="2026-12-08", last_seen_at="2026-12-08T09:00:00Z", status="REGRESSED", last_weakness_uuid=weakness_id(99)
    )
    fake.add_series([make_series(5, "2026-12-08")])
    incidents, last_run = fetch(client, last_run)
    assert mirror_ids(incidents) == [finding_path(5)]
    assert last_run["cursor_date"] == "2026-12-08"


def test_series_rising_into_the_selected_severities_gets_an_incident(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1, "2026-11-05", severity="MEDIUM"), make_series(2, "2026-11-05", severity="HIGH")])
    incidents, last_run = fetch(client, None)
    assert mirror_ids(incidents) == [finding_path(2)]
    assert seen_key(1) not in last_run["created"]
    fake.series[0].update(severity="HIGH", last_seen_date="2026-11-12", last_seen_at="2026-11-12T08:00:00Z")
    incidents, last_run = fetch(client, last_run)
    assert mirror_ids(incidents) == [finding_path(1)]


def test_widened_selection_creates_incidents_for_series_in_the_window(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1, "2026-11-05", severity="MEDIUM"), make_series(2, "2026-11-05")])
    _, last_run = fetch(client, None)
    incidents, _ = fetch(client, last_run, severities=["CRITICAL", "HIGH", "MEDIUM"])
    assert mirror_ids(incidents) == [finding_path(1)]


def test_closed_statuses_create_no_incident(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series(
        [make_series(1, status="MITIGATED"), make_series(2, status="NO_LONGER_FOUND"), make_series(3, status="REGRESSED")]
    )
    incidents, _ = fetch(client, None)
    assert mirror_ids(incidents) == [finding_path(3)]


def test_row_without_finding_series_uuid_is_skipped_and_logged_as_an_error(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]
) -> None:
    """The API declares finding_series_uuid non-null. A row without one has no Weakness Series ID and no mirror ID, so
    it gets no incident, and the run logs an error. Its key isn't stored, so a later read that has the path takes it."""
    fake.add_series(
        [
            make_series(1, "2026-11-05", finding_series_uuid=None),
            make_series(2, "2026-11-05"),
            make_series(3, "2026-11-05", finding_series_uuid=""),
        ]
    )
    incidents, last_run = fetch(client, None)
    assert mirror_ids(incidents) == [finding_path(2)]
    assert last_run["created"] == [seen_key(2)]
    assert [message for level, message in logs if level == "error"] == [
        "Skipped 2 series that came back without a finding_series_uuid, so they have no ID."
    ]
    fake.series[0]["finding_series_uuid"] = finding_path(1)
    incidents, last_run = fetch(client, last_run)
    assert mirror_ids(incidents) == [finding_path(1)]
    assert [message for level, message in logs if level == "error"][1:] == [  # series 3 is still without one
        "Skipped 1 series that came back without a finding_series_uuid, so they have no ID."
    ]


def test_rows_with_finding_series_uuid_log_no_skip(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]
) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    fetch(client, None)
    assert not [message for _, message in logs if "Skipped" in message]


def test_row_without_finding_series_uuid_boundary_is_the_lookback(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    """A row without the path is re-read only while its last-seen date is inside the window (cursor minus LOOKBACK).
    If the cursor moves on first, it waits until NodeZero finds it again."""
    fake.add_series([make_series(1, "2026-11-05", finding_series_uuid=None), make_series(2, "2026-11-05")])
    _, last_run = fetch(client, None)
    fake.add_series([make_series(3, "2026-11-06")])
    _, last_run = fetch(client, last_run)  # cursor 2026-11-06, window from 2026-11-05: series 1 is still inside
    fake.add_series([make_series(4, "2026-11-07")])
    _, last_run = fetch(client, last_run)  # cursor 2026-11-07, window from 2026-11-06
    fake.series[0]["finding_series_uuid"] = finding_path(1)
    incidents, last_run = fetch(client, last_run)
    assert incidents == []  # last seen 2026-11-05, outside the window
    fake.series[0].update(last_seen_date="2026-11-20")  # found again
    incidents, _ = fetch(client, last_run)
    assert mirror_ids(incidents) == [finding_path(1)]


def test_row_without_finding_series_uuid_inside_lookback_is_picked_up(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1, "2026-11-05", finding_series_uuid=None), make_series(2, "2026-11-05")])
    _, last_run = fetch(client, None)
    fake.add_series([make_series(3, "2026-11-06")])
    _, last_run = fetch(client, last_run)  # cursor 2026-11-06, window from 2026-11-05
    fake.series[0]["finding_series_uuid"] = finding_path(1)
    incidents, _ = fetch(client, last_run)
    assert mirror_ids(incidents) == [finding_path(1)]


def spread_series(count: int, start: date = date(2026, 11, 3), per_day: int = 60) -> list[dict[str, Any]]:
    return [make_series(index, (start + timedelta(days=index // per_day)).isoformat()) for index in range(count)]


@pytest.mark.parametrize("max_fetch", [1, 7, 30, 99, 100, 101, 125, 249, 250, 1000])
def test_max_fetch_resume_loses_and_duplicates_nothing(fake: FakeNodeZero, client: NodeZero.Client, max_fetch: int) -> None:
    count = 250
    fake.add_series(spread_series(count))
    needed = math.ceil(count / max_fetch)
    incidents_per_run, last_runs = fetch_runs(client, None, runs=needed + 1, max_fetch=max_fetch)
    created = [key for incidents in incidents_per_run for key in mirror_ids(incidents)]
    assert created == [finding_path(index) for index in range(count)]  # all of them, once, in last-seen order
    for run, (incidents, last_run) in enumerate(zip(incidents_per_run[: needed - 1], last_runs[: needed - 1]), start=1):
        assert len(incidents) == max_fetch
        assert last_run["cursor_date"] == "2026-11-03"  # a stopped run never moves the cursor
        assert last_run["page"] == run * max_fetch // 100 + 1  # the page of the first series not yet taken
    finished = last_runs[needed - 1]  # the run that took the last series also finished the window
    assert finished["page"] == 1
    assert finished["cursor_date"] == "2026-11-07"
    assert len(finished["created"]) == count
    assert incidents_per_run[needed] == []  # one more run: nothing new, nothing repeated
    assert without_gate(last_runs[needed]) == without_gate(finished)


def test_max_fetch_stop_saves_its_page_and_resumes_one_page_before(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series(spread_series(250))
    incidents, last_run = fetch(client, None, max_fetch=130)
    assert len(incidents) == 130
    assert last_run["page"] == 2  # rows 130-199 of page 2 were not taken
    assert last_run["cursor_date"] == "2026-11-03"
    incidents, last_run = fetch(client, last_run, max_fetch=130)
    assert mirror_ids(incidents) == [finding_path(index) for index in range(130, 250)]
    assert [page["page_num"] for page in fake.page_inputs()] == [1, 2, 1, 2, 3]  # page 1 re-read, nothing repeated
    assert last_run["page"] == 1


def test_max_fetch_reached_on_the_last_row_of_a_full_page(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series(spread_series(150))
    incidents, last_run = fetch(client, None, max_fetch=100)
    assert len(incidents) == 100
    assert last_run["page"] == 2
    assert [page["page_num"] for page in fake.page_inputs()] == [1, 2]
    incidents, last_run = fetch(client, last_run, max_fetch=100)
    assert mirror_ids(incidents) == [finding_path(index) for index in range(100, 150)]
    assert [page["page_num"] for page in fake.page_inputs()] == [1, 2, 1, 2]
    assert last_run["page"] == 1


@pytest.mark.parametrize("change", ["re-detected", "mitigated"])
def test_rows_shifted_back_between_runs_are_not_lost(fake: FakeNodeZero, client: NodeZero.Client, change: str) -> None:
    """Between two runs of one window, a series on page 1 is re-detected (it moves to the end of the sort) or is
    mitigated (it leaves the filter). Every row after it moves back one place, so series 100, the first one the stopped
    run didn't take, moves from page 2 onto page 1. Resuming at the saved page would step past it, and once the window
    finished, its last-seen date would be behind the cursor's lookback."""
    fake.add_series(spread_series(250))
    incidents, last_run = fetch(client, None, max_fetch=100)
    assert mirror_ids(incidents) == [finding_path(index) for index in range(100)]
    assert last_run["page"] == 2
    if change == "re-detected":
        fake.series[0].update(last_seen_date="2026-11-20", last_seen_at="2026-11-20T08:00:00Z", status="REGRESSED")
    else:
        fake.series[5]["status"] = "MITIGATED"
    incidents, last_run = fetch(client, last_run, max_fetch=1000)
    assert mirror_ids(incidents) == [finding_path(index) for index in range(100, 250)]
    assert last_run["page"] == 1
    assert last_run["cursor_date"] == ("2026-11-20" if change == "re-detected" else "2026-11-07")
    assert fetch(client, last_run, max_fetch=1000)[0] == []  # nothing left, nothing repeated
    assert len(last_run["created"]) == 250


def test_window_of_exactly_full_pages_ends_on_an_empty_page(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series(spread_series(200))
    incidents, last_run = fetch(client, None, max_fetch=1000)
    assert len(incidents) == 200
    assert [page["page_num"] for page in fake.page_inputs()] == [1, 2, 3]
    assert last_run["page"] == 1
    assert last_run["cursor_date"] == "2026-11-06"


def test_page_budget_resume(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    """A run reads at most MAX_PAGES_PER_FETCH pages and saves the next page; the next run starts one page before it."""
    count = 50 * 100 + 40
    rows = spread_series(count, per_day=1000)
    fake.add_series(rows, with_weaknesses=False)
    already = sorted(key_of(row) for row in rows[:5000])
    last_run = {"version": 2, "cursor_date": "2026-11-03", "page": 1, "created": already}
    incidents, last_run = fetch(client, last_run, max_fetch=1000)
    assert incidents == []
    assert len(fake.page_inputs()) == 50
    assert last_run["page"] == 51
    assert last_run["cursor_date"] == "2026-11-03"
    incidents, last_run = fetch(client, last_run, max_fetch=1000)
    assert mirror_ids(incidents) == [finding_path(index) for index in range(5000, count)]
    assert [page["page_num"] for page in fake.page_inputs()[50:]] == [50, 51]
    assert last_run["page"] == 1
    assert last_run["cursor_date"] == "2026-11-08"


def test_page_budget_with_new_series_on_every_page(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    count = 50 * 100 + 1
    rows = spread_series(count, per_day=1000)
    fake.add_series(rows, with_weaknesses=False)
    already = sorted(key_of(row) for index, row in enumerate(rows) if index % 100 != 0)
    incidents, last_run = fetch(
        client, {"version": 2, "cursor_date": "2026-11-03", "page": 1, "created": already}, max_fetch=1000
    )
    assert mirror_ids(incidents) == [finding_path(index) for index in range(0, 5000, 100)]
    assert last_run["page"] == 51
    incidents, last_run = fetch(client, last_run, max_fetch=1000)
    assert mirror_ids(incidents) == [finding_path(5000)]
    assert last_run["page"] == 1


def test_cursor_moves_to_the_latest_date_of_a_finished_window(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1, "2026-11-04"), make_series(2, "2026-11-08"), make_series(3, "2026-11-06")])
    _, last_run = fetch(client, None)
    assert last_run["cursor_date"] == "2026-11-08"
    assert last_run["page"] == 1


def test_cursor_never_moves_back(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1, "2026-11-08")])
    incidents, last_run = fetch(client, {"version": 2, "cursor_date": "2026-11-09", "page": 1, "created": []})
    assert mirror_ids(incidents) == [finding_path(1)]  # inside the lookback
    assert last_run["cursor_date"] == "2026-11-09"


def test_empty_window_keeps_the_cursor(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    incidents, last_run = fetch(client, {"version": 2, "cursor_date": "2026-11-09", "page": 1, "created": ["abc"]})
    assert incidents == []
    assert last_run == {
        "version": 2,
        "cursor_date": "2026-11-09",
        "page": 1,
        "created": ["abc"],
        "gate": {"marker": FIRST_DEFAULT_MARKER, "severities": DEFAULT_SEVERITIES, "read_at": "2026-11-10T12:00:00.000Z"},
    }


def test_unreadable_last_seen_dates_do_not_move_the_cursor(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1, "2026-11-05")])
    fake.queue(
        "CortexXsoarWeaknessSeriesPage",
        200,
        {
            "data": {
                "weakness_series_page": {"weakness_series": [make_series(2, "2026-13-40"), make_series(3, last_seen_date=None)]}
            }
        },
    )
    incidents, last_run = fetch(client, None)
    assert mirror_ids(incidents) == [finding_path(2), finding_path(3)]
    assert last_run["cursor_date"] == "2026-11-03"


def test_lookback_rereads_one_day_behind_the_cursor(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1, "2026-11-07"), make_series(2, "2026-11-08"), make_series(3, "2026-11-09")])
    incidents, _ = fetch(client, {"version": 2, "cursor_date": "2026-11-09", "page": 1, "created": []})
    assert mirror_ids(incidents) == [finding_path(2), finding_path(3)]
    assert fake.page_inputs()[0]["filter_by_inputs"][0]["greater_than_or_equal"] == "2026-11-08"


def test_late_landing_series_inside_the_lookback_is_fetched(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1, "2026-11-06")])
    _, last_run = fetch(client, None)
    assert last_run["cursor_date"] == "2026-11-06"
    fake.add_series([make_series(2, "2026-11-05")])  # visible only after the run that moved the cursor
    incidents, _ = fetch(client, last_run)
    assert mirror_ids(incidents) == [finding_path(2)]


def test_created_keys_are_all_time_and_short(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1, "2026-11-05")])
    old_keys = ["0000000000000001", "ffffffffffffffff"]
    _, last_run = fetch(client, {"version": 2, "cursor_date": "2026-11-05", "page": 1, "created": old_keys})
    assert last_run["created"] == sorted([*old_keys, seen_key(1)])
    assert all(len(key) == 16 for key in last_run["created"])


def test_created_key_prefix_is_what_dedups(fake: FakeNodeZero, client: NodeZero.Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """Two Weakness Series IDs sharing their first 16 hex characters count as one series (the documented collision
    bound). No two real paths are known to collide, so the IDs are forced to share a prefix."""
    real_id = NodeZero.weakness_series_id
    monkeypatch.setattr(NodeZero, "weakness_series_id", lambda path: "0123456789abcdef" + real_id(path)[16:])
    fake.add_series([make_series(1), make_series(2)])
    incidents, last_run = fetch(client, None)
    assert mirror_ids(incidents) == [finding_path(1)]
    assert last_run["created"] == ["0123456789abcdef"]


def test_stored_key_is_the_series_id_prefix_not_the_path(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    """A lastRun key is the first 16 characters of the Weakness Series ID. The path's or the series uuid's first 16
    characters don't count as the series."""
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    created = ["ec1567267ef50e14", S2_PATH[:16], S3["uuid"][:16]]
    incidents, last_run = fetch(client, {"version": 2, "cursor_date": "2026-11-03", "page": 1, "created": created})
    assert mirror_ids(incidents) == [S2_PATH, S3["finding_series_uuid"]]
    assert last_run["created"] == sorted([*created, "9113c1e30d2f9e06", "2720ffc682ba8108"])


def test_mirror_direction_none(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1)])
    incidents, _ = fetch(client, None, mirror=None)
    assert raw(incidents[0])["mirror_direction"] is None
    assert raw(incidents[0])["mirror_instance"] is None


# ----- the weakness join -----


def test_weakness_aliases_own_the_query_variables_and_result_keys() -> None:
    aliases = NodeZero.weakness_aliases(["a", "b", "c"])
    assert aliases == [("w0", "u0", "a"), ("w1", "u1", "b"), ("w2", "u2", "c")]
    query = NodeZero.build_weaknesses_query(aliases)
    assert query.startswith("query CortexXsoarWeaknessDetails($u0: String!, $u1: String!, $u2: String!) {")
    assert re.findall(r"(w\d+): weakness\(uuid: \$(u\d+)\)", query) == [("w0", "u0"), ("w1", "u1"), ("w2", "u2")]
    assert query.count("portal_url") == 3


def test_failed_join_batch_degrades_only_its_own_series(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]
) -> None:
    fake.add_series([make_series(index) for index in range(60)])
    fake.failing_weaknesses.add(weakness_id(30))  # in the second batch, series 25 to 49
    incidents, last_run = fetch(client, None, max_fetch=1000)
    assert mirror_ids(incidents) == [finding_path(index) for index in range(60)]
    for index, incident in enumerate(incidents):
        detail = raw(incident)
        assert (detail["portal_url"] is None) is (25 <= index < 50), index
        assert detail["target_ipv4_addresses"] == ["192.0.2.8"]  # the series ip still fills the address fields
    assert last_run == {
        "version": 2,
        "cursor_date": "2026-11-05",
        "page": 1,
        "created": sorted(seen_key(index) for index in range(60)),
        "gate": {"marker": FIRST_DEFAULT_MARKER, "severities": DEFAULT_SEVERITIES, "read_at": "2026-11-10T12:00:00.000Z"},
    }
    errors = [message for level, message in logs if level == "error"]
    assert len(errors) == 1
    series = ", ".join(series_id(index) for index in range(25, 50))  # the Weakness Series IDs, not the paths
    weaknesses = ", ".join(weakness_id(index) for index in range(25, 50))
    assert errors[0] == (
        f"NodeZero weakness detail lookup failed after a retry for series {series} (weaknesses {weaknesses}); continuing"
        " without it. Mirroring fills the detail in when NodeZero next finds the weakness. NodeZero API request failed"
        f" with HTTP 500 (Internal Server Error): Weakness lookup timed out. Request ID: {client.run_id}-6."
    )
    calls = fake.graphql_calls("CortexXsoarWeaknessDetails")
    assert len(calls) == 4  # the second batch twice (one retry), and the third batch is still read
    assert calls[1]["variables"] == calls[2]["variables"]
    assert fetch(client, last_run, max_fetch=1000)[0] == []  # the fetch moved on: nothing repeated


def test_failed_join_of_the_only_batch_still_creates_the_incidents(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]
) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    fake.weaknesses.update(copy.deepcopy(WEAKNESS_DETAILS))
    fake.failing_weaknesses.add(S1["last_weakness_uuid"])
    incidents, last_run = fetch(client, None)
    assert [raw(incident) for incident in incidents] == [
        {**NodeZero.build_series_record(row, None), **NodeZero.incident_extras("In")} for row in SERIES_ROWS
    ]
    assert last_run["cursor_date"] == "2026-11-05"
    assert [level for level, _ in logs].count("error") == 1


def test_join_batch_that_fails_once_is_retried(fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]) -> None:
    fake.add_series([make_series(index) for index in range(60)])
    fake.failing_once.add(weakness_id(30))  # the second batch fails once, then succeeds
    incidents, _ = fetch(client, None, max_fetch=1000)
    assert all(raw(incident)["portal_url"] for incident in incidents)  # every series has its detail
    calls = fake.graphql_calls("CortexXsoarWeaknessDetails")
    assert len(calls) == 4
    assert calls[1]["variables"] == calls[2]["variables"]  # the retry repeats the failed batch, at once
    assert [level for level, _ in logs].count("error") == 0
    retries = [message for level, message in logs if level == "debug" and "retrying once" in message]
    assert retries == [
        "NodeZero weakness detail lookup failed for 25 weaknesses; retrying once. NodeZero API request failed with HTTP"
        f" 500 (Internal Server Error): Weakness lookup timed out. Request ID: {client.run_id}-5."
    ]


def test_remote_detail_lookup_that_fails_once_is_retried(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]
) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    fake.weaknesses.update(copy.deepcopy(WEAKNESS_DETAILS))
    fake.failing_once.add(S1["last_weakness_uuid"])
    response = NodeZero.get_remote_data_command(client, {"id": S1_PATH, "lastUpdate": "0"}, "In")
    assert response.mirrored_object == {**EXPECTED_S1_RECORD, **NodeZero.incident_extras("In")}
    assert len(fake.graphql_calls("CortexXsoarWeaknessDetails")) == 2
    assert [level for level, _ in logs].count("error") == 0


def test_join_in_batches_of_25_with_a_missing_row(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    rows = [make_series(index) for index in range(60)]
    rows[10]["last_weakness_uuid"] = None  # no weakness to look up
    rows[11]["last_weakness_uuid"] = weakness_id(12)  # shares its weakness with series 12
    fake.add_series(rows)
    del fake.weaknesses[weakness_id(30)]  # the API returns null for this one
    incidents, _ = fetch(client, None, max_fetch=1000)
    batches = [call["variables"] for call in fake.graphql_calls("CortexXsoarWeaknessDetails")]
    assert [len(batch) for batch in batches] == [25, 25, 8]
    requested = [value for batch in batches for value in batch.values()]
    assert requested == [weakness_id(index) for index in range(60) if index not in (10, 11)]
    for index, incident in enumerate(incidents):
        portal_url = raw(incident)["portal_url"]
        if index == 10 or index == 30:
            assert portal_url is None, index
        elif index == 11:
            assert portal_url == f"https://portal.example.com/weaknesses/{weakness_id(12)}"
        else:
            assert portal_url == f"https://portal.example.com/weaknesses/{weakness_id(index)}", index
    assert len(incidents) == 60


@pytest.mark.parametrize("count, batches", [(0, []), (1, [1]), (25, [25]), (26, [25, 1]), (50, [25, 25]), (51, [25, 25, 1])])
def test_join_batch_boundaries(fake: FakeNodeZero, client: NodeZero.Client, count: int, batches: list[int]) -> None:
    fake.add_series([make_series(index) for index in range(count)])
    details = client.get_weaknesses({weakness_id(index): [series_id(index)] for index in range(count)})
    assert [len(call["variables"]) for call in fake.graphql_calls("CortexXsoarWeaknessDetails")] == batches
    assert list(details) == [weakness_id(index) for index in range(count)]


# ----- fetch simulation (invariants) -----


def test_fetch_simulation_no_loss_no_duplicates_bounded_runs() -> None:
    """Random windows, limits, prior keys and keyless rows, on data that doesn't change between runs."""
    rng = random.Random(6615)
    for scenario in range(300):
        count = rng.randint(0, 700)
        rows = []
        for index in range(count):
            day = date(2026, 11, 3) + timedelta(days=rng.randint(0, 6))
            row = make_series(
                index,
                day.isoformat(),
                severity=rng.choice(NodeZero.SEVERITIES),
                status=rng.choice(["OPEN", "REGRESSED", "MITIGATED"]),
            )
            if rng.random() < 0.03:
                row["finding_series_uuid"] = None
            rows.append(row)
        max_fetch = rng.choice([1, 3, 50, 99, 100, 101, 200, 1000])
        severities = rng.sample(NodeZero.SEVERITIES, rng.randint(1, 5))
        prior = {key_of(row) for row in rows if row["finding_series_uuid"] and rng.random() < 0.2}
        expected = [
            row["finding_series_uuid"]
            for row in sorted(rows, key=lambda row: (row["last_seen_date"], row["uuid"]))
            if row["finding_series_uuid"]
            and row["severity"] in severities
            and row["status"] in NodeZero.INCIDENT_STATUSES
            and key_of(row) not in prior
        ]
        fake_client = FakeSeriesClient(rows)
        last_run: dict[str, Any] = {"version": 2, "cursor_date": "2026-11-03", "page": 1, "created": sorted(prior)}
        created: list[str] = []
        # Bounded time: max_fetch new series per run, plus one run per MAX_PAGES_PER_FETCH pages of the window.
        bound = math.ceil(len(expected) / max_fetch) + math.ceil(count / (100 * NodeZero.MAX_PAGES_PER_FETCH))
        for _ in range(bound):
            incidents, last_run = NodeZero.fetch_incidents(
                fake_client, NodeZero.load_last_run(last_run, FIRST_FETCH), severities, max_fetch, "In"
            )
            assert len(incidents) <= max_fetch
            created.extend(mirror_ids(incidents))
        assert created == expected, scenario  # no loss, no duplicates, last-seen order, within the bound
        for _ in range(2):  # further runs add nothing
            incidents, last_run = NodeZero.fetch_incidents(
                fake_client, NodeZero.load_last_run(last_run, FIRST_FETCH), severities, max_fetch, "In"
            )
            assert incidents == [], scenario
        assert last_run["page"] == 1, scenario
        assert fake_client.errors == []


# ----- mirroring -----


@pytest.mark.parametrize(
    "last_update",
    ["2026-11-10T11:00:00Z", "2026-11-10T13:00:00+02:00", "2026-11-10T11:00:00"],  # a time without a zone is UTC
)
def test_fallback_get_modified_remote_data_reports_only_series_seen_after_last_update(
    fake: FakeNodeZero, client: NodeZero.Client, last_update: str
) -> None:
    fake.add_series(
        [
            make_series(1, "2026-11-08", last_seen_at="2026-11-10T12:00:00Z"),  # outside the date filter
            make_series(2, "2026-11-09", severity="LOW", status="MITIGATED", last_seen_at="2026-11-10T11:00:00.001Z"),
            make_series(3, "2026-11-10", last_seen_at="2026-11-10T11:00:00Z"),  # the same instant as lastUpdate
            make_series(4, "2026-11-10", last_seen_at="2026-11-10T10:59:59Z"),
            make_series(5, "2026-11-10", last_seen_at=None),  # unreadable: reported, so no update is missed
            make_series(6, "2026-11-10", finding_series_uuid=None),
            make_series(7, "2026-11-10", last_seen_at="2026-11-10T13:00:00+02:00"),  # 11:00 UTC, the same instant
            make_series(8, "2026-11-10", last_seen_at="2026-11-10T13:00:01+02:00"),
        ]
    )
    response = NodeZero.get_modified_remote_data_command(client, {"lastUpdate": last_update})
    assert isinstance(response, GetModifiedRemoteDataResponse)
    assert response.modified_incident_ids == [finding_path(2), finding_path(5), finding_path(8)]
    assert fake.page_inputs("CortexXsoarWeaknessSeriesScan") == [
        {
            "page_num": 1,
            "page_size": 100,
            "filter_by_inputs": [{"field_name": "last_seen_date", "greater_than_or_equal": "2026-11-09"}],
            "sort_inputs": [{"order_by": "last_seen_date", "sort_order": "ASC"}, {"order_by": "uuid", "sort_order": "ASC"}],
        }
    ]


def test_fallback_get_modified_remote_data_date_filter_uses_the_utc_date(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    NodeZero.get_modified_remote_data_command(client, {"lastUpdate": "2026-11-10T01:00:00+03:00"})  # 2026-11-09 22:00 UTC
    assert fake.page_inputs("CortexXsoarWeaknessSeriesScan")[0]["filter_by_inputs"][0]["greater_than_or_equal"] == "2026-11-08"


@pytest.mark.parametrize("last_update", [None, ""])
def test_fallback_get_modified_remote_data_requires_last_update(client: NodeZero.Client, last_update: str | None) -> None:
    with pytest.raises(ValueError, match="lastUpdate"):
        NodeZero.get_modified_remote_data_command(client, {"lastUpdate": last_update})


def test_fallback_get_modified_remote_data_pages(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]
) -> None:
    fake.add_series([make_series(index, "2026-11-09") for index in range(250)], with_weaknesses=False)
    response = NodeZero.get_modified_remote_data_command(client, {"lastUpdate": "2026-11-09T00:00:00Z"})
    assert response.modified_incident_ids == [finding_path(index) for index in range(250)]
    assert [page["page_num"] for page in fake.page_inputs("CortexXsoarWeaknessSeriesScan")] == [1, 2, 3]
    assert [level for level, _ in logs].count("error") == 0


@pytest.mark.parametrize("count, capped", [(4999, False), (5000, True), (5001, True)])
def test_fallback_get_modified_remote_data_page_cap_is_logged(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]], count: int, capped: bool
) -> None:
    """At most MAX_MODIFIED_PAGES pages per call. Fifty full pages can't tell whether more follow, so they count as
    capped too."""
    fake.add_series([make_series(index, "2026-11-09") for index in range(count)], with_weaknesses=False)
    response = NodeZero.get_modified_remote_data_command(client, {"lastUpdate": "2026-11-09T00:00:00Z"})
    assert len(fake.page_inputs("CortexXsoarWeaknessSeriesScan")) == 50
    assert response.modified_incident_ids == [finding_path(index) for index in range(min(count, 5000))]
    message = (
        "get-modified-remote-data stopped at its 50-page limit after reading 50 pages in 0.0 seconds of series last seen"
        " since 2026-11-08; page 51 was not read."
    )
    assert (("error", message) in logs) is capped


def test_fallback_get_modified_remote_data_deduplicates(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    rows = [
        {"finding_series_uuid": S2_PATH},
        {"finding_series_uuid": S2_PATH, "last_seen_at": "2026-11-10T00:00:00Z"},
        {"finding_series_uuid": ""},
        {"last_seen_at": "2026-11-10T00:00:00Z"},
    ]
    fake.queue("CortexXsoarWeaknessSeriesScan", 200, {"data": {"weakness_series_page": {"weakness_series": rows}}})
    response = NodeZero.get_modified_remote_data_command(client, {"lastUpdate": "2026-11-09T00:00:00Z"})
    assert response.modified_incident_ids == [S2_PATH]  # the path itself: the mirror ID


@pytest.mark.parametrize("mirror_direction", ["In", None])
def test_get_remote_data_returns_the_fetch_raw_json(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_direction: str | None
) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    fake.weaknesses.update(copy.deepcopy(WEAKNESS_DETAILS))
    args = {"id": S1["finding_series_uuid"], "lastUpdate": "2026-11-01T00:00:00Z"}
    response = NodeZero.get_remote_data_command(client, args, mirror_direction)
    assert isinstance(response, GetRemoteDataResponse)
    assert response.mirrored_object == {**EXPECTED_S1_RECORD, **NodeZero.incident_extras(mirror_direction)}
    assert response.entries == []  # OPEN never reopens
    page_input = fake.page_inputs()[0]
    assert page_input["filter_by_inputs"] == [{"field_name": "finding_series_uuid", "values": [S1_PATH]}]
    assert page_input["page_size"] == 1
    assert fake.graphql_calls("CortexXsoarWeaknessDetails")[0]["variables"] == {"u0": S1["last_weakness_uuid"]}
    fetched, _ = fetch(client, None, mirror=mirror_direction)
    assert raw(fetched[0]) == response.mirrored_object


def test_get_remote_data_request_filters_on_the_finding_series_uuid(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    """The mirror ID is the path, spaces and all. get-remote-data asks for the one series with that path, and the
    mirrored object carries the path, its hash and the series uuid."""
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    response = NodeZero.get_remote_data_command(client, {"id": S2_PATH, "lastUpdate": "0"}, "In")
    calls = fake.graphql_calls("CortexXsoarWeaknessSeriesPage")
    assert [call["variables"] for call in calls] == [
        {
            "page_input": {
                "page_num": 1,
                "page_size": 1,
                "filter_by_inputs": [{"field_name": "finding_series_uuid", "values": [S2_PATH]}],
                "sort_inputs": [{"order_by": "last_seen_date", "sort_order": "ASC"}, {"order_by": "uuid", "sort_order": "ASC"}],
            }
        }
    ]
    assert S2_PATH.endswith("/FindingEvidenceEdgeTab/H3-2026-0040 Default Credentials")
    mirrored = response.mirrored_object
    assert mirrored["finding_series_uuid"] == S2_PATH
    assert mirrored["weakness_series_id"] == S2_SERIES_ID
    assert mirrored["weakness_series_uuid"] == "5e1e5000-0002-4000-8000-000000000002"
    assert mirrored["status"] == "REGRESSED"  # the series found, not the not-found object


def test_get_remote_data_filters_on_the_mirror_id_untrimmed(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    """The fetch hashes finding_series_uuid untrimmed and stores it as the mirror ID, so get-remote-data must look it up
    unchanged. Trimming it would ask for a different path, and the incident would stop updating."""
    padded = f"{S2_PATH} "
    rows = copy.deepcopy(SERIES_ROWS)
    rows[1]["finding_series_uuid"] = padded
    fake.add_series(rows)
    response = NodeZero.get_remote_data_command(client, {"id": padded, "lastUpdate": "0"}, "In")
    [call] = fake.graphql_calls("CortexXsoarWeaknessSeriesPage")
    assert call["variables"]["page_input"]["filter_by_inputs"] == [{"field_name": "finding_series_uuid", "values": [padded]}]
    assert response.mirrored_object["finding_series_uuid"] == padded
    assert response.mirrored_object["weakness_series_id"] == "c4d53b511d2a030c089c4ecfce731328"  # not S2_SERIES_ID
    assert response.mirrored_object["status"] == "REGRESSED"  # the series found, not the not-found object


@pytest.mark.parametrize("cause", ["failed", "missing", "no weakness"])
def test_remote_data_without_weakness_detail_leaves_its_keys_out(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]], cause: str
) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    fake.weaknesses.update(copy.deepcopy(WEAKNESS_DETAILS))
    full = NodeZero.get_remote_data_command(client, {"id": S1_PATH, "lastUpdate": "0"}, "In").mirrored_object
    fake.calls.clear()
    if cause == "failed":
        fake.failing_weaknesses.add(S1["last_weakness_uuid"])
    elif cause == "missing":
        del fake.weaknesses[S1["last_weakness_uuid"]]
    else:
        fake.series[0]["last_weakness_uuid"] = None
    response = NodeZero.get_remote_data_command(client, {"id": S1_PATH, "lastUpdate": "0"}, "In")
    record = NodeZero.build_series_record(fake.series[0], None)
    expected = {key: value for key, value in record.items() if key not in NodeZero.WEAKNESS_DETAIL_KEYS}
    assert response.mirrored_object == {**expected, **NodeZero.incident_extras("In")}
    assert set(NodeZero.WEAKNESS_DETAIL_KEYS).isdisjoint(response.mirrored_object)
    # No null over a populated field: every key sent keeps the value it has with the detail, except the address keys,
    # which the series ip still fills.
    for name, value in response.mirrored_object.items():
        if name not in ("target_ipv4_addresses", "target_ipv6_addresses", "source_ip", "last_weakness_uuid"):
            assert value == full[name], name
    assert response.mirrored_object["target_ipv4_addresses"] == ["192.0.2.8"]  # from the series ip
    assert response.mirrored_object["source_ip"] == "192.0.2.8"
    errors = [message for level, message in logs if level == "error"]
    assert len(errors) == (1 if cause == "failed" else 0)
    assert all(f"for series {S1_SERIES_ID} (weaknesses {S1['last_weakness_uuid']})" in error for error in errors)
    assert len(fake.graphql_calls("CortexXsoarWeaknessDetails")) == {"failed": 2, "missing": 1, "no weakness": 0}[cause]


def test_regressed_series_reopens_when_its_detail_lookup_fails(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    fake.failing_weaknesses.add(S2["last_weakness_uuid"])
    response = NodeZero.get_remote_data_command(client, {"id": S2_PATH, "lastUpdate": "2026-11-01T00:00:00Z"}, "In")
    assert response.entries[0]["Contents"] == {"dbotIncidentReopen": True}
    assert response.mirrored_object["status"] == "REGRESSED"


@pytest.mark.parametrize(
    "last_update, reopened",
    [
        ("2026-11-04T23:59:59.998Z", True),  # lastUpdate after last_seen_at, within MIRROR_LAG
        ("2026-11-05T23:59:59.998Z", True),
        ("2026-11-05T23:59:59.999Z", False),  # exactly MIRROR_LAG after last_seen_at
        ("2026-11-06T00:00:00Z", False),
        ("2026-11-06T01:59:59+02:00", True),  # 2026-11-05 23:59:59 UTC
        ("2026-11-05T23:59:59", True),  # a time without a zone is UTC
        ("0", True),  # the YAML default
        ("", True),
    ],
)
def test_regressed_series_reopens_only_after_last_update(
    fake: FakeNodeZero, client: NodeZero.Client, last_update: str, reopened: bool
) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    fake.weaknesses.update(copy.deepcopy(WEAKNESS_DETAILS))
    response = NodeZero.get_remote_data_command(client, {"id": S2_PATH, "lastUpdate": last_update}, "In")
    assert response.mirrored_object["status"] == "REGRESSED"
    if not reopened:
        assert response.entries == []
        return
    assert response.entries == [
        {"Type": EntryType.NOTE, "Contents": {"dbotIncidentReopen": True}, "ContentsFormat": EntryFormat.JSON},
        {
            "Type": EntryType.NOTE,
            "Contents": (
                "NodeZero found this weakness again after it was mitigated (status REGRESSED, last seen"
                " 2026-11-04T23:59:59.999Z)."
            ),
            "ContentsFormat": EntryFormat.MARKDOWN,
        },
    ]


@pytest.mark.parametrize(
    "last_update, reopened",
    [
        (datetime(2026, 11, 6, 1, 59, 59, 998000, tzinfo=timezone(timedelta(hours=2))), True),  # 23:59:59.998 UTC
        (datetime(2026, 11, 6, 1, 59, 59, 999000, tzinfo=timezone(timedelta(hours=2))), False),  # exactly the lag
        (datetime(2026, 11, 5, 23, 59, 59, 998000, tzinfo=UTC), True),
    ],
)
def test_reopen_compares_last_update_in_utc(last_update: datetime, reopened: bool) -> None:
    """reopen_entries takes any aware datetime; arg_to_datetime always gives UTC, so this is only reachable directly."""
    record = {**EXPECTED_S1_RECORD, "status": "REGRESSED", "last_seen_at": "2026-11-04T23:59:59.999Z"}
    assert (NodeZero.reopen_entries(record, last_update) != []) is reopened


@pytest.mark.parametrize("status", ["OPEN", "MITIGATED", "NO_LONGER_FOUND"])
def test_only_regressed_reopens(status: str) -> None:
    record = {**EXPECTED_S1_RECORD, "status": status, "last_seen_at": "2026-11-09T00:00:00.000Z"}
    assert NodeZero.reopen_entries(record, None) == []
    assert NodeZero.reopen_entries({**record, "status": "REGRESSED"}, None) != []
    assert NodeZero.reopen_entries({**record, "status": "REGRESSED", "last_seen_at": None}, None) == []


def test_missing_series_returns_a_non_empty_object(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    gone = finding_path(404)
    response = NodeZero.get_remote_data_command(client, {"id": gone, "lastUpdate": "2026-11-01T00:00:00Z"}, "In")
    expected = {
        "finding_series_uuid": gone,
        "incident_type": "NodeZero Weakness",
        "mirror_direction": "In",
        "mirror_instance": INSTANCE,
    }
    assert response.mirrored_object == expected
    assert response.entries == []
    assert response.extract_for_local() == [expected]
    assert fake.graphql_calls("CortexXsoarWeaknessDetails") == []


# ----- mirroring scan state -----


def test_mirror_first_scan_reports_every_series_in_the_window_once(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any]
) -> None:
    fake.add_series(
        [
            make_series(1, "2026-11-08"),  # before yesterday: outside the window
            make_series(2, "2026-11-09", severity="LOW", status="MITIGATED"),  # every severity and status
            make_series(3, "2026-11-10"),
            make_series(4, "2026-11-10", finding_series_uuid=None),
            make_series(5, "2026-11-10", last_seen_at=None),
        ],
        with_weaknesses=False,
    )
    assert mirror_scan(client) == [finding_path(2), finding_path(3), finding_path(5)]
    assert fake.page_inputs("CortexXsoarWeaknessSeriesScan") == [
        {
            "page_num": 1,
            "page_size": 100,
            "filter_by_inputs": [{"field_name": "last_seen_date", "greater_than_or_equal": "2026-11-09"}],
            "sort_inputs": [{"order_by": "last_seen_date", "sort_order": "ASC"}, {"order_by": "uuid", "sort_order": "ASC"}],
        }
    ]
    assert mirror_run["state"] == {
        "version": 2,
        "scanned_at": "2026-11-10T12:00:00.000Z",
        "pending": None,
        "seen": {
            seen_key(2): "2026-11-09T12:00:00.000Z",
            seen_key(3): "2026-11-10T12:00:00.000Z",
            seen_key(5): None,
        },
        "gate": {"marker": FIRST_DEFAULT_MARKER, "checked_at": None},
    }


def test_mirror_scan_is_throttled_for_15_minutes(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.add_series([make_series(1, "2026-11-10")], with_weaknesses=False)
    assert mirror_scan(client) == [finding_path(1)]
    fake.series[0]["last_seen_at"] = "2026-11-10T12:05:00Z"  # found again
    set_now(monkeypatch, NOW + timedelta(minutes=15) - timedelta(microseconds=1))
    calls = len(fake.calls)
    assert mirror_scan(client) == []
    assert len(fake.calls) == calls  # no API call
    assert mirror_run["saves"] == 1
    set_now(monkeypatch, NOW + timedelta(minutes=15))
    assert mirror_scan(client) == [finding_path(1)]
    assert mirror_run["saves"] == 2
    assert mirror_run["state"]["scanned_at"] == "2026-11-10T12:15:00.000Z"


def test_late_landing_redetection_is_reported(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A re-detection whose row lands after lastUpdate carries an earlier last_seen_at, so lastUpdate alone misses it."""
    fake.add_series([make_series(1, "2026-11-10", last_seen_at="2026-11-10T06:00:00Z"), make_series(2, "2026-11-10")])
    mirror_scan(client)
    set_now(monkeypatch, NOW + timedelta(hours=1))
    # Found again at 09:00 by a pentest whose rows reach the API only now, after the last update at 12:30.
    fake.series[0].update(last_seen_at="2026-11-10T09:00:00Z", status="REGRESSED")
    fake.add_series([make_series(3, "2026-11-10", last_seen_at="2026-11-10T08:00:00Z")])  # a new late series too
    assert mirror_scan(client, last_update="2026-11-10T12:30:00Z") == [finding_path(1), finding_path(3)]
    remote = NodeZero.get_remote_data_command(client, {"id": finding_path(1), "lastUpdate": "2026-11-10T12:30:00Z"}, "In")
    assert remote.entries[0]["Contents"] == {"dbotIncidentReopen": True}  # within MIRROR_LAG of lastUpdate


def test_unchanged_series_are_not_reported_and_old_ones_leave_seen(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.add_series([make_series(1, "2026-11-09"), make_series(2, "2026-11-10")], with_weaknesses=False)
    mirror_scan(client)
    set_now(monkeypatch, NOW + timedelta(days=1))  # the window now starts on 2026-11-10
    assert mirror_scan(client) == []
    assert mirror_run["state"]["seen"] == {seen_key(2): "2026-11-10T12:00:00.000Z"}


@pytest.mark.parametrize("shift", [False, True])
def test_mirror_scan_cap_resumes_without_losing_the_tail(
    fake: FakeNodeZero,
    client: NodeZero.Client,
    mirror_run: dict[str, Any],
    logs: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
    shift: bool,
) -> None:
    fake.add_series([make_series(index, "2026-11-10") for index in range(50 * 100 + 1)], with_weaknesses=False)
    assert mirror_scan(client) == [finding_path(index) for index in range(5000)]
    assert len(fake.page_inputs("CortexXsoarWeaknessSeriesScan")) == 50
    state = mirror_run["state"]
    assert state["pending"] == {"page": 51, "since": "2026-11-09"}
    assert (state["scanned_at"], len(state["seen"])) == (None, 5000)
    assert (
        "error",
        "get-modified-remote-data stopped at its 50-page limit after reading 50 pages in 0.0 seconds of series last seen"
        " since 2026-11-09; page 51 was not read.",
    ) in logs
    if shift:  # series 0 is found again and moves to the end, so series 5000 moves back onto page 50
        fake.series[0].update(last_seen_date="2026-11-10", last_seen_at="2026-11-10T12:30:00Z", uuid="ffffffff")
    expected = [finding_path(5000), finding_path(0)] if shift else [finding_path(5000)]
    assert mirror_scan(client) == expected  # resumed at once: a pending resume isn't throttled
    assert [page["page_num"] for page in fake.page_inputs("CortexXsoarWeaknessSeriesScan")[50:]] == [50, 51]
    state = mirror_run["state"]
    assert (state["pending"], state["scanned_at"]) == (None, "2026-11-10T12:00:00.000Z")
    assert len(state["seen"]) == 5001
    # The next cycle stops at the cap again. Nothing changed, so neither its first call nor its resume reports
    # anything: the saved state keeps the earlier scan's entries for the pages not read yet.
    set_now(monkeypatch, NOW + timedelta(minutes=15))
    assert mirror_scan(client) == []
    assert mirror_run["state"]["pending"] == {"page": 51, "since": "2026-11-09"}
    assert mirror_scan(client) == []
    assert mirror_run["state"]["pending"] is None


def test_mirror_scan_reports_each_series_once(fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any]) -> None:
    rows = [
        {"finding_series_uuid": S2_PATH, "last_seen_at": "2026-11-10T10:00:00Z"},
        {"finding_series_uuid": S2_PATH, "last_seen_at": "2026-11-10T11:00:00Z"},
    ]
    fake.queue("CortexXsoarWeaknessSeriesScan", 200, {"data": {"weakness_series_page": {"weakness_series": rows}}})
    assert mirror_scan(client) == [S2_PATH]
    assert mirror_run["state"]["seen"] == {"9113c1e30d2f9e06": "2026-11-10T11:00:00.000Z"}


def test_scan_read_returns_each_row_once_in_page_order(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    """ScanRead.rows is every row read, once, in page order. A page counted twice would show only here: the scan's
    report and its seen map both deduplicate."""
    fake.add_series([make_series(index, "2026-11-10") for index in range(250)], with_weaknesses=False)
    read = NodeZero.read_scan_pages(client, "2026-11-09", 1, min_pages=1)
    assert [row["finding_series_uuid"] for row in read.rows] == [finding_path(index) for index in range(250)]
    assert (read.pages, read.next_page) == (3, None)


def test_mirror_scan_reports_paths_and_keys_seen_by_the_series_id_prefix(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """get-modified-remote-data reports finding_series_uuid values (the mirror IDs) and remembers each series under
    the first 16 characters of its Weakness Series ID. An entry under that key with the same last_seen_at stops a
    report; an entry under the path's, the full ID's or the series uuid's characters doesn't."""
    set_now(monkeypatch, datetime(2026, 11, 5, 12, 0, tzinfo=UTC))  # the window starts on 2026-11-04: S2 and S3
    fake.add_series(copy.deepcopy(SERIES_ROWS), with_weaknesses=False)
    assert mirror_scan(client) == [S2_PATH, S3["finding_series_uuid"]]
    assert mirror_run["state"]["seen"] == {
        "9113c1e30d2f9e06": "2026-11-04T23:59:59.999Z",
        "2720ffc682ba8108": "2026-11-05T01:02:03.000Z",
    }
    s3_seen = "2026-11-05T01:02:03.000Z"
    wrong_keys = {S3["finding_series_uuid"][:16]: s3_seen, S3_SERIES_ID: s3_seen, S3["uuid"][:16]: s3_seen}
    seen = {"9113c1e30d2f9e06": "2026-11-04T23:59:59.999Z", **wrong_keys}
    mirror_run["state"] = {**NodeZero.empty_mirror_state(), "seen": seen}
    assert mirror_scan(client) == [S3["finding_series_uuid"]]


def test_mirror_scan_keys_series_sharing_an_id_prefix_together(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The documented collision bound, in the mirror state: two IDs sharing their first 16 characters share one
    entry. Both are still reported, by path."""
    real_id = NodeZero.weakness_series_id
    monkeypatch.setattr(NodeZero, "weakness_series_id", lambda path: "0123456789abcdef" + real_id(path)[16:])
    fake.add_series([make_series(1, "2026-11-10"), make_series(2, "2026-11-10")], with_weaknesses=False)
    assert mirror_scan(client) == [finding_path(1), finding_path(2)]
    assert mirror_run["state"]["seen"] == {"0123456789abcdef": "2026-11-10T12:00:00.000Z"}


@pytest.mark.parametrize(
    "scanned_at, pending, recent",
    [
        ("2026-11-10T11:45:00.001Z", None, True),
        ("2026-11-10T11:45:00.000Z", None, False),  # exactly MIRROR_SCAN_INTERVAL ago
        (None, None, False),
        ("2026-11-10T11:59:00.000Z", {"page": 51, "since": "2026-11-09"}, False),  # a pending scan always resumes
    ],
)
def test_scan_is_recent(scanned_at: str | None, pending: dict[str, Any] | None, recent: bool) -> None:
    state = {**NodeZero.empty_mirror_state(), "scanned_at": scanned_at, "pending": pending}
    assert NodeZero.scan_is_recent(state, datetime(2026, 11, 10, 12, 0)) is recent


def test_resumed_scan_keeps_its_window_across_midnight(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    mirror_run["state"] = {"version": 2, "scanned_at": None, "pending": {"page": 3, "since": "2026-11-09"}, "seen": {}}
    set_now(monkeypatch, datetime(2026, 11, 11, 0, 5, tzinfo=UTC))
    mirror_scan(client)
    assert [
        (page["page_num"], page["filter_by_inputs"][0]["greater_than_or_equal"])
        for page in fake.page_inputs("CortexXsoarWeaknessSeriesScan")
    ] == [(2, "2026-11-09")]


def test_resumed_scan_prunes_seen_entries_that_left_the_window(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any]
) -> None:
    old_seen = {
        "00000000000000a1": "2026-11-07T23:59:59.999Z",  # before 2026-11-08: dropped
        "00000000000000a2": "2026-11-08T00:00:00.000Z",  # one day before the window start: kept
        "00000000000000a3": None,  # no time: dropped
    }
    pending = {"page": 2, "since": "2026-11-09"}
    mirror_run["state"] = {"version": 2, "scanned_at": None, "pending": pending, "seen": old_seen}
    fake.add_series([make_series(1, "2026-11-10")], with_weaknesses=False)
    assert mirror_scan(client) == [finding_path(1)]
    assert mirror_run["state"]["seen"] == {
        "00000000000000a2": "2026-11-08T00:00:00.000Z",
        seen_key(1): "2026-11-10T12:00:00.000Z",
    }


EMPTY_STATE = {"version": 2, "scanned_at": None, "pending": None, "seen": {}, "gate": None}


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "x",
        {},
        # the version 1 shape, with resume_page and since
        {"version": 1, "scanned_at": "2026-11-10T11:59:00Z", "resume_page": 51, "since": "2026-11-09", "seen": {"k": "x"}},
        {"version": 3, "scanned_at": "2026-11-10T11:59:00Z", "pending": None, "seen": {"k": "x"}},
    ],
)
def test_unknown_mirror_state_starts_over(raw: Any) -> None:
    assert NodeZero.load_mirror_state(raw) == EMPTY_STATE


def test_mirror_state_is_repaired() -> None:
    state = NodeZero.load_mirror_state(
        {"version": 2, "scanned_at": "soon", "pending": "x", "seen": {"a": "t", "b": None, "c": 5}}
    )
    assert state == {**EMPTY_STATE, "seen": {"a": "t", "b": None}}
    assert NodeZero.load_mirror_state({"version": 2, "scanned_at": 5, "seen": []}) == EMPTY_STATE
    kept = {
        "version": 2,
        "scanned_at": "2026-11-10T11:00:00.000Z",
        "pending": {"page": 7, "since": "2026-11-09"},
        "seen": {},
        "gate": {"marker": SETTLED_MARKER, "checked_at": "2026-11-10T11:15:00.000Z"},
    }
    assert NodeZero.load_mirror_state(copy.deepcopy(kept)) == kept


@pytest.mark.parametrize(
    "raw, expected",
    [
        ({"page": 2, "since": "2026-11-09"}, {"page": 2, "since": "2026-11-09"}),
        ({"page": "7", "since": "2026-11-09"}, None),  # half set: the scan starts over
        ({"page": 1, "since": "2026-11-09"}, None),  # a pending scan has read at least one page
        ({"page": 7}, None),
        ({"page": 7, "since": "11/09/2026"}, None),
        ({"page": 7, "since": 20261109}, None),
        (None, None),
        ([7, "2026-11-09"], None),
    ],
)
def test_load_pending_scan(raw: Any, expected: dict[str, Any] | None) -> None:
    assert NodeZero.load_pending_scan(raw) == expected


def test_each_seen_entry_adds_about_50_bytes() -> None:
    small = {**EMPTY_STATE, "seen": {"0123456789abcdef": "2026-11-10T12:00:00.000Z"}}
    seen = {f"{index:016x}": "2026-11-10T12:00:00.000Z" for index in range(1001)}
    assert len(json.dumps({**EMPTY_STATE, "seen": seen})) - len(json.dumps(small)) == 1000 * 48


def test_scan_logs_one_info_line_and_an_error_above_one_mebibyte(
    fake: FakeNodeZero,
    client: NodeZero.Client,
    mirror_run: dict[str, Any],
    logs: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake.add_series([make_series(index, "2026-11-10") for index in range(3)], with_weaknesses=False)
    fake.seconds_per_request = 1.5
    assert len(mirror_scan(client)) == 3
    size = len(json.dumps(mirror_run["state"]))
    scan_line = (
        "NodeZero mirroring scan of series last seen since 2026-11-09 (new): 1 pages in 1.5 seconds, complete; 3 series"
        f" reported; 3 series in a state of {size} bytes."
    )
    assert ("info", scan_line) in logs
    assert ("info", "get-modified-remote-data reports 3 weakness series.") in logs
    assert [level for level, _ in logs].count("error") == 0
    monkeypatch.setattr(NodeZero, "LAST_RUN_ERROR_BYTES", size - 1)
    set_now(monkeypatch, NOW + timedelta(minutes=15))
    mirror_scan(client)
    errors = [message for level, message in logs if level == "error"]
    assert errors == [
        "NodeZero mirroring scan of series last seen since 2026-11-09 (new): 1 pages in 1.5 seconds, complete; 0 series"
        f" reported; 3 series in a state of {size} bytes. That is over {size - 1} bytes. The state holds about 50 bytes"
        " for each series NodeZero found since yesterday."
    ]


@pytest.mark.parametrize("seconds_per_request, pages_per_call", [(50, 3), (60, 2), (59.9, 3), (500, 1)])
def test_mirror_scan_time_budget_resumes_and_loses_nothing(
    fake: FakeNodeZero,
    client: NodeZero.Client,
    mirror_run: dict[str, Any],
    logs: list[tuple[str, str]],
    seconds_per_request: float,
    pages_per_call: int,
) -> None:
    """A call starts no new page once MIRROR_SCAN_BUDGET_SECONDS have passed. Each resumed call re-reads one page and
    reads at least one more, so even an API slower than the whole budget progresses."""
    fake.add_series([make_series(index, "2026-11-10") for index in range(1000)], with_weaknesses=False)
    fake.seconds_per_request = seconds_per_request
    reported = mirror_scan(client)
    assert len(fake.page_inputs("CortexXsoarWeaknessSeriesScan")) == pages_per_call
    assert mirror_run["state"]["pending"] == {"page": pages_per_call + 1, "since": "2026-11-09"}
    elapsed = seconds_per_request * pages_per_call
    assert (
        "error",
        f"get-modified-remote-data stopped at its 120-second budget after reading {pages_per_call} pages in"
        f" {elapsed:.1f} seconds of series last seen since 2026-11-09; page {pages_per_call + 1} was not read.",
    ) in logs
    for _ in range(11):
        if mirror_run["state"]["pending"] is None:
            break
        reported += mirror_scan(client)
    assert mirror_run["state"]["pending"] is None
    assert reported == [finding_path(index) for index in range(1000)]
    assert len(mirror_run["state"]["seen"]) == 1000


@pytest.mark.parametrize("seconds_per_request, pages, next_page", [(50, 3, 4), (60, 2, 3), (500, 1, 2)])
def test_fetch_time_budget_saves_its_page(
    fake: FakeNodeZero,
    client: NodeZero.Client,
    logs: list[tuple[str, str]],
    seconds_per_request: float,
    pages: int,
    next_page: int,
) -> None:
    fake.add_series(spread_series(1000, per_day=1000), with_weaknesses=False)
    fake.seconds_per_request = seconds_per_request
    incidents, last_run = fetch(client, None, max_fetch=1000)
    assert len(incidents) == pages * 100
    assert (last_run["page"], last_run["cursor_date"]) == (next_page, "2026-11-03")
    assert (
        "info",
        f"NodeZero fetch read {pages} pages in {seconds_per_request * pages:.1f} seconds from last-seen 2026-11-02:"
        f" {pages * 100} new series; stopped at the 120-second budget before page {next_page}.",
    ) in logs


@pytest.mark.parametrize("seconds_per_request", [50, 500])
def test_fetch_time_budget_resumes_and_loses_nothing(
    fake: FakeNodeZero, client: NodeZero.Client, seconds_per_request: float
) -> None:
    """Even an API slower than the whole budget progresses: a resumed run reads one page past the re-read one."""
    fake.add_series(spread_series(1000, per_day=1000), with_weaknesses=False)
    fake.seconds_per_request = seconds_per_request
    last_run: Any = None
    created: list[str] = []
    for _ in range(11):
        incidents, last_run = fetch(client, last_run, max_fetch=1000)
        created += mirror_ids(incidents)
        if last_run["page"] == 1:  # a run stopped by the budget saves page 2 or later
            break
    assert created == [finding_path(index) for index in range(1000)]
    assert last_run["page"] == 1


@pytest.mark.parametrize(
    "max_fetch, outcome",
    [(1000, "window done"), (150, "stopped at max_fetch on page 2")],
)
def test_fetch_logs_pages_and_time(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]], max_fetch: int, outcome: str
) -> None:
    fake.add_series(spread_series(250, per_day=1000), with_weaknesses=False)
    fake.seconds_per_request = 2
    fetch(client, None, max_fetch=max_fetch)
    pages = 3 if max_fetch == 1000 else 2
    new = 250 if max_fetch == 1000 else 150
    assert (
        "info",
        f"NodeZero fetch read {pages} pages in {2 * pages:.1f} seconds from last-seen 2026-11-02: {new} new series; {outcome}.",
    ) in logs


def test_fetch_page_limit_is_logged(fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]) -> None:
    rows = spread_series(5001, per_day=10000)
    fake.add_series(rows, with_weaknesses=False)
    already = sorted(key_of(row) for row in rows)
    fetch(client, {"version": 2, "cursor_date": "2026-11-03", "page": 1, "created": already}, max_fetch=1000)
    assert (
        "info",
        "NodeZero fetch read 50 pages in 0.0 seconds from last-seen 2026-11-02: 0 new series; stopped at the 50-page"
        " limit before page 51.",
    ) in logs


def test_get_remote_data_errors_name_the_series(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.queue("CortexXsoarWeaknessSeriesPage", 500, {"errors": [{"message": "Series lookup failed."}]})
    with pytest.raises(DemistoException) as error:
        NodeZero.get_remote_data_command(client, {"id": S1["finding_series_uuid"], "lastUpdate": "0"}, "In")
    assert str(error.value) == (
        f"get-remote-data failed for weakness series {S1['finding_series_uuid']}: NodeZero API request failed with HTTP 500"
        f" (Internal Server Error): Series lookup failed. Request ID: {client.run_id}-2."
    )
    assert isinstance(error.value.__cause__, DemistoException)


def test_fallback_reported_count_is_logged(fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]) -> None:
    fake.add_series([make_series(1, "2026-11-10")], with_weaknesses=False)
    assert mirror_scan(client) == [finding_path(1)]
    assert ("info", "get-modified-remote-data reports 1 weakness series.") in logs


def test_mirror_scan_requires_last_update(client: NodeZero.Client, mirror_run: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="lastUpdate"):
        NodeZero.get_modified_remote_data_command(client, {"lastUpdate": None})
    assert mirror_run["saves"] == 0


def test_fallback_below_6_6_uses_last_update_and_says_so(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]
) -> None:
    """demistomock reports Cortex XSOAR 5.5.0, so CommonServerPython's get_last_mirror_run raises here."""
    fake.add_series([make_series(1, "2026-11-10", last_seen_at="2026-11-10T09:00:00Z"), make_series(2, "2026-11-10")])
    assert mirror_scan(client) == [finding_path(2)]  # series 1 landed late and is missed: the documented limitation
    notes = [message for level, message in logs if level == "debug" and "before 6.6" in message]
    assert notes == [
        "NodeZero mirroring has no saved state on this Cortex XSOAR version (before 6.6), so it reports the series last"
        " seen after lastUpdate. A series that reaches the API after lastUpdate with an earlier last-seen time is missed."
    ]


# ----- mirroring cache -----

CACHE_TIME = datetime(2026, 11, 10, 12, 0)  # naive UTC, as get-modified-remote-data passes it


def cached(integration_context: dict[str, Any]) -> dict[str, Any]:
    """The mirroring cache entries in the integration context."""
    return (integration_context.get(NodeZero.MIRROR_CACHE_CONTEXT_KEY) or {}).get("series", {})


def remote(client: Any, key: str) -> GetRemoteDataResponse:
    return NodeZero.get_remote_data_command(client, {"id": key, "lastUpdate": "2026-11-01T00:00:00Z"}, "In")


def cache_row(index: int, last_seen_at: str = "2026-11-10T12:00:00.000Z") -> dict[str, Any]:
    return {"finding_series_uuid": finding_path(index), "last_seen_at": last_seen_at, "ip": None}


def test_get_remote_data_serves_a_scanned_series_from_the_cache(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], integration_context: dict[str, Any]
) -> None:
    """The scan caches the rows it reports, so get-remote-data reads only the weakness detail, and mirrors exactly what
    a series lookup would give, reopen included."""
    fake.add_series([make_series(1, "2026-11-10", status="REGRESSED"), make_series(2, "2026-11-10")])
    assert mirror_scan(client) == [finding_path(1), finding_path(2)]
    assert list(cached(integration_context)) == [finding_path(1), finding_path(2)]
    from_cache = remote(client, finding_path(1))
    assert fake.graphql_calls("CortexXsoarWeaknessSeriesPage") == []
    assert fake.graphql_calls("CortexXsoarWeaknessDetails")[-1]["variables"] == {"u0": weakness_id(1)}
    del integration_context[NodeZero.MIRROR_CACHE_CONTEXT_KEY]
    looked_up = remote(client, finding_path(1))
    assert len(fake.graphql_calls("CortexXsoarWeaknessSeriesPage")) == 1
    assert from_cache.mirrored_object == looked_up.mirrored_object
    assert from_cache.entries == looked_up.entries != []


def test_get_remote_data_reads_a_series_the_cache_lacks(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], logs: list[tuple[str, str]]
) -> None:
    fake.add_series([make_series(1, "2026-11-10"), make_series(2, "2026-11-08")])  # series 2 is outside the scan window
    assert mirror_scan(client) == [finding_path(1)]
    assert remote(client, finding_path(2)).mirrored_object["finding_series_uuid"] == finding_path(2)
    [call] = fake.graphql_calls("CortexXsoarWeaknessSeriesPage")
    assert call["variables"]["page_input"]["filter_by_inputs"] == [
        {"field_name": "finding_series_uuid", "values": [finding_path(2)]}
    ]
    assert ("info", f"Weakness series {finding_path(2)} isn't in the mirroring cache; reading it from NodeZero.") in logs


def test_cache_entries_expire_after_the_scan_interval(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A new scan starts at least MIRROR_SCAN_INTERVAL after the last one, so a TTL no longer than that means no row
    from an earlier scan is ever served."""
    assert NodeZero.MIRROR_CACHE_TTL <= NodeZero.MIRROR_SCAN_INTERVAL
    fake.add_series([make_series(1, "2026-11-10")])
    mirror_scan(client)
    set_now(monkeypatch, NOW + NodeZero.MIRROR_CACHE_TTL - timedelta(microseconds=1))
    remote(client, finding_path(1))
    assert fake.graphql_calls("CortexXsoarWeaknessSeriesPage") == []
    set_now(monkeypatch, NOW + NodeZero.MIRROR_CACHE_TTL)
    remote(client, finding_path(1))
    assert len(fake.graphql_calls("CortexXsoarWeaknessSeriesPage")) == 1


def test_update_mirror_cache_replaces_keeps_and_expires_entries(integration_context: dict[str, Any]) -> None:
    NodeZero.update_mirror_cache({finding_path(1): cache_row(1), finding_path(2): cache_row(2)}, CACHE_TIME)
    later = CACHE_TIME + timedelta(minutes=10)
    NodeZero.update_mirror_cache({finding_path(1): cache_row(1, "B"), finding_path(3): cache_row(3)}, later)
    entries = cached(integration_context)
    assert list(entries) == [finding_path(2), finding_path(1), finding_path(3)]  # oldest first, so the cap drops the oldest
    assert entries[finding_path(1)] == {  # replaced by the newer row, without its null fields
        "cached_at": "2026-11-10T12:10:00.000Z",
        "row": {"finding_series_uuid": finding_path(1), "last_seen_at": "B"},
    }
    NodeZero.update_mirror_cache({}, CACHE_TIME + NodeZero.MIRROR_CACHE_TTL)
    assert list(cached(integration_context)) == [finding_path(1), finding_path(3)]
    NodeZero.update_mirror_cache({}, later + NodeZero.MIRROR_CACHE_TTL)
    assert integration_context[NodeZero.MIRROR_CACHE_CONTEXT_KEY] is None


def test_update_mirror_cache_writes_nothing_when_nothing_changes(
    integration_context: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    merge = NodeZero.merge_into_integration_context
    writes: list[dict[str, Any]] = []
    monkeypatch.setattr(NodeZero, "merge_into_integration_context", lambda updates: writes.append(updates) or merge(updates))
    NodeZero.update_mirror_cache({}, CACHE_TIME)  # no cache yet
    NodeZero.update_mirror_cache({finding_path(1): cache_row(1)}, CACHE_TIME)
    NodeZero.update_mirror_cache({}, CACHE_TIME + timedelta(minutes=5))  # nothing expired
    assert len(writes) == 1


def entry_bytes(index: int) -> int:
    """The JSON size of cache_row(index)'s entry, as fit_mirror_cache counts it."""
    row = {"finding_series_uuid": finding_path(index), "last_seen_at": "2026-11-10T12:00:00.000Z"}  # without nulls
    return len(json.dumps({finding_path(index): {"cached_at": "2026-11-10T12:00:00.000Z", "row": row}}))


def test_mirror_cache_over_its_size_cap_keeps_the_ids_returned_first(
    integration_context: dict[str, Any], logs: list[tuple[str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cortex XSOAR likely asks for the IDs in the order get-modified-remote-data returns them, so the cap drops this
    call's entries from the end."""
    monkeypatch.setattr(NodeZero, "MIRROR_CACHE_MAX_BYTES", 3 * entry_bytes(1))
    NodeZero.update_mirror_cache({finding_path(index): cache_row(index) for index in range(1, 6)}, CACHE_TIME)
    assert list(cached(integration_context)) == [finding_path(1), finding_path(2), finding_path(3)]
    [info] = [message for level, message in logs if level == "info" and "mirroring cache" in message]
    assert info.endswith(
        f"2 series were dropped to stay under {NodeZero.MIRROR_CACHE_MAX_BYTES} bytes; get-remote-data reads them."
    )


def test_mirror_cache_over_its_size_cap_drops_earlier_calls_entries_first(
    integration_context: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Entries from an earlier call were reported before, so Cortex XSOAR has likely asked for them already."""
    monkeypatch.setattr(NodeZero, "MIRROR_CACHE_MAX_BYTES", 3 * entry_bytes(1))
    NodeZero.update_mirror_cache({finding_path(1): cache_row(1), finding_path(2): cache_row(2)}, CACHE_TIME)
    later = CACHE_TIME + timedelta(minutes=1)
    NodeZero.update_mirror_cache({finding_path(3): cache_row(3), finding_path(4): cache_row(4)}, later)
    assert list(cached(integration_context)) == [finding_path(2), finding_path(3), finding_path(4)]


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "cache",
        {"version": 2, "series": {"k": {"cached_at": "2026-11-10T12:00:00.000Z", "row": {}}}},
        {"version": 1, "series": ["k"]},
        {
            "version": 1,
            "series": {"a": "row", "b": {"cached_at": "soon", "row": {}}, "c": {"cached_at": "2026-11-10T12:00:00.000Z"}},
        },
    ],
)
def test_unreadable_mirror_cache_entries_are_left_out(raw: Any) -> None:
    assert NodeZero.load_mirror_cache(raw, CACHE_TIME) == {}


def test_token_refresh_and_cache_update_keep_each_other(
    fake: FakeNodeZero, client: NodeZero.Client, integration_context: dict[str, Any]
) -> None:
    NodeZero.update_mirror_cache({finding_path(1): cache_row(1)}, CACHE_TIME)
    cache = copy.deepcopy(integration_context[NodeZero.MIRROR_CACHE_CONTEXT_KEY])
    client.authenticate()
    assert integration_context[NodeZero.MIRROR_CACHE_CONTEXT_KEY] == cache
    assert integration_context["auth_token"] == fake.issued_tokens[0]
    NodeZero.update_mirror_cache({finding_path(2): cache_row(2)}, CACHE_TIME)
    assert integration_context["auth_token"] == fake.issued_tokens[0]
    assert list(cached(integration_context)) == [finding_path(1), finding_path(2)]


def versioned_context(monkeypatch: pytest.MonkeyPatch, races: int) -> dict[str, Any]:
    """A versioned integration context, as on Cortex XSOAR 6.0 and later, where another command saves first `races`
    times: each of our writes then carries an old version and is rejected with a ValueError, as the server does."""
    store: dict[str, Any] = {"context": {"auth_token": "old"}, "version": 4, "writes": 0}

    def get_with_version(sync: bool = True) -> tuple[dict[str, Any], int]:
        return copy.deepcopy(store["context"]), store["version"]

    def set_context(context: dict[str, Any], sync: bool = True, version: int = -1) -> None:
        store["writes"] += 1
        if store["writes"] <= races:
            store["context"] = {**store["context"], f"other_{store['writes']}": True}
            store["version"] += 1
        if version != store["version"]:
            raise ValueError(f"Version {version} is older than {store['version']}")
        store["context"], store["version"] = copy.deepcopy(context), version + 1

    monkeypatch.setattr(NodeZero, "get_integration_context_with_version", get_with_version)
    monkeypatch.setattr(NodeZero, "set_integration_context", set_context)
    return store


def test_merge_into_integration_context_retries_a_write_another_command_beat(monkeypatch: pytest.MonkeyPatch) -> None:
    store = versioned_context(monkeypatch, races=2)
    assert NodeZero.merge_into_integration_context({"auth_token": "new"}) is True
    assert store["context"] == {"auth_token": "new", "other_1": True, "other_2": True}
    assert store["writes"] == 3


def test_merge_into_integration_context_gives_up_after_three_attempts(
    monkeypatch: pytest.MonkeyPatch, logs: list[tuple[str, str]]
) -> None:
    store = versioned_context(monkeypatch, races=3)
    assert NodeZero.merge_into_integration_context({"mirror_cache": None}) is False
    assert store["writes"] == 3
    assert "mirror_cache" not in store["context"]
    assert (
        "error",
        "Couldn't update the integration context keys mirror_cache in 3 attempts, because other commands kept"
        " updating it first.",
    ) in logs


def test_failed_cache_write_still_reports_the_series(
    fake: FakeNodeZero,
    client: NodeZero.Client,
    mirror_run: dict[str, Any],
    logs: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    merge = NodeZero.merge_into_integration_context

    def failing_cache_write(updates: dict[str, Any]) -> bool:
        if NodeZero.MIRROR_CACHE_CONTEXT_KEY in updates:
            raise RuntimeError("context store unavailable")
        return merge(updates)

    monkeypatch.setattr(NodeZero, "merge_into_integration_context", failing_cache_write)
    fake.add_series([make_series(1, "2026-11-10")])
    assert mirror_scan(client) == [finding_path(1)]
    assert mirror_run["saves"] == 1
    assert (
        "error",
        "Couldn't update the NodeZero mirroring cache (RuntimeError): context store unavailable",
    ) in logs


def test_cache_write_that_loses_every_race_still_reports_the_series(
    fake: FakeNodeZero,
    client: NodeZero.Client,
    mirror_run: dict[str, Any],
    integration_context: dict[str, Any],
    logs: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """merge_into_integration_context logs its own error when it gives up, so the scan logs no cache summary."""
    merge = NodeZero.merge_into_integration_context
    monkeypatch.setattr(
        NodeZero,
        "merge_into_integration_context",
        lambda updates: False if NodeZero.MIRROR_CACHE_CONTEXT_KEY in updates else merge(updates),
    )
    fake.add_series([make_series(1, "2026-11-10")])
    assert mirror_scan(client) == [finding_path(1)]
    assert mirror_run["saves"] == 1
    assert NodeZero.MIRROR_CACHE_CONTEXT_KEY not in integration_context
    assert not [message for _, message in logs if message.startswith("NodeZero mirroring cache:")]


def test_a_check_that_skips_the_scan_drops_expired_cache_entries(
    fake: FakeNodeZero,
    client: NodeZero.Client,
    mirror_run: dict[str, Any],
    integration_context: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake.processing = processing_data()
    fake.add_series([make_series(1, "2026-11-10")])
    mirror_scan(client)
    assert list(cached(integration_context)) == [finding_path(1)]
    set_now(monkeypatch, NOW + timedelta(minutes=15))
    assert mirror_scan(client) == []  # no pentest processed: the check skips the scan
    assert integration_context[NodeZero.MIRROR_CACHE_CONTEXT_KEY] is None


def test_fallback_below_6_6_writes_no_cache(
    fake: FakeNodeZero, client: NodeZero.Client, integration_context: dict[str, Any]
) -> None:
    """Without mirror state there is no scan throttle, which the cache's expiry relies on, so nothing is cached."""
    fake.add_series([make_series(1, "2026-11-10")])
    assert mirror_scan(client) == [finding_path(1)]
    assert NodeZero.MIRROR_CACHE_CONTEXT_KEY not in integration_context


# ----- parameters and test-module -----


@pytest.mark.parametrize("value, expected", [(None, "In"), ("", "In"), ("Incoming", "In"), ("None", None)])
def test_parse_mirror_direction(value: Any, expected: str | None) -> None:
    assert NodeZero.parse_mirror_direction(value) == expected


@pytest.mark.parametrize("value", ["Outgoing", "Incoming And Outgoing", "incoming"])
def test_parse_mirror_direction_rejects_unknown_values(value: str) -> None:
    with pytest.raises(DemistoException, match=f"Unknown mirroring direction: {value}. Choose from None, Incoming."):
        NodeZero.parse_mirror_direction(value)


def test_test_module_checks_the_mirror_direction_even_without_fetch(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    with pytest.raises(DemistoException, match="Unknown mirroring direction: Outgoing"):
        NodeZero.test_module(client, {"isFetch": False, "mirror_direction": "Outgoing"})
    assert fake.graphql_calls() == []


def test_read_new_series_result(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series(spread_series(150))
    read = NodeZero.read_new_series(client, NodeZero.load_last_run(None, FIRST_FETCH), DEFAULT_SEVERITIES, 120)
    assert [row["finding_series_uuid"] for row in read.new_series] == [finding_path(index) for index in range(120)]
    assert read.created == {seen_key(index) for index in range(120)}
    assert read.page == 2
    assert read.latest_date == "2026-11-03"
    assert read.window_done is False
    assert fake.graphql_calls("CortexXsoarWeaknessDetails") == []  # reading doesn't join
    done = NodeZero.read_new_series(client, NodeZero.load_last_run(None, FIRST_FETCH), DEFAULT_SEVERITIES, 1000)
    assert (done.page, done.latest_date, done.window_done) == (1, "2026-11-05", True)


def test_last_run_size_is_logged(fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]) -> None:
    fake.add_series([make_series(1), make_series(2)])
    _, last_run = fetch(client, None)
    assert ("info", f"NodeZero lastRun stores 2 series keys in {len(json.dumps(last_run))} bytes.") in logs
    assert [level for level, _ in logs].count("error") == 0


def test_each_stored_key_adds_about_20_bytes() -> None:
    small = {"version": 2, "cursor_date": "2026-11-05", "page": 1, "created": ["0123456789abcdef"]}
    large = {**small, "created": ["0123456789abcdef"] * 1001}
    assert len(json.dumps(large)) - len(json.dumps(small)) == 1000 * 20


@pytest.mark.parametrize("extra_bytes, error", [(0, False), (1, True)])
def test_last_run_warning_starts_above_one_mebibyte(logs: list[tuple[str, str]], extra_bytes: int, error: bool) -> None:
    next_run: dict[str, Any] = {"version": 2, "cursor_date": "2026-11-05", "page": 1, "created": ["0123456789abcdef"] * 50_000}
    next_run["padding"] = ""
    next_run["padding"] = "x" * (1024 * 1024 - len(json.dumps(next_run)) + extra_bytes)
    assert len(json.dumps(next_run)) == 1024 * 1024 + extra_bytes
    NodeZero.log_last_run_size(next_run)
    assert [level for level, _ in logs].count("error") == (1 if error else 0)


@pytest.mark.parametrize("over", [False, True])
def test_last_run_over_the_warning_size_is_an_error(
    logs: list[tuple[str, str]], monkeypatch: pytest.MonkeyPatch, over: bool
) -> None:
    next_run = {"version": 2, "cursor_date": "2026-11-05", "page": 1, "created": ["0123456789abcdef"] * 3}
    size = len(json.dumps(next_run))
    monkeypatch.setattr(NodeZero, "LAST_RUN_ERROR_BYTES", size - 1 if over else size)
    NodeZero.log_last_run_size(next_run)
    errors = [message for level, message in logs if level == "error"]
    assert len(errors) == (1 if over else 0)
    if over:
        assert errors[0].startswith(f"NodeZero lastRun stores 3 series keys in {size} bytes. That is over {size - 1} bytes.")


@pytest.mark.parametrize(
    "value, expected",
    [
        (None, ["CRITICAL", "HIGH"]),
        ("", ["CRITICAL", "HIGH"]),
        ([], ["CRITICAL", "HIGH"]),
        (" , ", ["CRITICAL", "HIGH"]),
        ("INFO", ["INFO"]),
        ("info, low", ["INFO", "LOW"]),
        (["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]),
        ("HIGH,high", ["HIGH"]),
    ],
)
def test_parse_severities(value: Any, expected: list[str]) -> None:
    assert NodeZero.parse_severities(value) == expected


@pytest.mark.parametrize("value", ["SEVERE", "HIGH,URGENT", ["CRITICAL", "informational"]])
def test_parse_severities_rejects_unknown_values(value: Any) -> None:
    with pytest.raises(DemistoException, match="Unknown severity: .*Choose from CRITICAL, HIGH, MEDIUM, LOW, INFO."):
        NodeZero.parse_severities(value)


def test_default_severities_are_a_copy() -> None:
    NodeZero.parse_severities(None).append("LOW")
    assert NodeZero.parse_severities(None) == ["CRITICAL", "HIGH"]


@pytest.mark.parametrize("value, expected", [(None, 200), ("", 200), ("1", 1), ("1000", 1000), (35, 35)])
def test_parse_max_fetch(value: Any, expected: int) -> None:
    assert NodeZero.parse_max_fetch(value) == expected


@pytest.mark.parametrize("value", ["0", "1001", "-5", 0])
def test_parse_max_fetch_rejects_out_of_range(value: Any) -> None:
    with pytest.raises(DemistoException, match="between 1 and 1000"):
        NodeZero.parse_max_fetch(value)


def test_parse_first_fetch() -> None:
    assert NodeZero.parse_first_fetch("2026-10-01T00:00:00Z") == datetime(2026, 10, 1, tzinfo=UTC)
    before = datetime.now(UTC) - timedelta(days=7)
    parsed = NodeZero.parse_first_fetch(None).astimezone(UTC)
    after = datetime.now(UTC) - timedelta(days=7)
    assert before - timedelta(seconds=1) <= parsed <= after + timedelta(seconds=1)


def test_test_module(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    assert NodeZero.test_module(client, {}) == "ok"
    assert fake.page_inputs("CortexXsoarConnectivity") == [{"page_num": 1, "page_size": 1}]


@pytest.mark.parametrize(
    "params, message",
    [
        ({"isFetch": True, "severity": "SEVERE"}, "Unknown severity"),
        ({"isFetch": "true", "max_fetch": "5000"}, "between 1 and 1000"),
        ({"isFetch": True, "first_fetch": "not a time"}, "First fetch time"),
    ],
)
def test_test_module_checks_fetch_parameters(
    fake: FakeNodeZero, client: NodeZero.Client, params: dict[str, Any], message: str
) -> None:
    with pytest.raises((DemistoException, ValueError), match=message):
        NodeZero.test_module(client, params)
    assert fake.graphql_calls() == []


def test_test_module_ignores_fetch_parameters_when_not_fetching(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    assert NodeZero.test_module(client, {"isFetch": False, "severity": "SEVERE", "max_fetch": "5000"}) == "ok"


def test_test_module_reports_connection_errors(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.queue("CortexXsoarConnectivity", 403, {"errors": [{"message": "Not allowed to read weakness series."}]})
    with pytest.raises(DemistoException, match="HTTP 403 .Forbidden.: Not allowed to read weakness series. Verify"):
        NodeZero.test_module(client, {})


# ----- nodezero-weakness-series-fetch -----


def series_yml_output_keys() -> list[str]:
    integration = yaml.safe_load(INTEGRATION_YML.read_text())
    command = next(
        command for command in integration["script"]["commands"] if command["name"] == "nodezero-weakness-series-fetch"
    )
    return [output["contextPath"].removeprefix("NodeZero.WeaknessSeries.") for output in command["outputs"]]


def test_series_command_outputs(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    result = NodeZero.weakness_series_fetch_command(client, {"since": "2026-11-01"}, ["CRITICAL", "HIGH"])
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "NodeZero.WeaknessSeries"
    assert result.outputs_key_field == "WeaknessSeriesId"
    assert [output["WeaknessSeriesId"] for output in result.outputs] == [S1_SERIES_ID, S2_SERIES_ID, S3_SERIES_ID]
    assert [output["FindingSeriesUuid"] for output in result.outputs] == [S1_PATH, S2_PATH, S3["finding_series_uuid"]]
    assert [output["WeaknessSeriesUuid"] for output in result.outputs] == [row["uuid"] for row in SERIES_ROWS]
    full = NodeZero.to_context(NodeZero.build_series_record(S1, None))
    assert result.outputs[0] == {key: full[key] for key in series_yml_output_keys()}
    assert result.readable_output.startswith(
        "### NodeZero Weakness Series\n|Weakness Series Id|Name|Severity|Status|Found Count|Last Seen At|Vuln Id|Affected Asset"
        " Name|\n"
    )
    assert f"\n| {S1_SERIES_ID} | CVE-2021-44228 on dc01.corp.example.com |" in result.readable_output
    assert "| 2026-11-03T09:30:00.000Z |" in result.readable_output
    assert "| dc01.corp.example.com (192.0.2.8) |" in result.readable_output
    for header in NodeZero.SERIES_TABLE_HEADERS:
        assert header in result.outputs[0], header  # a header that isn't an output key would be an empty column
    assert fake.page_inputs()[0]["filter_by_inputs"] == [
        {"field_name": "last_seen_date", "greater_than_or_equal": "2026-11-01"},
        {"field_name": "severity", "values": ["CRITICAL", "HIGH"]},
    ]
    assert fake.graphql_calls("CortexXsoarWeaknessDetails") == []


def test_series_command_outputs_exactly_the_documented_keys(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    result = NodeZero.weakness_series_fetch_command(client, {"since": "2026-11-01"}, ["CRITICAL", "HIGH"])
    documented = series_yml_output_keys()
    assert len(documented) == len(set(documented)) == 32
    for output in result.outputs:
        assert sorted(output) == sorted(documented)
    assert len(NodeZero.build_series_record(S1, W1)) == 47  # the incident record keeps every field


def test_series_command_keys_context_keys_and_yml_outputs_agree() -> None:
    """SERIES_COMMAND_KEYS, renamed by to_context, are the YAML outputs in order; the key field and the first table
    column are the Weakness Series ID."""
    context_keys = list(NodeZero.to_context(dict.fromkeys(NodeZero.SERIES_COMMAND_KEYS)))
    assert context_keys == series_yml_output_keys()
    assert NodeZero.SERIES_COMMAND_KEYS[:3] == ["weakness_series_id", "finding_series_uuid", "weakness_series_uuid"]
    assert context_keys[:3] == ["WeaknessSeriesId", "FindingSeriesUuid", "WeaknessSeriesUuid"]
    assert NodeZero.SERIES_TABLE_HEADERS[0] == "WeaknessSeriesId"
    assert set(NodeZero.SERIES_TABLE_HEADERS) <= set(context_keys)
    assert set(NodeZero.SERIES_COMMAND_KEYS) <= set(NodeZero.build_series_record({}, None))


def test_series_command_defaults_to_the_instance_severities(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    before = (datetime.now(UTC) - timedelta(days=7)).date().isoformat()
    NodeZero.weakness_series_fetch_command(client, {}, ["LOW"])
    after = (datetime.now(UTC) - timedelta(days=7)).date().isoformat()
    filters = fake.page_inputs()[0]["filter_by_inputs"]
    assert filters[0]["greater_than_or_equal"] in {before, after}  # the default since is 7 days
    assert filters[1:] == [{"field_name": "severity", "values": ["LOW"]}]  # no status filter: all statuses


def test_series_command_severity_and_status_arguments(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.add_series([make_series(1, severity="MEDIUM", status="MITIGATED"), make_series(2, severity="HIGH", status="MITIGATED")])
    result = NodeZero.weakness_series_fetch_command(
        client, {"since": "2026-11-01", "severity": "medium", "status": "mitigated, regressed,"}, ["HIGH"]
    )
    assert [output["FindingSeriesUuid"] for output in result.outputs] == [finding_path(1)]
    assert [output["WeaknessSeriesId"] for output in result.outputs] == [series_id(1)]
    assert fake.page_inputs()[0]["filter_by_inputs"][1:] == [
        {"field_name": "severity", "values": ["MEDIUM"]},
        {"field_name": "status", "values": ["MITIGATED", "REGRESSED"]},
    ]
    with pytest.raises(DemistoException, match="Unknown severity: URGENT"):
        NodeZero.weakness_series_fetch_command(client, {"severity": "URGENT"}, ["HIGH"])
    with pytest.raises(
        DemistoException, match="Unknown status: CLOSED. Choose from OPEN, REGRESSED, MITIGATED, NO_LONGER_FOUND."
    ):
        NodeZero.weakness_series_fetch_command(client, {"status": "open,closed"}, ["HIGH"])
    with pytest.raises(ValueError, match="since"):
        NodeZero.weakness_series_fetch_command(client, {"since": "not a time"}, ["HIGH"])


def test_series_command_statuses_match_the_yml() -> None:
    integration = yaml.safe_load(INTEGRATION_YML.read_text())
    command = next(
        command for command in integration["script"]["commands"] if command["name"] == "nodezero-weakness-series-fetch"
    )
    status = next(argument for argument in command["arguments"] if argument["name"] == "status")
    assert status["predefined"] == NodeZero.LIFECYCLE_STATUSES
    assert set(NodeZero.INCIDENT_STATUSES) <= set(NodeZero.LIFECYCLE_STATUSES)


def test_record_is_series_detail_and_address_fields() -> None:
    series, detail, address = NodeZero.series_fields(S1), NodeZero.detail_fields(W1), NodeZero.address_fields(S1, W1)
    assert not set(series) & set(detail)
    assert not set(series) & set(address)
    assert not set(detail) & set(address)
    assert NodeZero.build_series_record(S1, W1) == {**series, **detail, **address}
    assert list(NodeZero.detail_fields({})) == NodeZero.WEAKNESS_DETAIL_KEYS
    assert set(address) == {"target_ipv4_addresses", "target_ipv6_addresses", "source_ip"}


def test_weakness_uuid_of_and_make_last_run() -> None:
    assert NodeZero.weakness_uuid_of(S1) == S1["last_weakness_uuid"]
    assert NodeZero.weakness_uuid_of({"last_weakness_uuid": ""}) is None
    assert NodeZero.weakness_uuid_of({}) is None
    assert NodeZero.make_last_run("2026-11-05", 3, {"b", "a"}) == {
        "version": 2,
        "cursor_date": "2026-11-05",
        "page": 3,
        "created": ["a", "b"],
        "gate": None,
    }


@pytest.mark.parametrize(
    "limit, outputs, pages",
    [
        (None, 50, [1]),
        ("", 50, [1]),
        ("1", 1, [1]),
        ("150", 150, [1, 2]),
        ("200", 200, [1, 2]),
        ("201", 201, [1, 2, 3]),
        ("1000", 250, [1, 2, 3]),
    ],
)
def test_series_command_limit_and_paging(
    fake: FakeNodeZero, client: NodeZero.Client, limit: str | None, outputs: int, pages: list[int]
) -> None:
    fake.add_series([make_series(index) for index in range(250)], with_weaknesses=False)
    result = NodeZero.weakness_series_fetch_command(client, {"since": "2026-11-01", "limit": limit}, ["HIGH"])
    assert [output["FindingSeriesUuid"] for output in result.outputs] == [finding_path(index) for index in range(outputs)]
    assert [page["page_num"] for page in fake.page_inputs()] == pages


@pytest.mark.parametrize("limit", ["0", "1001", "-1"])
def test_series_command_rejects_bad_limits(client: NodeZero.Client, limit: str) -> None:
    with pytest.raises(DemistoException, match="limit must be between 1 and 1000"):
        NodeZero.weakness_series_fetch_command(client, {"limit": limit}, ["HIGH"])


# ----- nodezero-get-weaknesses (deprecated, kept working) -----


def test_deprecated_get_weaknesses_command(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.v1_weaknesses = copy.deepcopy(V1_WEAKNESSES)
    result = NodeZero.get_weaknesses_command(client, {"since_date": "2026-11-01T00:00:00"})
    assert result.outputs_prefix == "NodeZero.Weakness"
    assert result.outputs_key_field == "uuid"
    assert result.outputs == V1_WEAKNESSES
    assert result.readable_output.startswith(
        "### NodeZero Weaknesses\n|uuid|severity|vuln_id|vuln_short_name|ip|affected_asset_display_name|score|created_at|"
    )
    assert fake.page_inputs("CortexXsoarWeaknessesPage") == [
        {
            "page_num": 1,
            "page_size": 100,
            "filter_by_inputs": [
                {"field_name": "severity", "values": ["CRITICAL", "HIGH"]},  # DEFAULT_SEVERITIES
                {"field_name": "created_at", "greater_than_or_equal": "2026-11-01T00:00:00"},
            ],
            "order_by": "created_at",
            "sort_order": "ASC",
        }
    ]
    v1_fields = (
        "uuid created_at vuln_id vuln_name vuln_short_name vuln_category vuln_cisa_kev vuln_known_ransomware_campaign_use ip"
        " has_proof score severity affected_asset_uuid affected_asset_display_name attack_paths_count op_id"
    ).split()
    query = fake.graphql_calls("CortexXsoarWeaknessesPage")[0]["query"]
    assert re.findall(r"^\s+(\w+)$", query, flags=re.MULTILINE) == v1_fields


def test_deprecated_command_defaults_and_paging(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    template = V1_WEAKNESSES[0]
    fake.v1_weaknesses = [{**template, "uuid": f"w-{index:04d}", "created_at": "2026-11-05T00:00:00"} for index in range(130)]
    result = NodeZero.get_weaknesses_command(client, {"limit": "120"})
    assert [row["uuid"] for row in result.outputs] == [f"w-{index:04d}" for index in range(120)]
    page_inputs = fake.page_inputs("CortexXsoarWeaknessesPage")
    assert [page["page_num"] for page in page_inputs] == [1, 2]
    assert page_inputs[0]["filter_by_inputs"][1]["greater_than_or_equal"] == "2026-11-03T12:00:00"  # 7 days before now
    default = NodeZero.get_weaknesses_command(client, {})
    assert len(default.outputs) == 50
    for limit in ("0", "1001"):
        with pytest.raises(DemistoException, match="limit must be between 1 and 1000"):
            NodeZero.get_weaknesses_command(client, {"limit": limit})


# ----- mapper and classifier contract -----


def mapper_entries() -> dict[str, dict[str, Any]]:
    mapper = json.loads(INCOMING_MAPPER.read_text())
    return mapper["mapping"][NodeZero.INCIDENT_TYPE]["internalMapping"]


def test_mapper_maps_each_severity_to_its_incident_severity() -> None:
    """The release notes promise all five severities, with INFO as Informational (0.5)."""
    transformer = mapper_entries()["severity"]["complex"]["transformers"][0]
    assert transformer["operator"] == "MapValuesTransformer"
    sources = transformer["args"]["input_values"]["value"]["simple"].split(",")
    targets = transformer["args"]["mapped_values"]["value"]["simple"].split(",")
    assert dict(zip(sources, targets, strict=True)) == {"CRITICAL": "4", "HIGH": "3", "MEDIUM": "2", "LOW": "1", "INFO": "0.5"}
    assert sorted(sources) == sorted(NodeZero.SEVERITIES)


def mapper_source_keys() -> dict[str, str]:
    """Each mapped incident field and the record key it reads."""
    keys = {}
    for field, entry in mapper_entries().items():
        if "simple" in entry:
            keys[field] = entry["simple"]
        else:
            assert entry["complex"]["accessor"] == "", field
            keys[field] = entry["complex"]["root"]
    return keys


def normalized(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


# Cortex-owned incident fields: identity, ownership, lifecycle and audit fields that the platform sets. A mapper that
# writes one would let NodeZero data overwrite what the platform or the analyst owns.
CORTEX_OWNED_FIELDS = {
    normalized(name)
    for name in (
        "id",
        "incidentId",
        "investigationId",
        "owner",
        "status",
        "dbotStatus",
        "closed",
        "dbotClosed",
        "closeReason",
        "closeNotes",
        "closingUserId",
        "created",
        "dbotCreated",
        "dbotCreatedBy",
        "modified",
        "dbotModified",
        "sourceBrand",
        "sourceInstance",
        "playbookId",
        "phase",
        "parent",
        "linkedIncidents",
        "droppedCount",
        "dbotMirrorLastSync",
        "dbotMirrorTags",
        "dbotDirtyFields",
        "dbotCurrentDirtyFields",
        "lastOpen",
        "roles",
        "labels",
        "type",
        "rawJSON",
        "sla",
    )
}
CORTEX_OWNED_PATTERN = re.compile(r"(agent|device|endpoint|asset|hardware|host|xdr)(id|uuid|sid)s?")


def test_mapper_maps_no_cortex_owned_identity_field() -> None:
    for field, source in mapper_source_keys().items():
        name = normalized(field)
        assert name not in CORTEX_OWNED_FIELDS, field
        assert CORTEX_OWNED_PATTERN.fullmatch(name) is None, field
        assert source not in ("affected_asset_uuid", "affected_host_uuid"), field  # NodeZero's own IDs stay unmapped
    assert "affected_asset_uuid" not in EXPECTED_S1_RECORD


def test_deny_list_catches_cortex_owned_fields() -> None:
    """The deny list itself: it must flag the identity fields it is meant to protect."""
    for field in ("Owner", "status", "Agent ID", "Device Id", "Endpoint ID", "Asset ID", "dbotCreatedBy", "Hardware UUID"):
        name = normalized(field)
        assert name in CORTEX_OWNED_FIELDS or CORTEX_OWNED_PATTERN.fullmatch(name), field
    for field in ("NodeZero Weakness Series ID", "dbotMirrorId", "Source Hostname", "NodeZero Vulnerability ID", "CVE ID"):
        name = normalized(field)
        assert name not in CORTEX_OWNED_FIELDS, field
        assert not CORTEX_OWNED_PATTERN.fullmatch(name), field


def test_every_mapper_key_is_in_the_mirrored_object(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    """A mirroring update maps the same values as the fetch: every key the mapper reads is in the mirrored object."""
    fake.add_series(copy.deepcopy(SERIES_ROWS))
    fake.weaknesses.update(copy.deepcopy(WEAKNESS_DETAILS))
    mirrored = NodeZero.get_remote_data_command(client, {"id": S1_PATH, "lastUpdate": "0"}, "In").mirrored_object
    fetched, _ = fetch(client, None)
    for field, source in mapper_source_keys().items():
        assert source in mirrored, f"{field} reads {source}"
        assert mirrored[source] == raw(fetched[0])[source], field
    fake.failing_weaknesses.add(S1["last_weakness_uuid"])
    degraded = NodeZero.get_remote_data_command(client, {"id": S1_PATH, "lastUpdate": "0"}, "In").mirrored_object
    absent = {source for source in mapper_source_keys().values() if source not in degraded}
    assert absent
    assert absent <= set(NodeZero.WEAKNESS_DETAIL_KEYS)  # only weakness detail is left out, never series fields


def test_every_mapper_key_exists_in_the_record_or_raw_extras() -> None:
    record_keys = set(NodeZero.build_series_record(S1, W1))
    assert record_keys == set(NodeZero.build_series_record({}, None))  # the record always has every key
    for field, source in mapper_source_keys().items():
        assert source in record_keys | RAW_EXTRAS, f"{field} reads {source}"
    assert set(NodeZero.incident_extras("In")) == RAW_EXTRAS


def test_classifier_reads_the_raw_incident_type() -> None:
    classifier = json.loads(CLASSIFIER.read_text())
    assert classifier["transformer"]["simple"] == "incident_type"
    assert classifier["keyTypeMap"] == {NodeZero.INCIDENT_TYPE: NodeZero.INCIDENT_TYPE}
    assert raw(NodeZero.build_incident(EXPECTED_S1_RECORD, "In"))["incident_type"] == NodeZero.INCIDENT_TYPE


def test_mapped_custom_fields_exist_for_the_incident_type() -> None:
    fields = {}
    for path in INCIDENT_FIELDS_DIR.glob("incidentfield-*.json"):
        field = json.loads(path.read_text())
        fields[field["name"]] = field
    system_fields = {"dbotMirrorId", "dbotMirrorDirection", "dbotMirrorInstance", "occurred", "severity", "details"}
    for name in mapper_entries():
        if name in system_fields or name in COMMON_TYPES_FIELDS:
            continue
        assert name in fields, name
        assert fields[name]["associatedToAll"] or NodeZero.INCIDENT_TYPE in fields[name]["associatedTypes"], name


# Common Types fields the mapper fills. Each must be on every incident type, because the pack can't associate a field it
# doesn't own with NodeZero Weakness (External ID, for example, is only on Symantec DLP and Exabeam types).
COMMON_TYPES_FIELDS = {"CVE ID": "CVE_ID", "Source Hostname": "Source_Hostname", "Source IP": "Source_IP"}
COMMON_TYPES_FIELDS_DIR = PACK_DIR.parent / "CommonTypes" / "IncidentFields"


@pytest.mark.skipif(not COMMON_TYPES_FIELDS_DIR.is_dir(), reason="the Common Types pack isn't in this checkout")
def test_mapped_common_types_fields_are_on_every_incident_type() -> None:
    for name, file_name in COMMON_TYPES_FIELDS.items():
        field = json.loads((COMMON_TYPES_FIELDS_DIR / f"incidentfield-{file_name}.json").read_text())
        assert field["name"] == name
        assert field["associatedToAll"], name


def test_layout_shows_only_fields_the_incident_type_has() -> None:
    layout = json.loads((PACK_DIR / "Layouts" / "layoutscontainer-NodeZero_Weakness_Layout.json").read_text())
    shown = {
        item["fieldId"]
        for tab in layout["detailsV2"]["tabs"]
        for section in tab.get("sections") or []
        for item in section.get("items") or []
        if item.get("fieldId")
    }
    pack_fields = {field["cliName"]: field for field in map(json.loads, map(Path.read_text, INCIDENT_FIELDS_DIR.glob("*.json")))}
    system_fields = {"severity", "details", "dbotclosed", "closereason", "closenotes"}
    common_types_fields = {"sourcehostname", "sourceip"}  # Common Types fields on every incident type, as checked above
    assert "nodezerovulnerabilityid" in shown
    for field_id in shown - system_fields - common_types_fields:
        assert field_id in pack_fields, field_id
        field = pack_fields[field_id]
        assert field["associatedToAll"] or NodeZero.INCIDENT_TYPE in field["associatedTypes"], field_id


""" READ GATE """


def processing_data(
    latest: tuple[str, str] | None = ("op-a", "2026-11-10T09:00:00"),
    last_processed: str | None = "op-a",
    unprocessed: tuple[str, ...] = (),
) -> dict[str, Any]:
    """The data of a processing marker response; the defaults give SETTLED_MARKER."""
    return {
        "weakness_series_metadata": {
            "last_processed_op_id": last_processed,
            "unprocessed_ops": [{"op_id": op_id} for op_id in unprocessed],
        },
        "pentests_page": {"pentests": [{"op_id": latest[0], "etl_completed_at": latest[1]}] if latest else []},
    }


def marker_of(data: dict[str, Any]) -> dict[str, Any] | None:
    return NodeZero.processing_marker(copy.deepcopy(data))


@pytest.mark.parametrize(
    "data, expected",
    [
        (processing_data(), SETTLED_MARKER),
        (
            {
                "weakness_series_metadata": {
                    "last_processed_op_id": "op-a",
                    "unprocessed_ops": [{"op_id": "op-c"}, {"op_id": "op-b"}, {"op_id": "op-c"}, {"op_id": None}, "x"],
                },
                "pentests_page": {"pentests": [{"op_id": "op-c", "etl_completed_at": None}, {"op_id": "op-b"}]},
            },
            {"latest_pentest": "op-c", "last_processed": "op-a", "unprocessed": ["op-b", "op-c"]},
        ),
        # a dense account with nothing waiting: the metadata is empty
        (processing_data(last_processed=None), {**SETTLED_MARKER, "last_processed": None}),
        (processing_data(latest=None), {**SETTLED_MARKER, "latest_pentest": None}),
        ({"weakness_series_metadata": None, "pentests_page": {"pentests": []}}, None),
        ({"weakness_series_metadata": {}, "pentests_page": None}, None),
        ({"weakness_series_metadata": {}}, None),
    ],
)
def test_processing_marker(data: dict[str, Any], expected: dict[str, Any] | None) -> None:
    assert marker_of(data) == expected


def test_get_processing_marker(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.processing = processing_data(unprocessed=("op-w",))
    assert client.get_processing_marker() == {**SETTLED_MARKER, "unprocessed": ["op-w"]}
    assert fake.marker_checks == 1  # the fake also checks the page_input: newest ETL first, one pentest


@pytest.mark.parametrize(
    "status, body",
    [(403, {"message": "Forbidden"}), (200, {"errors": [{"message": "Not authorized for weakness_series_metadata"}]})],
)
def test_get_processing_marker_failure_gives_none(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]], status: int, body: Any
) -> None:
    fake.queue("CortexXsoarProcessingMarker", status, body)
    assert client.get_processing_marker() is None
    assert any(level == "info" and "series are read anyway" in message for level, message in logs)


@pytest.mark.parametrize(
    "raw, expected",
    [
        (SETTLED_MARKER, SETTLED_MARKER),
        ({**SETTLED_MARKER, "unprocessed": ["op-w", "", 5]}, {**SETTLED_MARKER, "unprocessed": ["op-w"]}),
        (
            {**SETTLED_MARKER, "latest_pentest": None, "last_processed": None},
            {**SETTLED_MARKER, "latest_pentest": None, "last_processed": None},
        ),
        ({**SETTLED_MARKER, "unprocessed": "op-w"}, None),
        ({**SETTLED_MARKER, "latest_pentest": 5}, None),
        ({"latest_pentest": "op-a"}, None),
        ("x", None),
        (None, None),
    ],
)
def test_load_marker(raw: Any, expected: dict[str, Any] | None) -> None:
    assert NodeZero.load_marker(copy.deepcopy(raw)) == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        {"marker": SETTLED_MARKER, "severities": ["HIGH"]},  # no read time
        {"marker": SETTLED_MARKER, "severities": ["HIGH"], "read_at": "soon"},
        {"marker": SETTLED_MARKER, "severities": "HIGH", "read_at": "2026-11-10T11:00:00.000Z"},
        {"marker": {"latest_pentest": 5}, "severities": ["HIGH"], "read_at": "2026-11-10T11:00:00.000Z"},
    ],
)
def test_unreadable_fetch_gate_is_dropped(raw: Any) -> None:
    assert NodeZero.load_fetch_gate(raw) is None


def test_mirror_gate_is_repaired() -> None:
    assert NodeZero.load_mirror_gate({"marker": SETTLED_MARKER, "checked_at": "soon"}) == {
        "marker": SETTLED_MARKER,
        "checked_at": None,
    }
    assert NodeZero.load_mirror_gate({"marker": "x", "checked_at": "2026-11-10T11:00:00.000Z"}) is None
    assert NodeZero.load_mirror_gate(None) is None


WAITING = {**SETTLED_MARKER, "unprocessed": ["op-w"]}


@pytest.mark.parametrize(
    "previous, current, moved",
    [
        (WAITING, WAITING, False),
        ({**WAITING, "unprocessed": ["op-w", "op-x"]}, WAITING, True),  # op-x was processed
        (WAITING, {**WAITING, "unprocessed": ["op-w", "op-x"]}, False),  # op-x waits: its series haven't changed yet
        (WAITING, {**WAITING, "latest_pentest": "op-b 2026-11-10T10:00:00"}, True),
        (WAITING, {**WAITING, "latest_pentest": "op-a 2026-11-10T09:30:00"}, True),  # the same pentest went through ETL again
        (WAITING, {**WAITING, "last_processed": "op-w"}, True),
        # sparse: an older pentest processed out of order leaves the last processed one as it was
        (WAITING, SETTLED_MARKER, True),
        # dense: the metadata is empty before and after, so only the newer ETL shows the processed pentest
        (
            {"latest_pentest": "op-a 2026-11-10T09:00:00", "last_processed": None, "unprocessed": []},
            {"latest_pentest": "op-b 2026-11-10T10:00:00", "last_processed": None, "unprocessed": []},
            True,
        ),
    ],
)
def test_processing_moved(previous: dict[str, Any], current: dict[str, Any], moved: bool) -> None:
    assert NodeZero.processing_moved(previous, current) is moved


@pytest.mark.parametrize(
    "previous, current, last_read, due",
    [
        (SETTLED_MARKER, SETTLED_MARKER, "2026-11-10T11:00:00.000Z", False),
        (None, SETTLED_MARKER, "2026-11-10T11:00:00.000Z", True),  # no complete read with a marker yet
        (SETTLED_MARKER, None, "2026-11-10T11:00:00.000Z", True),  # the check failed
        (SETTLED_MARKER, SETTLED_MARKER, None, True),
        (SETTLED_MARKER, SETTLED_MARKER, "soon", True),
        (SETTLED_MARKER, SETTLED_MARKER, "2026-11-09T12:00:00.000Z", True),  # FULL_READ_INTERVAL ago
        (SETTLED_MARKER, SETTLED_MARKER, "2026-11-09T12:00:00.001Z", False),
        (SETTLED_MARKER, {**SETTLED_MARKER, "last_processed": "op-b"}, "2026-11-10T11:00:00.000Z", True),
    ],
)
def test_read_is_due(previous: Any, current: Any, last_read: Any, due: bool) -> None:
    assert NodeZero.read_is_due(previous, current, last_read, datetime(2026, 11, 10, 12, 0)) is due


def test_fetch_reads_nothing_until_a_pentest_is_processed(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]
) -> None:
    fake.processing = processing_data()
    fake.add_series([make_series(1, "2026-11-09")])
    incidents, last_run = fetch(client, {"version": 2, "cursor_date": "2026-11-09", "page": 1, "created": []})
    assert mirror_ids(incidents) == [finding_path(1)]
    assert last_run["gate"] == {
        "marker": SETTLED_MARKER,
        "severities": DEFAULT_SEVERITIES,
        "read_at": "2026-11-10T12:00:00.000Z",
    }
    fake.add_series([make_series(2, "2026-11-09")])  # in the API, but the marker says no pentest was processed
    incidents, skipped = fetch(client, last_run)
    assert incidents == []
    assert skipped == last_run
    assert len(fake.page_inputs()) == 1
    assert any("this run reads nothing" in message for _, message in logs)
    fake.processing = processing_data(latest=("op-b", "2026-11-10T11:30:00"), last_processed="op-b")
    incidents, last_run = fetch(client, skipped)
    assert mirror_ids(incidents) == [finding_path(2)]
    assert last_run["gate"]["marker"]["latest_pentest"] == "op-b 2026-11-10T11:30:00"


@pytest.mark.parametrize("change", ["newer ETL", "waiting pentest processed", "severities", "a day later", "check failed"])
def test_fetch_reads_when_due(fake: FakeNodeZero, client: NodeZero.Client, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    fake.processing = processing_data(unprocessed=("op-w",))
    _, last_run = fetch(client, {"version": 2, "cursor_date": "2026-11-09", "page": 1, "created": []})
    severities = DEFAULT_SEVERITIES
    if change == "newer ETL":
        fake.processing = processing_data(latest=("op-b", "2026-11-10T11:30:00"), unprocessed=("op-w",))
    elif change == "waiting pentest processed":
        fake.processing = processing_data()
    elif change == "severities":
        severities = ["CRITICAL", "HIGH", "MEDIUM"]
    elif change == "a day later":
        set_now(monkeypatch, NOW + timedelta(days=1))
    else:
        fake.queue("CortexXsoarProcessingMarker", 403, {"message": "Forbidden"})
    fake.add_series([make_series(1, "2026-11-09", severity="MEDIUM"), make_series(2, "2026-11-09")])
    incidents, last_run = fetch(client, last_run, severities=severities)
    assert mirror_ids(incidents) == ([finding_path(1)] if change == "severities" else []) + [finding_path(2)]
    assert (last_run["gate"] is None) is (change == "check failed")  # without a marker, the next run reads too


def test_fetch_tracks_a_pentest_that_starts_waiting_between_reads(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.processing = processing_data()
    _, last_run = fetch(client, {"version": 2, "cursor_date": "2026-11-09", "page": 1, "created": []})
    fake.processing = processing_data(unprocessed=("op-x",))  # waiting: nothing to read yet
    incidents, last_run = fetch(client, last_run)
    assert incidents == []
    assert last_run["gate"]["marker"] == {**SETTLED_MARKER, "unprocessed": ["op-x"]}
    assert last_run["gate"]["read_at"] == "2026-11-10T12:00:00.000Z"  # a skipped run isn't a read
    fake.processing = processing_data()  # op-x processed, out of order: no newer ETL, same last processed pentest
    fake.add_series([make_series(1, "2026-11-09")])
    incidents, _ = fetch(client, last_run)
    assert mirror_ids(incidents) == [finding_path(1)]


def test_fetch_that_stops_before_the_end_of_its_window_reads_again(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.processing = processing_data()
    fake.add_series([make_series(index, "2026-11-09") for index in (1, 2, 3)])
    incidents, last_run = fetch(client, {"version": 2, "cursor_date": "2026-11-09", "page": 1, "created": []}, max_fetch=2)
    assert mirror_ids(incidents) == [finding_path(1), finding_path(2)]
    assert (last_run["page"], last_run["gate"]) == (1, None)  # stopped on page 1 at max_fetch
    incidents, last_run = fetch(client, last_run, max_fetch=2)
    assert mirror_ids(incidents) == [finding_path(3)]
    assert last_run["gate"] is not None


def test_mirror_scan_skips_until_a_pentest_is_processed(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.processing = processing_data()
    fake.add_series([make_series(1, "2026-11-10")], with_weaknesses=False)
    assert mirror_scan(client) == [finding_path(1)]
    fake.series[0]["last_seen_at"] = "2026-11-10T12:05:00Z"  # in the API, but the marker says no pentest was processed
    set_now(monkeypatch, NOW + timedelta(minutes=15))
    assert mirror_scan(client) == []
    assert len(fake.page_inputs("CortexXsoarWeaknessSeriesScan")) == 1
    assert (mirror_run["state"]["scanned_at"], mirror_run["state"]["gate"]) == (
        "2026-11-10T12:00:00.000Z",
        {"marker": SETTLED_MARKER, "checked_at": "2026-11-10T12:15:00.000Z"},
    )
    checks = fake.marker_checks
    set_now(monkeypatch, NOW + timedelta(minutes=30) - timedelta(microseconds=1))
    assert mirror_scan(client) == []
    assert fake.marker_checks == checks  # a skipped check holds off the next one like a scan
    fake.processing = processing_data(latest=("op-b", "2026-11-10T12:20:00"), last_processed="op-b")
    set_now(monkeypatch, NOW + timedelta(minutes=30))
    assert mirror_scan(client) == [finding_path(1)]
    assert mirror_run["state"]["gate"] == {
        "marker": {"latest_pentest": "op-b 2026-11-10T12:20:00", "last_processed": "op-b", "unprocessed": []},
        "checked_at": None,
    }


def test_mirror_scan_runs_a_day_after_the_last_one_without_a_processed_pentest(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.processing = processing_data()
    fake.add_series([make_series(1, "2026-11-10")], with_weaknesses=False)
    mirror_scan(client)
    set_now(monkeypatch, NOW + timedelta(days=1) - timedelta(minutes=15))
    assert mirror_scan(client) == []  # checked, not due
    set_now(monkeypatch, NOW + timedelta(days=1))
    mirror_scan(client)
    assert len(fake.page_inputs("CortexXsoarWeaknessSeriesScan")) == 2


def test_resumed_mirror_scan_continues_without_a_check(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any]
) -> None:
    fake.processing = processing_data()
    gate = {"marker": SETTLED_MARKER, "checked_at": None}
    mirror_run["state"] = {**EMPTY_STATE, "pending": {"page": 2, "since": "2026-11-09"}, "gate": gate}
    fake.add_series([make_series(1, "2026-11-10")], with_weaknesses=False)
    assert mirror_scan(client) == [finding_path(1)]
    assert fake.marker_checks == 0
    assert (mirror_run["state"]["pending"], mirror_run["state"]["gate"]) == (None, gate)  # the marker from the scan's start


def test_mirror_scan_reads_when_the_check_fails(
    fake: FakeNodeZero, client: NodeZero.Client, mirror_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.processing = processing_data()
    fake.add_series([make_series(1, "2026-11-10")], with_weaknesses=False)
    mirror_scan(client)
    fake.series[0]["last_seen_at"] = "2026-11-10T12:05:00Z"
    fake.queue("CortexXsoarProcessingMarker", 403, {"message": "Forbidden"})
    set_now(monkeypatch, NOW + timedelta(minutes=15))
    assert mirror_scan(client) == [finding_path(1)]
    assert mirror_run["state"]["gate"] is None  # so the next check scans too


def test_get_processing_marker_with_an_incomplete_response_gives_none(
    fake: FakeNodeZero, client: NodeZero.Client, logs: list[tuple[str, str]]
) -> None:
    fake.processing = {"weakness_series_metadata": None, "pentests_page": {"pentests": []}}
    assert client.get_processing_marker() is None
    assert any(level == "info" and "lacked the metadata or the pentests" in message for level, message in logs)


def test_fetch_gate_ignores_the_order_severities_are_selected_in(fake: FakeNodeZero, client: NodeZero.Client) -> None:
    fake.processing = processing_data()
    start = {"version": 2, "cursor_date": "2026-11-09", "page": 1, "created": []}
    _, last_run = fetch(client, start, severities=["HIGH", "CRITICAL"])
    assert last_run["gate"]["severities"] == ["CRITICAL", "HIGH"]
    incidents, _ = fetch(client, last_run, severities=["CRITICAL", "HIGH"])
    assert incidents == []
    assert len(fake.page_inputs()) == 1  # the second run read nothing
