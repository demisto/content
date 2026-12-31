import json
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
from CommonServerPython import DemistoException

import DatabricksAuditLogs as integration
from DatabricksAuditLogs import (
    EXCLUDE_ACCOUNT_LEVEL_FILTER,
    MAX_CALLS_PER_RUN,
    WAREHOUSE_ID_MISSING_ERROR,
    build_audit_query,
    build_query_parameters,
    fetch_events,
    format_timestamp,
    get_events_command,
    normalize_base_url,
    parse_json_column,
    row_to_event,
    run_audit_query,
)

# Imported under an alias so pytest does not collect it as a test.
from DatabricksAuditLogs import test_module as run_test_module

COLUMNS = [
    "account_id",
    "workspace_id",
    "version",
    "event_time",
    "event_date",
    "source_ip_address",
    "user_agent",
    "session_id",
    "user_identity",
    "service_name",
    "action_name",
    "request_id",
    "request_params",
    "response",
    "audit_level",
    "event_id",
    "identity_metadata",
]


def make_row(event_time: str, event_id: str) -> list:
    return [
        "acc-1",
        "0",
        "2.0",
        event_time,
        event_time[:10],
        "203.0.113.42",
        "Mozilla/5.0",
        "ephemeral-1",
        '{"email":"analyst@example.com","subject_name":null}',
        "unityCatalog",
        "getMetastoreSummary",
        "req-1",
        '{"workspace_id":"123","metastore_id":"m-1"}',
        '{"status_code":"200","error_message":null,"result":"{}"}',
        "ACCOUNT_LEVEL",
        event_id,
        '{"run_as":"analyst@example.com","run_by":"analyst@example.com"}',
    ]


def succeeded_response(rows: list, next_chunk_index: int | None = None, truncated: bool = False) -> dict:
    result: dict = {"chunk_index": 0, "row_offset": 0, "row_count": len(rows), "data_array": rows}
    if next_chunk_index is not None:
        result["next_chunk_index"] = next_chunk_index
    return {
        "statement_id": "stmt-1",
        "status": {"state": "SUCCEEDED"},
        "manifest": {
            "format": "JSON_ARRAY",
            "schema": {
                "column_count": len(COLUMNS),
                "columns": [{"name": name, "position": i} for i, name in enumerate(COLUMNS)],
            },
            "truncated": truncated,
        },
        "result": result,
    }


def state_response(state: str, error: dict | None = None) -> dict:
    status: dict = {"state": state}
    if error:
        status["error"] = error
    return {"statement_id": "stmt-1", "status": status}


@pytest.fixture(autouse=True)
def no_sleep(mocker):
    return mocker.patch.object(integration.time, "sleep")


@pytest.fixture
def client():
    return MagicMock(spec=integration.Client)


# ---------- helpers ----------


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://dbc-1.cloud.databricks.com/", "https://dbc-1.cloud.databricks.com"),
        ("dbc-1.cloud.databricks.com", "https://dbc-1.cloud.databricks.com"),
        ("  https://adb-1.azuredatabricks.net  ", "https://adb-1.azuredatabricks.net"),
    ],
)
def test_normalize_base_url(url, expected):
    assert normalize_base_url(url) == expected


def test_normalize_base_url_missing():
    with pytest.raises(DemistoException, match="Workspace URL is required"):
        normalize_base_url("")


def test_format_timestamp_milliseconds_utc():
    assert format_timestamp(datetime(2026, 10, 28, 9, 47, 5, 43999, tzinfo=UTC)) == "2026-10-28T09:47:05.043Z"
    assert format_timestamp(datetime(2026, 10, 28, 9, 47, 5)) == "2026-10-28T09:47:05.000Z"


def test_build_audit_query_account_level_filter():
    with_account_level = build_audit_query(100, True)
    without_account_level = build_audit_query(100, False)
    assert EXCLUDE_ACCOUNT_LEVEL_FILTER not in with_account_level
    assert EXCLUDE_ACCOUNT_LEVEL_FILTER in without_account_level
    for query in (with_account_level, without_account_level):
        assert query.startswith("SELECT * FROM system.access.audit WHERE event_date >= :start_date")
        assert "(event_time > :start_time OR (event_time = :start_time AND event_id > :last_event_id))" in query
        assert " AND event_time < :end_time" in query
        assert query.endswith("ORDER BY event_time, event_id LIMIT 100")
    assert without_account_level.index(EXCLUDE_ACCOUNT_LEVEL_FILTER) < without_account_level.index("ORDER BY")


def test_build_query_parameters():
    assert build_query_parameters("2026-10-28T09:49:36.879Z", "evt-9", "2026-10-28T09:50:36.879Z") == [
        {"name": "start_date", "value": "2026-10-28", "type": "DATE"},
        {"name": "start_time", "value": "2026-10-28T09:49:36.879Z", "type": "TIMESTAMP"},
        {"name": "last_event_id", "value": "evt-9", "type": "STRING"},
        {"name": "end_time", "value": "2026-10-28T09:50:36.879Z", "type": "TIMESTAMP"},
    ]


@pytest.mark.parametrize(
    "value, expected",
    [
        ('{"a":"1"}', {"a": "1"}),
        ("[1, 2]", [1, 2]),
        ("123", "123"),
        ("plain", "plain"),
        ("{not json", "{not json"),
        (None, None),
    ],
)
def test_parse_json_column(value, expected):
    assert parse_json_column(value) == expected


def test_row_to_event_parses_struct_columns():
    event = row_to_event(COLUMNS, make_row("2026-10-28T09:47:05.043Z", "evt-1"))
    assert event["event_id"] == "evt-1"
    assert event["user_identity"] == {"email": "analyst@example.com", "subject_name": None}
    assert event["request_params"] == {"workspace_id": "123", "metastore_id": "m-1"}
    assert event["response"] == {"status_code": "200", "error_message": None, "result": {}}
    assert event["identity_metadata"]["run_as"] == "analyst@example.com"
    assert event["workspace_id"] == "0"


def test_row_to_event_keeps_non_json_result():
    row = make_row("2026-10-28T09:47:05.043Z", "evt-1")
    row[COLUMNS.index("response")] = json.dumps({"status_code": "200", "result": "done"})
    assert row_to_event(COLUMNS, row)["response"]["result"] == "done"


# ---------- run_audit_query (submit / poll / chunks / budget) ----------


def test_run_audit_query_inline_success(client):
    rows = [make_row("2026-10-28T09:47:05.043Z", "evt-1")]
    client.execute_sql_statement.return_value = succeeded_response(rows)

    result = run_audit_query(client, "wh-1", "SELECT 1", [])

    assert result.completed
    assert result.columns == COLUMNS
    assert result.rows == rows
    client.get_sql_statement_status.assert_not_called()
    client.get_sql_result_chunk.assert_not_called()
    body_args = client.execute_sql_statement.call_args.args
    assert body_args == ("wh-1", "SELECT 1", [])


def test_run_audit_query_polls_until_succeeded(client, no_sleep):
    rows = [make_row("2026-10-28T09:47:05.043Z", "evt-1")]
    client.execute_sql_statement.return_value = state_response("PENDING")
    client.get_sql_statement_status.side_effect = [state_response("RUNNING"), succeeded_response(rows)]

    result = run_audit_query(client, "wh-1", "SELECT 1", [])

    assert result.completed
    assert result.rows == rows
    assert client.get_sql_statement_status.call_count == 2
    assert no_sleep.call_count == 2


def test_run_audit_query_cancels_when_budget_used_while_pending(client):
    client.execute_sql_statement.return_value = state_response("PENDING")
    client.get_sql_statement_status.return_value = state_response("RUNNING")

    result = run_audit_query(client, "wh-1", "SELECT 1", [])

    assert not result.completed
    assert result.rows == []
    # 1 submit + 8 polls = the full budget; then the reserved cancel call.
    assert client.get_sql_statement_status.call_count == MAX_CALLS_PER_RUN - 1
    client.cancel_sql_statement.assert_called_once_with("stmt-1")


def test_run_audit_query_cancel_failure_is_swallowed(client):
    client.execute_sql_statement.return_value = state_response("PENDING")
    client.get_sql_statement_status.return_value = state_response("RUNNING")
    client.cancel_sql_statement.side_effect = Exception("boom")

    assert not run_audit_query(client, "wh-1", "SELECT 1", []).completed


@pytest.mark.parametrize("state", ["FAILED", "CANCELED", "CLOSED"])
def test_run_audit_query_terminal_failure_raises(client, state):
    client.execute_sql_statement.return_value = state_response(
        state, error={"error_code": "PERMISSION_DENIED", "message": "User does not have SELECT on system.access.audit"}
    )

    with pytest.raises(DemistoException, match=f"ended in state {state}.*PERMISSION_DENIED"):
        run_audit_query(client, "wh-1", "SELECT 1", [])
    client.cancel_sql_statement.assert_not_called()


def test_run_audit_query_downloads_all_chunks(client):
    first = [make_row("2026-10-28T09:47:05.043Z", "evt-1")]
    second = [make_row("2026-10-28T09:47:06.000Z", "evt-2")]
    third = [make_row("2026-10-28T09:47:07.000Z", "evt-3")]
    client.execute_sql_statement.return_value = succeeded_response(first, next_chunk_index=1)
    client.get_sql_result_chunk.side_effect = [
        {"chunk_index": 1, "data_array": second, "next_chunk_index": 2},
        {"chunk_index": 2, "data_array": third},
    ]

    result = run_audit_query(client, "wh-1", "SELECT 1", [])

    assert result.rows == first + second + third
    assert [c.args for c in client.get_sql_result_chunk.call_args_list] == [("stmt-1", 1), ("stmt-1", 2)]


def test_run_audit_query_stops_chunks_at_budget(client):
    rows = [make_row("2026-10-28T09:47:05.043Z", "evt-0")]
    client.execute_sql_statement.return_value = succeeded_response(rows, next_chunk_index=1)
    client.get_sql_result_chunk.side_effect = [
        {"chunk_index": i, "data_array": [make_row("2026-10-28T09:47:05.043Z", f"evt-{i}")], "next_chunk_index": i + 1}
        for i in range(1, 20)
    ]

    result = run_audit_query(client, "wh-1", "SELECT 1", [])

    assert result.completed
    assert client.get_sql_result_chunk.call_count == MAX_CALLS_PER_RUN - 1
    assert len(result.rows) == MAX_CALLS_PER_RUN
    client.cancel_sql_statement.assert_not_called()


def test_run_audit_query_budget_shared_between_polls_and_chunks(client):
    client.execute_sql_statement.return_value = state_response("PENDING")
    statuses = [state_response("RUNNING")] * 5 + [succeeded_response([make_row("2026-10-28T09:47:05.043Z", "evt-0")], 1)]
    client.get_sql_statement_status.side_effect = statuses
    client.get_sql_result_chunk.side_effect = [
        {"data_array": [make_row("2026-10-28T09:47:05.043Z", f"evt-{i}")], "next_chunk_index": i + 1} for i in range(1, 10)
    ]

    run_audit_query(client, "wh-1", "SELECT 1", [])

    # 1 submit + 6 polls leaves 2 calls for chunks.
    assert client.get_sql_result_chunk.call_count == MAX_CALLS_PER_RUN - 1 - len(statuses)


def test_run_audit_query_truncated_keeps_rows(client):
    rows = [make_row("2026-10-28T09:47:05.043Z", "evt-1")]
    client.execute_sql_statement.return_value = succeeded_response(rows, truncated=True)

    result = run_audit_query(client, "wh-1", "SELECT 1", [])

    assert result.completed
    assert result.rows == rows


def test_run_audit_query_no_rows(client):
    response = succeeded_response([])
    response["result"] = {"chunk_index": 0, "row_count": 0}
    client.execute_sql_statement.return_value = response

    result = run_audit_query(client, "wh-1", "SELECT 1", [])

    assert result.completed
    assert result.rows == []


# ---------- fetch_events (checkpoint) ----------


def freeze_now(mocker, now: datetime) -> None:
    mocker.patch.object(integration, "datetime", wraps=datetime)
    integration.datetime.now.return_value = now


def test_fetch_events_first_fetch(client, mocker):
    """The first fetch reads [now - 16 minutes, now - 15 minutes)."""
    freeze_now(mocker, datetime(2026, 10, 28, 10, 5, 36, 879000, tzinfo=UTC))
    rows = [make_row("2026-10-28T09:49:40.000Z", "evt-1"), make_row("2026-10-28T09:49:41.000Z", "evt-2")]
    client.execute_sql_statement.return_value = succeeded_response(rows)

    events, next_run = fetch_events(client, "wh-1", 10000, False, {})

    assert [e["event_id"] for e in events] == ["evt-1", "evt-2"]
    assert next_run == {"last_event_time": "2026-10-28T09:49:41.000Z", "last_event_id": "evt-2"}
    _, statement, parameters = client.execute_sql_statement.call_args.args
    assert statement.endswith("LIMIT 10000")
    assert EXCLUDE_ACCOUNT_LEVEL_FILTER in statement
    assert parameters == build_query_parameters("2026-10-28T09:49:36.879Z", "", "2026-10-28T09:50:36.879Z")


def test_fetch_events_resumes_from_checkpoint(client, mocker):
    """The next fetch reads from the checkpoint to now - 15 minutes."""
    freeze_now(mocker, datetime(2026, 10, 28, 10, 6, 0, tzinfo=UTC))
    client.execute_sql_statement.return_value = succeeded_response([make_row("2026-10-28T09:49:41.000Z", "evt-3")])
    last_run = {"last_event_time": "2026-10-28T09:49:41.000Z", "last_event_id": "evt-2"}

    events, next_run = fetch_events(client, "wh-1", 2, True, last_run)

    _, statement, parameters = client.execute_sql_statement.call_args.args
    assert parameters == build_query_parameters("2026-10-28T09:49:41.000Z", "evt-2", "2026-10-28T09:51:00.000Z")
    assert EXCLUDE_ACCOUNT_LEVEL_FILTER not in statement
    assert statement.endswith("LIMIT 2")
    assert next_run == {"last_event_time": "2026-10-28T09:49:41.000Z", "last_event_id": "evt-3"}


def test_fetch_events_no_events_saves_window_end(client, mocker):
    """An empty fetch moves the checkpoint to the window end (now - 15 minutes), not to now."""
    freeze_now(mocker, datetime(2026, 10, 28, 10, 7, 0, 500000, tzinfo=UTC))
    client.execute_sql_statement.return_value = succeeded_response([])
    last_run = {"last_event_time": "2026-10-28T09:49:41.000Z", "last_event_id": "evt-2"}

    events, next_run = fetch_events(client, "wh-1", 10, False, last_run)

    assert events == []
    assert next_run == {"last_event_time": "2026-10-28T09:52:00.500Z", "last_event_id": ""}


def test_fetch_events_first_fetch_no_events_saves_window_end(client, mocker):
    """An empty first fetch saves its window end, and the next fetch starts from it."""
    client.execute_sql_statement.return_value = succeeded_response([])

    freeze_now(mocker, datetime(2026, 10, 28, 10, 5, 0, tzinfo=UTC))
    events, next_run = fetch_events(client, "wh-1", 10, False, {})
    assert events == []
    assert next_run == {"last_event_time": "2026-10-28T09:50:00.000Z", "last_event_id": ""}
    assert client.execute_sql_statement.call_args.args[2] == build_query_parameters(
        "2026-10-28T09:49:00.000Z", "", "2026-10-28T09:50:00.000Z"
    )

    integration.datetime.now.return_value = datetime(2026, 10, 28, 10, 6, 0, tzinfo=UTC)
    fetch_events(client, "wh-1", 10, False, next_run)
    assert client.execute_sql_statement.call_args.args[2] == build_query_parameters(
        "2026-10-28T09:50:00.000Z", "", "2026-10-28T09:51:00.000Z"
    )


def test_fetch_events_late_row_is_read_after_lag(client, mocker):
    """A row written 14 minutes after its event_time is still inside the next window, because the window ends 15 minutes ago."""
    client.execute_sql_statement.return_value = succeeded_response([])
    freeze_now(mocker, datetime(2026, 10, 28, 10, 5, 0, tzinfo=UTC))
    _, next_run = fetch_events(client, "wh-1", 10, False, {})
    assert next_run["last_event_time"] == "2026-10-28T09:50:00.000Z"

    # An event at 09:50:30 lands in the table at 10:04:30 (14 minutes late); the fetch at 10:06 reads up to 09:51.
    client.execute_sql_statement.return_value = succeeded_response([make_row("2026-10-28T09:50:30.000Z", "evt-late")])
    integration.datetime.now.return_value = datetime(2026, 10, 28, 10, 6, 0, tzinfo=UTC)
    events, next_run = fetch_events(client, "wh-1", 10, False, next_run)

    parameters = client.execute_sql_statement.call_args.args[2]
    assert parameters == build_query_parameters("2026-10-28T09:50:00.000Z", "", "2026-10-28T09:51:00.000Z")
    assert [e["event_id"] for e in events] == ["evt-late"]
    assert next_run == {"last_event_time": "2026-10-28T09:50:30.000Z", "last_event_id": "evt-late"}


def test_fetch_events_no_events_never_moves_checkpoint_backwards(client, mocker):
    freeze_now(mocker, datetime(2026, 10, 28, 9, 0, 0, tzinfo=UTC))
    client.execute_sql_statement.return_value = succeeded_response([])
    last_run = {"last_event_time": "2026-10-28T09:49:41.000Z", "last_event_id": "evt-2"}

    _, next_run = fetch_events(client, "wh-1", 10, False, last_run)

    assert next_run == last_run


def test_fetch_events_not_completed_leaves_checkpoint(client):
    client.execute_sql_statement.return_value = state_response("PENDING")
    client.get_sql_statement_status.return_value = state_response("RUNNING")
    last_run = {"last_event_time": "2026-10-28T09:49:41.000Z", "last_event_id": "evt-2"}

    events, next_run = fetch_events(client, "wh-1", 10, False, last_run)

    assert events == []
    assert next_run is last_run


def test_fetch_events_failed_statement_raises(client):
    client.execute_sql_statement.return_value = state_response("FAILED", error={"message": "no warehouse"})
    with pytest.raises(DemistoException):
        fetch_events(client, "wh-1", 10, False, {"last_event_time": "2026-10-28T09:49:41.000Z", "last_event_id": "x"})


def test_fetch_events_requires_warehouse_id(client):
    with pytest.raises(DemistoException, match="Warehouse ID is required"):
        fetch_events(client, "", 10, False, {})
    client.execute_sql_statement.assert_not_called()


def test_add_fields_to_events():
    events = [row_to_event(COLUMNS, make_row("2026-10-28T09:47:05.043Z", "evt-1"))]
    integration.add_fields_to_events(events)
    assert events[0]["_time"] == "2026-10-28T09:47:05.043Z"
    assert events[0]["_source_log_type"] == "audit"


# ---------- commands ----------


def test_get_events_command(client, mocker):
    send = mocker.patch.object(integration, "send_events_to_xsiam")
    client.execute_sql_statement.return_value = succeeded_response([make_row("2026-10-28T09:47:05.043Z", "evt-1")])

    result = get_events_command(
        client, "wh-1", True, {"limit": "5", "start_time": "2026-10-28T09:00:00Z", "end_time": "2026-10-28T09:30:00Z"}
    )

    assert "Databricks Audit Events" in result.readable_output
    assert "evt-1" in result.readable_output
    assert result.raw_response[0]["event_id"] == "evt-1"
    _, statement, parameters = client.execute_sql_statement.call_args.args
    assert statement == build_audit_query(5, True)
    assert parameters == build_query_parameters("2026-10-28T09:00:00.000Z", "", "2026-10-28T09:30:00.000Z")
    send.assert_not_called()


def test_get_events_command_default_window_matches_first_fetch(client, mocker):
    """Without time arguments, get-events reads the same query and window as the first fetch.

    The window is [now - 16 minutes, now - 15 minutes).
    """
    freeze_now(mocker, datetime(2026, 10, 28, 10, 5, 36, 879000, tzinfo=UTC))
    client.execute_sql_statement.return_value = succeeded_response([])

    get_events_command(client, "wh-1", False, {"limit": "10000"})
    get_events_call = client.execute_sql_statement.call_args.args
    fetch_events(client, "wh-1", 10000, False, {})
    fetch_call = client.execute_sql_statement.call_args.args

    assert get_events_call == fetch_call
    assert get_events_call[2] == build_query_parameters("2026-10-28T09:49:36.879Z", "", "2026-10-28T09:50:36.879Z")


def test_get_events_command_only_start_time(client, mocker):
    """end_time defaults to now - 15 minutes when only start_time is given."""
    freeze_now(mocker, datetime(2026, 10, 28, 10, 5, 0, tzinfo=UTC))
    client.execute_sql_statement.return_value = succeeded_response([])

    get_events_command(client, "wh-1", False, {"start_time": "2026-10-28T09:00:00Z"})

    parameters = client.execute_sql_statement.call_args.args[2]
    assert parameters == build_query_parameters("2026-10-28T09:00:00.000Z", "", "2026-10-28T09:50:00.000Z")


def test_get_events_command_push(client, mocker):
    send = mocker.patch.object(integration, "send_events_to_xsiam")
    client.execute_sql_statement.return_value = succeeded_response([make_row("2026-10-28T09:47:05.043Z", "evt-1")])

    get_events_command(client, "wh-1", False, {"should_push_events": "true"})

    send.assert_called_once()
    assert send.call_args.kwargs["vendor"] == "databricks"
    assert send.call_args.kwargs["product"] == "databricks"
    assert send.call_args.kwargs["events"][0]["_time"] == "2026-10-28T09:47:05.043Z"
    statement = client.execute_sql_statement.call_args.args[1]
    assert statement.endswith("LIMIT 10")


def test_get_events_command_not_completed(client):
    client.execute_sql_statement.return_value = state_response("PENDING")
    client.get_sql_statement_status.return_value = state_response("PENDING")

    result = get_events_command(client, "wh-1", False, {})

    assert "did not finish in time" in result.readable_output


def test_get_events_command_requires_warehouse_id(client):
    with pytest.raises(DemistoException, match="Warehouse ID is required"):
        get_events_command(client, "", False, {})


def test_test_module_runs_fetch_query_for_one_event(client, mocker):
    """test-module runs the fetch query for 1 event in the first-fetch window; no events is fine."""
    freeze_now(mocker, datetime(2026, 10, 28, 10, 5, 36, 879000, tzinfo=UTC))
    client.execute_sql_statement.return_value = succeeded_response([])

    assert run_test_module(client, "wh-1", False) == "ok"

    _, statement, parameters = client.execute_sql_statement.call_args.args
    assert statement == build_audit_query(1, False)
    assert parameters == build_query_parameters("2026-10-28T09:49:36.879Z", "", "2026-10-28T09:50:36.879Z")


def test_test_module_cold_warehouse_fails_after_one_call(client):
    """A query still running after the submit call is cancelled, not polled, and the test fails."""
    client.execute_sql_statement.return_value = state_response("PENDING")

    with pytest.raises(DemistoException) as e:
        run_test_module(client, "wh-1", False)

    assert str(e.value) == integration.WAREHOUSE_NOT_READY_ERROR
    client.get_sql_statement_status.assert_not_called()
    client.cancel_sql_statement.assert_called_once()


def test_test_module_query_error_fails(client):
    client.execute_sql_statement.side_effect = DemistoException("Error in API call [404] - Not Found")
    with pytest.raises(DemistoException, match="404"):
        run_test_module(client, "wh-1", False)


def test_test_module_missing_warehouse(client):
    with pytest.raises(DemistoException) as e:
        run_test_module(client, "", False)
    assert str(e.value) == WAREHOUSE_ID_MISSING_ERROR
    client.execute_sql_statement.assert_not_called()


def test_client_request_shapes(mocker):
    client = integration.Client(base_url="https://dbc-1.cloud.databricks.com", verify=True, proxy=False)
    http = mocker.patch.object(client, "_http_request", return_value={})

    client.execute_sql_statement("wh-1", "SELECT 1", [{"name": "a"}])
    method, suffix = http.call_args.args
    body = http.call_args.kwargs["json_data"]
    assert (method, suffix) == ("POST", "/api/2.0/sql/statements")
    assert body == {
        "warehouse_id": "wh-1",
        "statement": "SELECT 1",
        "parameters": [{"name": "a"}],
        "byte_limit": 16000000,
        "disposition": "INLINE",
        "format": "JSON_ARRAY",
        "wait_timeout": "50s",
        "on_wait_timeout": "CONTINUE",
    }

    client.get_sql_statement_status("s1")
    assert http.call_args.args == ("GET", "/api/2.0/sql/statements/s1")
    client.get_sql_result_chunk("s1", 2)
    assert http.call_args.args == ("GET", "/api/2.0/sql/statements/s1/result/chunks/2")
    client.cancel_sql_statement("s1")
    assert http.call_args.args == ("POST", "/api/2.0/sql/statements/s1/cancel")


""" ConnectUs (UCP) authentication """


def test_client_sets_no_auth_header():
    """BaseClient injects the brokered token per request; the client must not set its own header."""
    client = integration.Client(base_url="https://dbc-1.cloud.databricks.com", verify=True, proxy=False)
    assert "Authorization" not in client._headers
    assert client._headers["Accept"] == "application/json"


def test_client_sets_auth_header_with_api_key():
    """Instances created from the integration settings send their own token."""
    client = integration.Client(base_url="https://dbc-1.cloud.databricks.com", verify=True, proxy=False, api_key="dapi-1")
    assert client._headers["Authorization"] == "Bearer dapi-1"


@pytest.mark.parametrize(
    "credentials, expected",
    [
        ({"identifier": "", "password": "dapi-1"}, "dapi-1"),
        ({"password": "  dapi-1  "}, "dapi-1"),
        ("dapi-1", "dapi-1"),
    ],
)
def test_get_personal_access_token(credentials, expected):
    assert integration.get_personal_access_token({"credentials": credentials}) == expected


@pytest.mark.parametrize("params", [{}, {"credentials": None}, {"credentials": {"password": ""}}, {"credentials": {}}])
def test_get_personal_access_token_missing(params):
    with pytest.raises(DemistoException, match="Personal Access Token is required"):
        integration.get_personal_access_token(params)


def test_client_selects_profile_by_sub_capability():
    client = integration.Client(base_url="https://dbc-1.cloud.databricks.com", verify=True, proxy=False)
    assert client._resolve_ucp_capability() == ("log-collection", "log-collection_databricks-audit-logs")


def _run_main(mocker, command, params, use_ucp=True):
    mocker.patch.object(integration, "should_use_ucp_auth", return_value=use_ucp)
    mocker.patch.object(integration.demisto, "params", return_value=params)
    mocker.patch.object(integration.demisto, "args", return_value={})
    mocker.patch.object(integration.demisto, "command", return_value=command)
    mocker.patch.object(integration.demisto, "error")  # main() logs the traceback on failure
    mocker.patch.object(integration.Client, "execute_sql_statement", return_value=succeeded_response([]))
    results = mocker.patch.object(integration, "return_results")
    error = mocker.patch.object(integration, "return_error")
    integration.main()
    return results, error


BASE_PARAMS = {"url": "https://dbc-1.cloud.databricks.com", "warehouse_id": "wh-1", "isFetchEvents": True}


def test_main_test_module_under_ucp(mocker):
    results, error = _run_main(mocker, "test-module", dict(BASE_PARAMS))
    error.assert_not_called()
    results.assert_called_once_with("ok")


def test_main_under_ucp_ignores_credentials_param(mocker):
    """Connector instances use the brokered token, even if a stale credentials value is present."""
    client_init = mocker.spy(integration.Client, "__init__")
    params = dict(BASE_PARAMS, credentials={"password": "stale"})
    results, error = _run_main(mocker, "test-module", params)
    error.assert_not_called()
    results.assert_called_once_with("ok")
    assert client_init.call_args.kwargs["api_key"] is None


def test_main_without_ucp_uses_credentials_param(mocker):
    """Instances created from the integration settings authenticate with the token in the credentials param."""
    client_init = mocker.spy(integration.Client, "__init__")
    params = dict(BASE_PARAMS, credentials={"identifier": "", "password": "dapi-1"})
    results, error = _run_main(mocker, "test-module", params, use_ucp=False)
    error.assert_not_called()
    results.assert_called_once_with("ok")
    assert client_init.call_args.kwargs["api_key"] == "dapi-1"


def test_main_without_ucp_requires_token(mocker):
    """Outside the connector, a missing token fails every command with a message that names both options."""
    results, error = _run_main(mocker, "test-module", dict(BASE_PARAMS), use_ucp=False)
    results.assert_not_called()
    assert integration.TOKEN_MISSING_ERROR in error.call_args.args[0]


def test_main_handles_none_params(mocker):
    """ConnectUs sends unfilled fields as None, not ""."""
    params = {
        "url": "https://dbc-1.cloud.databricks.com",
        "warehouse_id": "wh-1",
        "insecure": None,
        "proxy": None,
        "max_events_per_fetch": None,
        "collect_account_level_events": None,
        "isFetchEvents": None,
    }
    results, error = _run_main(mocker, "test-module", params)
    error.assert_not_called()
    results.assert_called_once_with("ok")


# ---------- client retries ----------


@pytest.fixture
def real_client():
    return integration.Client(base_url="https://example.cloud.databricks.com", verify=True, proxy=False, api_key="token")


def test_submit_retries_only_when_not_accepted(real_client, mocker):
    """The submit call retries only 429/503, so a statement Databricks accepted is never submitted twice."""
    http_request = mocker.patch.object(integration.BaseClient, "_http_request", return_value={"statement_id": "s1"})

    real_client.execute_sql_statement("wh", "SELECT 1", [])

    kwargs = http_request.call_args.kwargs
    assert kwargs["retries"] == integration.RETRIES
    assert kwargs["status_list_to_retry"] == [429, 503]
    assert kwargs["backoff_factor"] == integration.BACKOFF_FACTOR


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.get_sql_statement_status("s1"),
        lambda c: c.get_sql_result_chunk("s1", 1),
        lambda c: c.cancel_sql_statement("s1"),
    ],
)
def test_poll_chunk_and_cancel_retry_throttling_and_server_errors(real_client, mocker, call):
    http_request = mocker.patch.object(integration.BaseClient, "_http_request", return_value={})

    call(real_client)

    kwargs = http_request.call_args.kwargs
    assert kwargs["retries"] == integration.RETRIES
    assert kwargs["status_list_to_retry"] == [429, 500, 502, 503, 504]
    assert kwargs["backoff_factor"] == integration.BACKOFF_FACTOR


def test_retries_exhausted_raises_and_keeps_checkpoint(real_client, mocker):
    """When retries run out, the error propagates out of fetch, so the checkpoint is not advanced."""
    mocker.patch.object(integration.BaseClient, "_http_request", side_effect=DemistoException("Error in API call [429]"))

    with pytest.raises(DemistoException, match="429"):
        fetch_events(real_client, "wh", 100, False, {})


# ---------- main(): fetch-events ----------

FETCHED_EVENTS = [{"event_time": "2026-12-28T10:00:00.000Z", "event_id": "e1"}]
NEXT_RUN = {"last_event_time": "2026-12-28T10:00:00.000Z", "last_event_id": "e1"}


def _run_fetch_events(mocker, send_side_effect=None):
    """Run main() with fetch-events, recording the order of the send and setLastRun calls."""
    mocker.patch.object(integration, "fetch_events", return_value=([dict(e) for e in FETCHED_EVENTS], dict(NEXT_RUN)))
    mocker.patch.object(integration.demisto, "getLastRun", return_value={})
    calls = MagicMock()
    calls.send.side_effect = send_side_effect
    mocker.patch.object(integration, "send_events_to_xsiam", calls.send)
    mocker.patch.object(integration.demisto, "setLastRun", calls.set_last_run)
    _, error = _run_main(mocker, "fetch-events", dict(BASE_PARAMS))
    return calls, error


def test_main_fetch_events_saves_checkpoint_after_send(mocker):
    calls, error = _run_fetch_events(mocker)

    error.assert_not_called()
    assert [name for name, _, _ in calls.mock_calls] == ["send", "set_last_run"]
    sent = calls.send.call_args.kwargs
    assert sent["events"][0]["_time"] == FETCHED_EVENTS[0]["event_time"]
    assert sent["vendor"] == integration.VENDOR
    assert sent["product"] == integration.PRODUCT
    calls.set_last_run.assert_called_once_with(NEXT_RUN)


def test_main_fetch_events_send_failure_keeps_checkpoint(mocker):
    calls, error = _run_fetch_events(mocker, send_side_effect=DemistoException("send failed"))

    calls.set_last_run.assert_not_called()
    assert "send failed" in error.call_args.args[0]


# ---------- review: errors, limit and late rows ----------


@pytest.mark.parametrize("failing_call", ["get_sql_statement_status", "get_sql_result_chunk"])
def test_fetch_events_api_error_propagates_and_keeps_checkpoint(client, failing_call):
    """An API error while polling or downloading a chunk propagates, so main() never saves a new checkpoint."""
    rows = [make_row("2026-10-28T09:50:00.000Z", "evt-1")]
    if failing_call == "get_sql_statement_status":
        client.execute_sql_statement.return_value = state_response("PENDING")
    else:
        client.execute_sql_statement.return_value = succeeded_response(rows, next_chunk_index=1)
    getattr(client, failing_call).side_effect = DemistoException("Error in API call [500]")
    last_run = {"last_event_time": "2026-10-28T09:49:41.000Z", "last_event_id": "evt-0"}

    with pytest.raises(DemistoException, match="500"):
        fetch_events(client, "wh-1", 10, False, last_run)

    assert last_run == {"last_event_time": "2026-10-28T09:49:41.000Z", "last_event_id": "evt-0"}


@pytest.mark.parametrize("limit", ["0", "-1"])
def test_get_events_command_non_positive_limit_raises(client, limit):
    with pytest.raises(DemistoException, match="positive number"):
        get_events_command(client, "wh-1", False, {"limit": limit})
    client.execute_sql_statement.assert_not_called()


def test_fetch_events_row_later_than_lag_is_not_collected(client, mocker):
    """Accepted limitation: a row written more than 15 minutes after its event_time is behind the checkpoint."""
    # The fetch at 10:05 reads [09:49, 09:50) and finds nothing, so the checkpoint moves to 09:50.
    client.execute_sql_statement.return_value = succeeded_response([])
    freeze_now(mocker, datetime(2026, 10, 28, 10, 5, 0, tzinfo=UTC))
    _, next_run = fetch_events(client, "wh-1", 10, False, {})
    assert next_run["last_event_time"] == "2026-10-28T09:50:00.000Z"

    # An event at 09:49:30 lands in the table at 10:05:30 (16 minutes late). The next fetch starts after 09:50,
    # so the query never asks for it.
    integration.datetime.now.return_value = datetime(2026, 10, 28, 10, 6, 0, tzinfo=UTC)
    fetch_events(client, "wh-1", 10, False, next_run)

    parameters = client.execute_sql_statement.call_args.args[2]
    assert parameters == build_query_parameters("2026-10-28T09:50:00.000Z", "", "2026-10-28T09:51:00.000Z")
