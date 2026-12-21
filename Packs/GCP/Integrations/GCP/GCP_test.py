import ast
import io
import base64
import json
import pytest
from google.oauth2.credentials import Credentials
from unittest.mock import MagicMock
import os
import re
import yaml
import demistomock as demisto
from CommonServerPython import DemistoException


def util_load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.loads(f.read())


QUICK_ACTION_SUFFIX = "-quick-action"
_INTEGRATION_DIR = os.path.dirname(os.path.abspath(__file__))
_YML_PATH = os.path.join(_INTEGRATION_DIR, "GCP.yml")
_PY_PATH = os.path.join(_INTEGRATION_DIR, "GCP.py")

# The integration sources are read (and the YML parsed) once at import time, so the
# checks below do not re-read them from disk for every test.
with open(_PY_PATH, encoding="utf-8") as _py_file:
    _PY_SOURCE = _py_file.read()
with open(_YML_PATH, encoding="utf-8") as _yml_file:
    _YML = yaml.safe_load(_yml_file)

# The .py is parsed into an AST exactly once and every structural check below
# reuses this tree, so the file is never re-parsed per test.
_PY_TREE = ast.parse(_PY_SOURCE)

# Platform-standard arguments that are resolved centrally (via get_credentials /
# the integration configuration) rather than read with args.get(...) inside each
# command handler. They are exempt from the per-handler verbatim arg check.
PLATFORM_STANDARD_ARGS = {"project_id", "account_id", "identifier"}

# Output prefixes populated by the platform itself rather than by an
# outputs_prefix in the handler. Commands that return a War Room file entry
# (via file_result_existing_file / fileResult) declare File.* outputs in the YML,
# but the entry is built by the platform, so no handler prefix exists to match.
PLATFORM_STANDARD_OUTPUT_PREFIXES = {"File"}

# Polling arguments consumed by the @polling_function decorator (and the shared
# polling-args validation helper) rather than by the handler body itself. They are
# exempt from the per-handler verbatim arg check.
POLLING_STANDARD_ARGS = {"interval_in_seconds", "polling_timeout", "hide_polling_output"}


def test_parse_firewall_rule_valid_input():
    """
    Given: A valid firewall rule string with multiple rules
    When: parse_firewall_rule is called
    Then: The function returns a correctly parsed list of dictionaries
    """
    from GCP import parse_firewall_rule

    input_str = "ipprotocol=tcp,ports=80,443;ipprotocol=udp,ports=53"
    expected = [{"IPProtocol": "tcp", "ports": ["80", "443"]}, {"IPProtocol": "udp", "ports": ["53"]}]

    result = parse_firewall_rule(input_str)
    assert result == expected


def test_parse_firewall_rule_invalid_input():
    """
    Given: An invalid firewall rule string
    When: parse_firewall_rule is called
    Then: The function raises a ValueError with appropriate message
    """
    from GCP import parse_firewall_rule

    input_str = "invalid=format"
    with pytest.raises(ValueError) as e:
        parse_firewall_rule(input_str)

    assert "Could not parse field" in str(e.value)
    assert "Please make sure you provided like so" in str(e.value)


def test_parse_metadata_items_valid_input():
    """
    Given: A valid metadata items string with multiple items
    When: parse_metadata_items is called
    Then: The function returns a correctly parsed list of dictionaries
    """
    from GCP import parse_metadata_items

    input_str = "key=enable-oslogin,value=true;key=serial-port-enable,value=false"
    expected = [{"key": "enable-oslogin", "value": "true"}, {"key": "serial-port-enable", "value": "false"}]

    result = parse_metadata_items(input_str)
    assert result == expected


def test_parse_metadata_items_invalid_input():
    """
    Given: An invalid metadata items string
    When: parse_metadata_items is called
    Then: The function raises a ValueError with appropriate message
    """
    from GCP import parse_metadata_items

    input_str = "wrong=format"
    with pytest.raises(ValueError) as e:
        parse_metadata_items(input_str)

    assert "Could not parse field" in str(e.value)
    assert "Please make sure you provided like so: key=abc,value=123" in str(e.value)


def test_compute_firewall_patch_edge_cases(mocker):
    """
    Given: Valid credentials with empty and complex arguments for a firewall rule update
    When: compute_firewall_patch is called with boolean and list conversions
    Then: The function handles data transformations correctly and builds proper requests
    """
    from GCP import compute_firewall_patch

    # Mock credentials
    mock_creds = mocker.MagicMock()

    # Set up mocks
    mock_compute = mocker.MagicMock()
    mock_firewalls = mocker.MagicMock()
    mock_patch = mocker.MagicMock()

    mock_compute.firewalls.return_value = mock_firewalls
    mock_firewalls.patch.return_value = mock_patch
    mock_patch.execute.return_value = {"id": "operation-123", "status": "RUNNING"}

    # Mock the build function
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="mocked markdown")

    # Test case 1: Empty configuration
    empty_args = {"project_id": "test-project", "resource_name": "fw-rule"}

    compute_firewall_patch(mock_creds, empty_args)

    # Should call with empty config
    mock_firewalls.patch.assert_called_with(project="test-project", firewall="fw-rule", body={})

    # Reset mock for next test
    mock_firewalls.patch.reset_mock()

    # Test case 2: Boolean conversions and special fields
    bool_args = {
        "project_id": "test-project",
        "resource_name": "fw-rule",
        "disabled": "true",  # String boolean that should be converted
        "logConfigEnable": "false",  # Another string boolean
        "sourceTags": "single-tag",  # Single item that should become a list
        "allowed": "ipprotocol=all,ports=*",  # Special format for allowed
    }

    result = compute_firewall_patch(mock_creds, bool_args)

    # Get the body passed to patch
    called_with = mock_firewalls.patch.call_args[1]["body"]

    # Verify boolean conversions
    assert called_with["disabled"] is True
    assert called_with["logConfig"]["enable"] is False

    # Verify list conversions
    assert called_with["sourceTags"] == ["single-tag"]

    # Verify allowed rules parsing
    assert called_with["allowed"] == [{"IPProtocol": "all", "ports": ["*"]}]

    mock_firewalls.patch.assert_called_once()
    assert result.outputs_prefix == "GCP.Compute.Operations"


def test_compute_firewall_insert_basic(mocker):
    """
    Given: Minimal args for creating a firewall rule
    When: compute_firewall_insert is called
    Then: The request body contains the name and optional fields are omitted
    """
    from GCP import compute_firewall_insert

    args = {"project_id": "p1", "resource_name": "fw-1"}

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_firewalls = mocker.Mock()
    mock_compute.firewalls.return_value = mock_firewalls
    mock_firewalls.insert.return_value.execute.return_value = {"id": "op-1", "status": "PENDING"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="md")

    res = compute_firewall_insert(mock_creds, args)

    called_body = mock_firewalls.insert.call_args[1]["body"]
    assert called_body == {"name": "fw-1"}
    assert res.outputs_prefix == "GCP.Compute.Operations"


def test_compute_firewall_insert_full_body(mocker):
    """
    Given: All supported args for creating a firewall rule
    When: compute_firewall_insert is called
    Then: The request body reflects all conversions and parsing
    """
    from GCP import compute_firewall_insert

    args = {
        "project_id": "p1",
        "resource_name": "fw-1",
        "description": "desc",
        "network": "net-1",
        "priority": "123",
        "source_ranges": "1.1.1.1/32,2.2.2.0/24",
        "destination_ranges": "10.0.0.0/8",
        "source_tags": "tag-a",
        "target_tags": "tag-b,tag-c",
        "source_service_accounts": "sa:one",
        "target_service_accounts": "sa:two",
        "allowed": "ipprotocol=tcp,ports=80,443",
        "denied": "ipprotocol=udp,ports=53",
        "direction": "INGRESS",
        "log_config_enable": "true",
        "disabled": "false",
    }

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_firewalls = mocker.Mock()
    mock_compute.firewalls.return_value = mock_firewalls
    mock_firewalls.insert.return_value.execute.return_value = {"id": "op-1", "status": "PENDING"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="md")

    compute_firewall_insert(mock_creds, args)

    body = mock_firewalls.insert.call_args[1]["body"]
    assert body["name"] == "fw-1"
    assert body["priority"] == 123
    assert body["sourceRanges"] == ["1.1.1.1/32", "2.2.2.0/24"]
    assert body["destinationRanges"] == ["10.0.0.0/8"]
    assert body["sourceTags"] == ["tag-a"]
    assert body["targetTags"] == ["tag-b", "tag-c"]
    assert body["logConfig"]["enable"] is True
    assert body["disabled"] is False
    assert body["allowed"] == [{"IPProtocol": "tcp", "ports": ["80", "443"]}]
    assert body["denied"] == [{"IPProtocol": "udp", "ports": ["53"]}]


def test_compute_firewall_list_with_pagination_and_filter(mocker):
    """
    Given: Pagination and filter arguments
    When: compute_firewall_list is called
    Then: next token is returned in outputs and metadata is set
    """
    from GCP import compute_firewall_list

    args = {"project_id": "p1", "limit": "2", "page_token": "t0", "filter": "name eq fw-*"}

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_firewalls = mocker.Mock()
    mock_compute.firewalls.return_value = mock_firewalls
    mock_firewalls.list.return_value.execute.return_value = {
        "items": [{"name": "fw-1", "id": "1"}],
        "nextPageToken": "t1",
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="md")

    res = compute_firewall_list(mock_creds, args)

    called_kwargs = mock_firewalls.list.call_args[1]
    assert called_kwargs["project"] == "p1"
    assert called_kwargs["maxResults"] == 2
    assert called_kwargs["pageToken"] == "t0"
    assert called_kwargs["filter"] == "name eq fw-*"

    assert res.outputs["GCP.Compute(true)"]["FirewallsNextToken"] == "t1"


def test_compute_firewall_list_deprecated_command_keeps_singular_context(mocker):
    """
    Given:
        - The deprecated command name gcp-compute-firewall-list is invoked.
    When:
        - compute_firewall_list is called.
    Then:
        - The context output keys remain the singular GCP.Compute.Firewall and FirewallNextToken,
          preserving backward compatibility for existing playbooks.
    """
    from GCP import compute_firewall_list

    # Given: the deprecated singular command name and a paginated API response
    mocker.patch.object(demisto, "command", return_value="gcp-compute-firewall-list")

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_firewalls = mocker.Mock()
    mock_compute.firewalls.return_value = mock_firewalls
    mock_firewalls.list.return_value.execute.return_value = {
        "items": [{"name": "fw-1", "id": "1"}],
        "nextPageToken": "t1",
    }
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="md")

    # When: the command function is executed
    res = compute_firewall_list(mock_creds, {"project_id": "p1"})

    # Then: the singular context paths are used, not the pluralized ones
    assert "GCP.Compute.Firewall(val.name && val.name == obj.name)" in res.outputs
    assert res.outputs["GCP.Compute(true)"]["FirewallNextToken"] == "t1"
    assert "GCP.Compute.Firewalls(val.name && val.name == obj.name)" not in res.outputs


def test_compute_firewall_get_found_and_not_found(mocker):
    """
    Given: A firewall name
    When: compute_firewall_get is called
    Then: Returns details if found and a readable message if 404 not found
    """
    from GCP import compute_firewall_get
    from googleapiclient.errors import HttpError

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_firewalls = mocker.Mock()
    mock_compute.firewalls.return_value = mock_firewalls

    # Found case
    mock_firewalls.get.return_value.execute.return_value = {"name": "fw-1", "id": "1"}
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="md")
    res = compute_firewall_get(mock_creds, {"project_id": "p1", "resource_name": "fw-1"})
    assert res.outputs_prefix == "GCP.Compute.Firewalls"

    # Not found case
    resp = mocker.MagicMock()
    resp.status = 404
    error = HttpError(resp, b'{"error": {"message": "The resource fw-2 was not found"}}')
    mock_firewalls.get.return_value.execute.side_effect = error
    res2 = compute_firewall_get(mock_creds, {"project_id": "p1", "resource_name": "fw-2"})
    assert "not found" in res2.readable_output


def test_compute_snapshots_list_with_pagination(mocker):
    """
    Given: Pagination args
    When: compute_snapshots_list is called
    Then: next token is returned in outputs
    """
    from GCP import compute_snapshots_list

    args = {"project_id": "p1", "limit": "5", "page_token": "a", "filter": "status = READY"}

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_snapshots = mocker.Mock()
    mock_compute.snapshots.return_value = mock_snapshots
    mock_snapshots.list.return_value.execute.return_value = {
        "items": [{"name": "snap-1", "id": "10"}],
        "nextPageToken": "b",
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="md")

    res = compute_snapshots_list(mock_creds, args)
    assert res.outputs["GCP.Compute(true)"]["SnapshotsNextToken"] == "b"


def test_compute_snapshot_get_found_and_not_found(mocker):
    """
    Given: A snapshot name
    When: compute_snapshot_get is called
    Then: Returns details if found and a readable message if 404 not found
    """
    from GCP import compute_snapshot_get
    from googleapiclient.errors import HttpError

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_snapshots = mocker.Mock()
    mock_compute.snapshots.return_value = mock_snapshots

    # Found
    mock_snapshots.get.return_value.execute.return_value = {"name": "snap-1", "id": "1"}
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="md")
    res = compute_snapshot_get(mock_creds, {"project_id": "p1", "resource_name": "snap-1"})
    assert res.outputs_prefix == "GCP.Compute.Snapshots"

    # Not found
    resp = mocker.MagicMock()
    resp.status = 404
    error = HttpError(resp, b'{"error": {"message": "The resource snap-2 was not found"}}')
    mock_snapshots.get.return_value.execute.side_effect = error
    res2 = compute_snapshot_get(mock_creds, {"project_id": "p1", "resource_name": "snap-2"})
    assert "not found" in res2.readable_output


def test_compute_firewall_delete_success(mocker):
    """
    Given: A project ID and a firewall rule name
    When: compute_firewall_delete is called
    Then: The delete request is issued with the given project and firewall, and the operation is returned
    """
    from GCP import compute_firewall_delete

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_firewalls = mocker.Mock()
    mock_compute.firewalls.return_value = mock_firewalls
    mock_firewalls.delete.return_value.execute.return_value = {"id": "op-1", "status": "RUNNING", "operationType": "delete"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_firewall_delete(mock_creds, {"project_id": "p1", "resource_name": "fw-1"})

    mock_firewalls.delete.assert_called_once_with(project="p1", firewall="fw-1")
    assert res.outputs_prefix == "GCP.Compute.Operations"
    assert res.outputs_key_field == "id"
    assert res.outputs == {"id": "op-1", "status": "RUNNING", "operationType": "delete"}
    assert "fw-1" in res.readable_output


def test_compute_firewall_delete_empty_response(mocker):
    """
    Given: A GCP API that returns an empty operation body
    When: compute_firewall_delete is called
    Then: CommandResults is still returned with the empty response and no exception is raised
    """
    from GCP import compute_firewall_delete

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_firewalls = mocker.Mock()
    mock_compute.firewalls.return_value = mock_firewalls
    mock_firewalls.delete.return_value.execute.return_value = {}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_firewall_delete(mock_creds, {"project_id": "p1", "resource_name": "fw-1"})

    assert res.outputs == {}
    assert res.outputs_prefix == "GCP.Compute.Operations"


def test_compute_firewall_delete_permission_error_propagates(mocker):
    """
    Given: A GCP API that raises a 403 HttpError
    When: compute_firewall_delete is called
    Then: The HttpError propagates so main() can map it to a permission error
    """
    from GCP import compute_firewall_delete
    from googleapiclient.errors import HttpError

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_firewalls = mocker.Mock()
    mock_compute.firewalls.return_value = mock_firewalls
    resp = mocker.MagicMock()
    resp.status = 403
    mock_firewalls.delete.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "Required compute.firewalls.delete permission"}}'
    )

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    with pytest.raises(HttpError):
        compute_firewall_delete(mock_creds, {"project_id": "p1", "resource_name": "fw-1"})


def test_compute_snapshot_delete_success(mocker):
    """
    Given: A project ID and a snapshot name
    When: compute_snapshot_delete is called
    Then: The delete request is issued with the given project and snapshot, and the operation is returned
    """
    from GCP import compute_snapshot_delete

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_snapshots = mocker.Mock()
    mock_compute.snapshots.return_value = mock_snapshots
    mock_snapshots.delete.return_value.execute.return_value = {"id": "op-2", "status": "PENDING", "operationType": "delete"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_snapshot_delete(mock_creds, {"project_id": "p1", "resource_name": "snap-1"})

    mock_snapshots.delete.assert_called_once_with(project="p1", snapshot="snap-1")
    assert res.outputs_prefix == "GCP.Compute.Operations"
    assert res.outputs == {"id": "op-2", "status": "PENDING", "operationType": "delete"}
    assert "snap-1" in res.readable_output


def test_compute_snapshot_delete_empty_response(mocker):
    """
    Given: A GCP API that returns an empty operation body
    When: compute_snapshot_delete is called
    Then: CommandResults is still returned with the empty response and no exception is raised
    """
    from GCP import compute_snapshot_delete

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_snapshots = mocker.Mock()
    mock_compute.snapshots.return_value = mock_snapshots
    mock_snapshots.delete.return_value.execute.return_value = {}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_snapshot_delete(mock_creds, {"project_id": "p1", "resource_name": "snap-1"})

    assert res.outputs == {}
    assert res.outputs_prefix == "GCP.Compute.Operations"


def test_compute_snapshot_delete_not_found_error_propagates(mocker):
    """
    Given: A GCP API that raises a 404 HttpError for a missing snapshot
    When: compute_snapshot_delete is called
    Then: The HttpError propagates to main() instead of being swallowed
    """
    from GCP import compute_snapshot_delete
    from googleapiclient.errors import HttpError

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_snapshots = mocker.Mock()
    mock_compute.snapshots.return_value = mock_snapshots
    resp = mocker.MagicMock()
    resp.status = 404
    mock_snapshots.delete.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "The resource snap-2 was not found"}}'
    )

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    with pytest.raises(HttpError):
        compute_snapshot_delete(mock_creds, {"project_id": "p1", "resource_name": "snap-2"})


def test_compute_snapshot_labels_set_override(mocker):
    """
    Given: Labels and a fingerprint with add_labels left at its default
    When: compute_snapshot_labels_set is called
    Then: The body contains only the new labels, overriding the existing ones
    """
    from GCP import compute_snapshot_labels_set

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_snapshots = mocker.Mock()
    mock_compute.snapshots.return_value = mock_snapshots
    mock_snapshots.setLabels.return_value.execute.return_value = {"id": "op-3", "status": "RUNNING"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {
        "project_id": "p1",
        "resource_name": "snap-1",
        "labels": "key=env,value=prod",
        "label_fingerprint": "fp-123",
    }
    res = compute_snapshot_labels_set(mock_creds, args)

    called_kwargs = mock_snapshots.setLabels.call_args[1]
    assert called_kwargs["project"] == "p1"
    assert called_kwargs["resource"] == "snap-1"
    assert called_kwargs["body"] == {"labels": {"env": "prod"}, "labelFingerprint": "fp-123"}
    mock_snapshots.get.assert_not_called()
    assert res.outputs_prefix == "GCP.Compute.Operations"


def test_compute_snapshot_labels_set_add_merges_existing(mocker):
    """
    Given: add_labels set to true and a snapshot that already has labels and a fresh fingerprint
    When: compute_snapshot_labels_set is called
    Then: The existing labels are fetched and merged with the new ones, and the fingerprint of the
          fetched snapshot is used instead of the supplied one
    """
    from GCP import compute_snapshot_labels_set

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_snapshots = mocker.Mock()
    mock_compute.snapshots.return_value = mock_snapshots
    mock_snapshots.get.return_value.execute.return_value = {
        "name": "snap-1",
        "labels": {"owner": "team-a"},
        "labelFingerprint": "fp-fresh",
    }
    mock_snapshots.setLabels.return_value.execute.return_value = {"id": "op-3", "status": "RUNNING"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {
        "project_id": "p1",
        "resource_name": "snap-1",
        "labels": "key=env,value=prod",
        "label_fingerprint": "fp-stale",
        "add_labels": "true",
    }
    compute_snapshot_labels_set(mock_creds, args)

    body = mock_snapshots.setLabels.call_args[1]["body"]
    assert body["labels"] == {"owner": "team-a", "env": "prod"}
    assert body["labelFingerprint"] == "fp-fresh"
    mock_snapshots.get.assert_called_once_with(project="p1", snapshot="snap-1")


def test_compute_snapshot_labels_set_add_falls_back_to_supplied_fingerprint(mocker):
    """
    Given: add_labels set to true and a snapshot response that has no labelFingerprint
    When: compute_snapshot_labels_set is called
    Then: The supplied fingerprint is used
    """
    from GCP import compute_snapshot_labels_set

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_snapshots = mocker.Mock()
    mock_compute.snapshots.return_value = mock_snapshots
    mock_snapshots.get.return_value.execute.return_value = {"name": "snap-1", "labels": {"owner": "team-a"}}
    mock_snapshots.setLabels.return_value.execute.return_value = {"id": "op-3", "status": "RUNNING"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {
        "project_id": "p1",
        "resource_name": "snap-1",
        "labels": "key=env,value=prod",
        "label_fingerprint": "fp-123",
        "add_labels": "true",
    }
    compute_snapshot_labels_set(mock_creds, args)

    assert mock_snapshots.setLabels.call_args[1]["body"]["labelFingerprint"] == "fp-123"


def test_compute_snapshot_labels_set_invalid_labels(mocker):
    """
    Given: A malformed labels string
    When: compute_snapshot_labels_set is called
    Then: A ValueError is raised and no API call is made
    """
    from GCP import compute_snapshot_labels_set

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {"project_id": "p1", "resource_name": "snap-1", "labels": "wrong=format", "label_fingerprint": "fp-123"}
    with pytest.raises(ValueError) as e:
        compute_snapshot_labels_set(mock_creds, args)

    assert "Could not parse field" in str(e.value)
    mock_compute.snapshots.return_value.setLabels.assert_not_called()


def test_compute_snapshot_labels_set_add_snapshot_not_found(mocker):
    """
    Given: add_labels set to true and a snapshot that does not exist
    When: compute_snapshot_labels_set is called
    Then: The "not found" result of compute_snapshot_get is returned and no setLabels call is made
    """
    from GCP import compute_snapshot_labels_set
    from googleapiclient.errors import HttpError

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_snapshots = mocker.Mock()
    mock_compute.snapshots.return_value = mock_snapshots
    resp = mocker.MagicMock()
    resp.status = 404
    mock_snapshots.get.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "The resource snap-1 was not found"}}'
    )

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {
        "project_id": "p1",
        "resource_name": "snap-1",
        "labels": "key=env,value=prod",
        "add_labels": "true",
    }
    res = compute_snapshot_labels_set(mock_creds, args)

    assert res.readable_output == "Snapshot 'snap-1' not found in project 'p1'"
    mock_snapshots.setLabels.assert_not_called()


def test_compute_snapshot_labels_set_override_without_fingerprint(mocker):
    """
    Given: add_labels left at its default and no label_fingerprint
    When: compute_snapshot_labels_set is called
    Then: A DemistoException is raised and no API call is made
    """
    from GCP import DemistoException, compute_snapshot_labels_set

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {"project_id": "p1", "resource_name": "snap-1", "labels": "key=env,value=prod"}
    with pytest.raises(DemistoException) as e:
        compute_snapshot_labels_set(mock_creds, args)

    assert "label_fingerprint" in str(e.value)
    mock_compute.snapshots.return_value.setLabels.assert_not_called()


def test_compute_instances_aggregated_list_by_ip_internal(mocker):
    """
    Given: An internal IP to match
    When: compute_instances_aggregated_list_by_ip is called without match_external
    Then: Only instances with matching networkIP are returned
    """
    from GCP import compute_instances_aggregated_list_by_ip

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances

    response = {
        "items": {
            "zones/us": {
                "instances": [
                    {
                        "name": "i-1",
                        "id": "1",
                        "status": "RUNNING",
                        "zone": "us",
                        "networkInterfaces": [{"networkIP": "10.0.0.5"}],
                    },
                    {
                        "name": "i-2",
                        "id": "2",
                        "status": "RUNNING",
                        "zone": "us",
                        "networkInterfaces": [{"networkIP": "10.0.0.6"}],
                    },
                ]
            }
        }
    }
    mock_instances.aggregatedList.return_value.execute.return_value = response

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="md")

    res = compute_instances_aggregated_list_by_ip(mock_creds, {"project_id": "p1", "ip_address": "10.0.0.6", "limit": "10"})

    # Expect only i-2
    assert len(res.outputs["GCP.Compute.Instances(val.id && val.id == obj.id)"]) == 1
    assert res.outputs["GCP.Compute.Instances(val.id && val.id == obj.id)"][0]["name"] == "i-2"


def test_compute_instances_aggregated_list_by_ip_external(mocker):
    """
    Given: An external IP to match
    When: compute_instances_aggregated_list_by_ip is called with match_external=true
    Then: Only instances with matching accessConfigs.natIP are returned
    """
    from GCP import compute_instances_aggregated_list_by_ip

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances

    response = {
        "items": {
            "zones/us": {
                "instances": [
                    {
                        "name": "i-1",
                        "id": "1",
                        "status": "RUNNING",
                        "zone": "us",
                        "networkInterfaces": [{"networkIP": "10.0.0.5", "accessConfigs": [{"natIP": "34.1.1.1"}]}],
                    },
                    {
                        "name": "i-2",
                        "id": "2",
                        "status": "RUNNING",
                        "zone": "us",
                        "networkInterfaces": [{"networkIP": "10.0.0.6", "accessConfigs": [{"natIP": "34.1.1.2"}]}],
                    },
                ]
            }
        }
    }
    mock_instances.aggregatedList.return_value.execute.return_value = response

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="md")

    res = compute_instances_aggregated_list_by_ip(
        mock_creds, {"project_id": "p1", "ip_address": "34.1.1.2", "match_external": "true", "limit": "10"}
    )

    # Expect only i-2
    assert len(res.outputs["GCP.Compute.Instances(val.id && val.id == obj.id)"]) == 1
    assert res.outputs["GCP.Compute.Instances(val.id && val.id == obj.id)"][0]["name"] == "i-2"


def test__collect_instance_ips_basic():
    """
    Given: An instance with multiple NICs and access configs
    When: _collect_instance_ips is called
    Then: It returns lists of internal and external IPs
    """
    from GCP import _collect_instance_ips

    instance = {
        "networkInterfaces": [
            {"networkIP": "10.0.0.5", "accessConfigs": [{"natIP": "34.1.1.1"}]},
            {"networkIP": "10.0.0.6", "accessConfigs": [{"natIP": "34.1.1.2"}]},
        ]
    }

    internal, external = _collect_instance_ips(instance)
    assert internal == ["10.0.0.5", "10.0.0.6"]
    assert external == ["34.1.1.1", "34.1.1.2"]


def test__match_instance_by_ip_internal_external_none():
    """
    Given: An instance with both internal and external IPs
    When: _match_instance_by_ip is called in both modes
    Then: It reports correct match flag and matchType
    """
    from GCP import _match_instance_by_ip

    instance = {"networkInterfaces": [{"networkIP": "10.0.0.5", "accessConfigs": [{"natIP": "34.1.1.1"}]}]}

    # Internal mode
    matched, t = _match_instance_by_ip(instance, "10.0.0.5", match_external=False)
    assert matched is True
    assert t == "internal"

    matched, t = _match_instance_by_ip(instance, "34.1.1.1", match_external=False)
    assert matched is False
    assert t == "none"

    # External mode
    matched, t = _match_instance_by_ip(instance, "34.1.1.1", match_external=True)
    assert matched is True
    assert t == "external"

    matched, t = _match_instance_by_ip(instance, "1.2.3.4", match_external=True)
    assert matched is False
    assert t == "none"


def test_compute_instances_aggregated_list_by_ip_hr_headers(mocker):
    """
    Given: A match is found
    When: compute_instances_aggregated_list_by_ip runs
    Then: HR headers include matchType and matchedIP
    """
    from GCP import compute_instances_aggregated_list_by_ip

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances

    response = {
        "items": {
            "zones/us": {
                "instances": [
                    {
                        "name": "i-1",
                        "id": "1",
                        "status": "RUNNING",
                        "zone": "us",
                        "networkInterfaces": [{"networkIP": "10.0.0.5", "accessConfigs": [{"natIP": "34.1.1.1"}]}],
                    }
                ]
            }
        }
    }
    mock_instances.aggregatedList.return_value.execute.return_value = response

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    ttmd = mocker.patch("GCP.tableToMarkdown", return_value="md")

    compute_instances_aggregated_list_by_ip(mock_creds, {"project_id": "p1", "ip_address": "10.0.0.5", "limit": "10"})

    # Inspect headers
    _, kwargs = ttmd.call_args
    headers = kwargs.get("headers")
    assert "matchType" in headers
    assert "matchedIP" in headers


def test_compute_network_tag_set_add_and_error(mocker):
    """
    Given: A VM with existing tags and a new tag to add
    When: compute_network_tag_set is called
    Then: It merges tags and calls setTags with fingerprint. Also, on HttpError it returns readable failure
    """
    from GCP import compute_network_tag_set

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances

    # Instance has tags
    mock_instances.get.return_value.execute.return_value = {"tags": {"fingerprint": "fp", "items": ["old"]}}
    # Successful setTags
    mock_instances.setTags.return_value.execute.return_value = {"id": "op"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    # Success path
    res = compute_network_tag_set(
        mock_creds,
        {
            "project_id": "p1",
            "zone": "us-central1-a",
            "resource_name": "i-1",
            "tag": "new",
            "tags_fingerprint": "fp",
            "add_tag": "true",
        },
    )
    # Body should include both tags merged
    called_body = mock_instances.setTags.call_args[1]["body"]
    assert called_body == {"items": ["new", "old"], "fingerprint": "fp"}
    assert "Added 'new' tag" in res.readable_output


def test_storage_bucket_policy_delete_aliases_are_registered_with_same_permissions():
    """
    Given: The gcp-storage-bucket-policy-delete command and its three quick-action names.
    When: Looking them up in the GCPIntegration registry, in COMMANDS_MAPPING and in COMMAND_REQUIREMENTS.
    Then: All four names are registered to the same non-polling handler, none is left in COMMANDS_MAPPING, and every
          name has the base command's permissions (the quick actions inherit them from the base command).
    """
    from GCP import COMMAND_REQUIREMENTS, COMMANDS_MAPPING, GCPIntegration, GCPServices, storage_bucket_policy_delete

    command_names = [
        "gcp-storage-bucket-policy-delete",
        "gcp-storage-bucket-policy-delete-remove-allusers-access-quick-action",
        "gcp-storage-bucket-policy-delete-remove-AllAuthenticatedUser-access-quick-action",
        "gcp-storage-bucket-policy-delete-make-gcp-bucket-private-quick-action",
    ]
    expected_permissions = ["storage.buckets.getIamPolicy", "storage.buckets.setIamPolicy"]
    for command_name in command_names:
        assert GCPIntegration._registry[command_name] == (storage_bucket_policy_delete, False)
        assert command_name not in COMMANDS_MAPPING
        assert COMMAND_REQUIREMENTS[command_name] == (GCPServices.STORAGE, expected_permissions)


def test_storage_bucket_object_download_is_registered():
    """
    Given: The gcp-storage-bucket-object-download command.
    When: Looking it up in the GCPIntegration registry, in COMMANDS_MAPPING and in COMMAND_REQUIREMENTS.
    Then: It is registered as a non-polling handler, is no longer in COMMANDS_MAPPING, and keeps its permission.
    """
    from GCP import COMMAND_REQUIREMENTS, COMMANDS_MAPPING, GCPIntegration, GCPServices, storage_bucket_object_download

    command_name = "gcp-storage-bucket-object-download"
    assert GCPIntegration._registry[command_name] == (storage_bucket_object_download, False)
    assert command_name not in COMMANDS_MAPPING
    assert COMMAND_REQUIREMENTS[command_name] == (GCPServices.STORAGE, ["storage.objects.get"])


def test_storage_bucket_object_download_returns_file_entry_through_dispatch(mocker):
    """
    Given: A GCPIntegration running the registered command gcp-storage-bucket-object-download, whose handler returns
           a fileResult dict instead of CommandResults.
    When: execute_command is called.
    Then: The dict is returned unchanged, so return_results can still hand the file to the War Room.
    """
    from GCP import GCPIntegration

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    mock_storage = mocker.Mock()
    mock_storage.objects.return_value.get_media.return_value = mocker.Mock()
    mock_downloader = mocker.Mock()
    mock_downloader.next_chunk.return_value = (None, True)
    mocker.patch("GCP.MediaIoBaseDownload", return_value=mock_downloader)
    mocker.patch("GCP.fileResult", return_value={"File": "o1"})
    mocker.patch.object(GCPIntegration, "get_client", return_value=mock_storage)
    integration = GCPIntegration(
        "gcp-storage-bucket-object-download", {"project_id": "p1", "bucket_name": "b1", "object_name": "o1"}, {}
    )

    assert integration.execute_command({}) == {"File": "o1"}


def test_storage_bucket_policy_delete_multiple_entities(mocker):
    """
    Given: A bucket with IAM policy containing multiple entities to be removed
    When: storage_bucket_policy_delete is called with entity='allUsers,user:test@mail.com'
    Then: The policy is updated with both entities removed from all roles
    """
    from GCP import storage_bucket_policy_delete

    # Mock data
    args = {"resource_name": "test-bucket", "entity": "allUsers,user:test@mail.com"}

    policy = {
        "bindings": [
            {"role": "roles/storage.objectViewer", "members": ["allUsers", "user:test@mail.com", "user:other@example.com"]},
            {"role": "roles/storage.admin", "members": ["user:admin@example.com", "user:test@mail.com"]},
        ]
    }

    # Mock the GCP API calls
    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()

    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.getIamPolicy.return_value.execute.return_value = policy
    mock_buckets.setIamPolicy.return_value.execute.return_value = {}

    # Run the function
    result = storage_bucket_policy_delete(mock_storage, args)

    # Verify the results
    assert "`allUsers`" in result.readable_output
    assert "`user:test@mail.com`" in result.readable_output
    mock_buckets.getIamPolicy.assert_called_once_with(bucket="test-bucket")
    mock_buckets.setIamPolicy.assert_called_once()
    # Verify that the removed entities are no longer in the policy
    call_args = mock_buckets.setIamPolicy.call_args[1]
    updated_policy = call_args["body"]
    for binding in updated_policy["bindings"]:
        assert "allUsers" not in binding.get("members", [])
        assert "user:test@mail.com" not in binding.get("members", [])


def test_compute_subnet_update_flow_logs(mocker):
    """
    Given: A GCP subnet that needs flow logs enabled
    When: compute_subnet_update is called with enable_flow_logs=true
    Then: The subnet's flow logs are enabled with proper fingerprint validation
    """
    from GCP import compute_subnet_update

    # Mock data
    args = {"project_id": "test-project", "region": "us-east1", "resource_name": "test-subnet", "enable_flow_logs": "true"}

    # Subnet response with fingerprint
    subnet_response = {"name": "test-subnet", "fingerprint": "test-fingerprint-123", "enableFlowLogs": False}

    # Expected patch operation response
    patch_response = {
        "id": "operation-123",
        "name": "operation-123",
        "kind": "compute#operation",
        "operationType": "patch",
        "progress": "100",
        "zone": "us-east1",
        "status": "RUNNING",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_subnetworks = mocker.Mock()

    mock_compute.subnetworks.return_value = mock_subnetworks
    mock_subnetworks.get.return_value.execute.return_value = subnet_response
    mock_subnetworks.patch.return_value.execute.return_value = patch_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    # Run the function
    result = compute_subnet_update(mock_creds, args)

    # Verify the results
    assert "Flow Logs configuration for subnet test-subnet" in result.readable_output
    assert result.outputs[0] == patch_response

    # Check that the correct API calls were made
    mock_subnetworks.get.assert_called_once_with(project="test-project", region="us-east1", subnetwork="test-subnet")

    mock_subnetworks.patch.assert_called_once_with(
        project="test-project",
        region="us-east1",
        subnetwork="test-subnet",
        body={"enableFlowLogs": True, "fingerprint": "test-fingerprint-123"},
    )


def test_compute_subnet_update_private_access(mocker):
    """
    Given: A GCP subnet that needs private IP Google access enabled
    When: compute_subnet_update is called with enable_private_ip_google_access=true
    Then: The subnet's private IP Google access is enabled
    """
    from GCP import compute_subnet_update

    # Mock data
    args = {
        "project_id": "test-project",
        "region": "us-east1",
        "resource_name": "test-subnet",
        "enable_private_ip_google_access": "true",
    }

    # Expected operation response
    set_response = {
        "id": "operation-456",
        "name": "operation-456",
        "kind": "compute#operation",
        "operationType": "setPrivateIpGoogleAccess",
        "progress": "100",
        "zone": "us-east1",
        "status": "RUNNING",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_subnetworks = mocker.Mock()

    mock_compute.subnetworks.return_value = mock_subnetworks
    mock_subnetworks.setPrivateIpGoogleAccess.return_value.execute.return_value = set_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    # Run the function
    result = compute_subnet_update(mock_creds, args)

    # Verify the results
    assert "Private IP Google Access configuration for subnet test-subnet" in result.readable_output
    assert result.outputs[1] == set_response

    # Check that the correct API calls were made
    mock_subnetworks.setPrivateIpGoogleAccess.assert_called_once_with(
        project="test-project", region="us-east1", subnetwork="test-subnet", body={"privateIpGoogleAccess": True}
    )


#
# def test_compute_instance_metadata_add_new_item(mocker):
#     """
#     Given: Project metadata needs to be updated with a new key-value pair
#     When: compute_instance_metadata_add is called with new metadata
#     Then: The function should add the new item to existing metadata and call setMetadata with the updated list
#     """
#     from GCP import compute_instance_metadata_add
#
#     # Mock arguments
#     args = {
#         "project_id": "test-project",
#         "zone": "us-central1-c",
#         "resource_name": "gke-test-instance",
#         "metadata": "key=enable-oslogin,value=true",
#     }
#
#     # Mock credentials
#     mock_creds = mocker.Mock(spec=Credentials)
#
#     # Setup mock instance and response
#     mock_instance = {
#         "metadata": {"fingerprint": "test-fingerprint", "items": [{"key": "existing-key", "value": "existing-value"}]}
#     }
#
#     mock_response = {"id": "operation-123", "name": "operation-name", "status": "RUNNING"}
#
#     # Use MagicMock for compute
#     mock_compute = MagicMock()
#     mock_compute.instances().get().execute.return_value = mock_instance
#     mock_compute.instances().setMetadata().execute.return_value = mock_response
#
#     mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
#
#     # Execute the function
#     result = compute_instance_metadata_add(mock_creds, args)
#
#     # Check call to setMetadata with correct body
#     called_args, called_kwargs = mock_compute.instances().setMetadata.call_args
#
#     assert called_kwargs["project"] == "test-project"
#     assert called_kwargs["zone"] == "us-central1-c"
#     assert called_kwargs["instance"] == "gke-test-instance"
#
#     # Check body has expected items
#     body = called_kwargs["body"]
#     assert body["fingerprint"] == "test-fingerprint"
#
#     # Convert items to dict for easier comparison
#     items_dict = {item["key"]: item["value"] for item in body["items"]}
#     assert items_dict["existing-key"] == "existing-value"
#     assert items_dict["enable-oslogin"] == "true"
#
#     # Check outputs
#     assert result.outputs_prefix == "GCP.Compute.Operations"
#     assert result.outputs == mock_response
#
#
# def test_compute_instance_metadata_add_update_existing(mocker):
#     """
#     Given: Project metadata needs to be updated where a key already exists
#     When: compute_instance_metadata_add is called with metadata containing an existing key
#     Then: The function should update the value of the existing key and preserve other metadata
#     """
#     from GCP import compute_instance_metadata_add
#
#     # Mock arguments
#     args = {
#         "project_id": "test-project",
#         "zone": "us-central1-c",
#         "resource_name": "gke-test-instance",
#         "metadata": "key=enable-oslogin,value=false;key=new-key,value=new-value",
#     }
#
#     # Mock credentials
#     mock_creds = mocker.Mock(spec=Credentials)
#
#     # Setup mock instance and response
#     mock_instance = {
#         "metadata": {
#             "fingerprint": "test-fingerprint",
#             "items": [{"key": "enable-oslogin", "value": "true"}, {"key": "existing-key", "value": "existing-value"}],
#         }
#     }
#
#     mock_response = {"id": "operation-123", "name": "operation-name", "status": "RUNNING"}
#
#     # Use MagicMock for compute
#     mock_compute = MagicMock()
#     mock_compute.instances().get().execute.return_value = mock_instance
#     mock_compute.instances().setMetadata().execute.return_value = mock_response
#
#     mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
#
#     # Execute the function
#     result = compute_instance_metadata_add(mock_creds, args)
#
#     # Check body has expected items
#     called_args, called_kwargs = mock_compute.instances().setMetadata.call_args
#     body = called_kwargs["body"]
#
#     # Convert items to dict for easier comparison
#     items_dict = {item["key"]: item["value"] for item in body["items"]}
#     assert items_dict["enable-oslogin"] == "false"  # Should be updated
#     assert items_dict["existing-key"] == "existing-value"  # Should remain unchanged
#     assert items_dict["new-key"] == "new-value"  # Should be added
#
#     assert result.outputs == mock_response


def test_container_cluster_security_update_master_auth_networks(mocker):
    """
    Given: A GKE cluster needs to update its master authorized networks
    When: container_cluster_security_update is called with enable_master_authorized_networks and CIDRs
    Then: The function should make an API call with the correct CIDR blocks configuration
    """
    from GCP import container_cluster_security_update

    # Mock arguments
    args = {
        "project_id": "test-project",
        "region": "us-central1-c",
        "resource_name": "test-cluster-1",
        "enable_master_authorized_networks": "true",
        "cidrs": "192.168.0.0/24,10.0.0.0/32",
    }

    # Mock credentials

    # Mock response
    mock_response = {"name": "operation-123", "status": "RUNNING"}

    # Use MagicMock for container
    mock_container = MagicMock()
    mock_container.projects().locations().clusters().update().execute.return_value = mock_response

    # Execute the function
    result = container_cluster_security_update(mock_container, args)

    # Verify correct parameters were used
    called_args, called_kwargs = mock_container.projects().locations().clusters().update.call_args

    assert called_kwargs["name"] == "projects/test-project/locations/us-central1-c/clusters/test-cluster-1"

    # Check body contents
    body = called_kwargs["body"]
    auth_networks_config = body["update"]["desiredControlPlaneEndpointsConfig"]["ipEndpointsConfig"]["authorizedNetworksConfig"]
    assert auth_networks_config["enabled"] is True

    # Check CIDR blocks
    cidr_blocks = auth_networks_config["cidrBlocks"]
    assert len(cidr_blocks) == 2
    assert {"cidrBlock": "192.168.0.0/24"} in cidr_blocks
    assert {"cidrBlock": "10.0.0.0/32"} in cidr_blocks

    assert result.outputs == mock_response


def test_storage_bucket_metadata_update_enable_both_settings(mocker):
    """
    Given: A GCS bucket needs both versioning and uniform access settings updated
    When: storage_bucket_metadata_update is called with both settings
    Then: The function should call bucket.Patch with both settings configured correctly
    """
    from GCP import storage_bucket_metadata_update

    # Mock arguments
    args = {
        "project_id": "test-project",
        "resource_name": "test-bucket",
        "enable_versioning": "true",
        "enable_uniform_access": "false",
    }

    # Mock credentials

    # Mock response
    mock_response = {
        "name": "test-bucket",
        "id": "bucket-123",
        "kind": "storage#bucket",
        "selfLink": "https://storage.googleapis.com/storage/v1/b/test-bucket",
        "projectNumber": "123456",
        "updated": "2023-01-01T00:00:00Z",
        "location": "us-central1",
        "versioning": {"enabled": True},
        "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}},
    }

    # Use MagicMock for storage
    mock_storage = MagicMock()
    mock_storage.buckets().patch().execute.return_value = mock_response

    # Execute the function
    result = storage_bucket_metadata_update(mock_storage, args)

    # Verify correct parameters were used
    called_args, called_kwargs = mock_storage.buckets().patch.call_args

    assert called_kwargs["bucket"] == "test-bucket"

    # Check body contents
    body = called_kwargs["body"]
    assert body["versioning"]["enabled"] is True
    assert body["iamConfiguration"]["uniformBucketLevelAccess"]["enabled"] is False

    # Check outputs
    assert result.outputs_prefix == "GCP.Storage.Buckets"
    assert result.outputs == mock_response
    assert result.outputs_key_field == "name"


def test_storage_bucket_policy_set_merge_add_true(mocker):
    """
    Given: A bucket with an existing IAM policy and a new set of bindings to add
    When: storage_bucket_policy_set is called with add=true
    Then: The resulting policy sent to setIamPolicy is a merge (union) of members per role
    """
    from GCP import storage_bucket_policy_set

    bucket_name = "test-bucket"
    current_policy = {
        "version": 3,
        "etag": "BwWKmjvelug=",
        "bindings": [
            {"role": "roles/storage.objectViewer", "members": ["user:viewer1@example.com"]},
            {"role": "roles/storage.admin", "members": ["user:admin1@example.com"]},
        ],
    }
    new_bindings = {
        "bindings": [
            {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
            {"role": "roles/storage.admin", "members": ["user:admin2@example.com"]},
        ]
    }
    args = {
        "bucket_name": bucket_name,
        "policy": json.dumps(new_bindings),
        "add": "true",
    }

    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.getIamPolicy.return_value.execute.return_value = current_policy

    expected_merged_bindings = [
        {
            "role": "roles/storage.objectViewer",
            "members": sorted(["user:viewer1@example.com", "allUsers"]),
        },
        {
            "role": "roles/storage.admin",
            "members": sorted(["user:admin1@example.com", "user:admin2@example.com"]),
        },
    ]

    mock_response = {"version": 3, "bindings": expected_merged_bindings}
    mock_buckets.setIamPolicy.return_value.execute.return_value = mock_response

    result = storage_bucket_policy_set(mock_storage, args)

    mock_buckets.getIamPolicy.assert_called_once_with(bucket=bucket_name)
    assert mock_buckets.setIamPolicy.call_count == 1

    _, set_kwargs = mock_buckets.setIamPolicy.call_args
    assert set_kwargs["bucket"] == bucket_name
    body_sent = set_kwargs["body"]

    assert body_sent.get("version") == 3
    assert body_sent.get("etag") == current_policy["etag"]

    sent_bindings = {b["role"]: set(b.get("members", [])) for b in body_sent.get("bindings", [])}
    expected_bindings = {b["role"]: set(b.get("members", [])) for b in expected_merged_bindings}
    assert sent_bindings == expected_bindings

    # Outputs should reflect mock response
    assert result.outputs == mock_response


def test_compute_instance_service_account_set(mocker):
    """
    Given: A VM instance that needs a service account assigned
    When: compute_instance_service_account_set is called with service_account_email and scopes
    Then: The function should call setServiceAccount with the proper email and scopes
    """
    from GCP import compute_instance_service_account_set

    # Mock arguments
    args = {
        "project_id": "test-project",
        "zone": "us-central1-c",
        "resource_name": "test-instance",
        "service_account_email": "service-account@test-project.iam.gserviceaccount.com",
        "scopes": "https://www.googleapis.com/auth/compute,https://www.googleapis.com/auth/devstorage.read_only",
    }

    # Mock response
    mock_response = {
        "id": "operation-123",
        "name": "operation-123",
        "operationType": "setServiceAccount",
        "progress": "100",
        "zone": "us-central1-c",
        "status": "RUNNING",
    }

    # Use MagicMock for compute
    mock_compute = MagicMock()
    mock_compute.instances().setServiceAccount().execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="mocked markdown")

    # Execute the function
    result = compute_instance_service_account_set(mock_creds, args)

    # Verify correct parameters were used
    called_args, called_kwargs = mock_compute.instances().setServiceAccount.call_args

    assert called_kwargs["project"] == "test-project"
    assert called_kwargs["zone"] == "us-central1-c"
    assert called_kwargs["instance"] == "test-instance"

    # Check that email and scopes are set correctly
    body = called_kwargs["body"]
    assert body["email"] == "service-account@test-project.iam.gserviceaccount.com"
    assert body["scopes"] == ["https://www.googleapis.com/auth/compute", "https://www.googleapis.com/auth/devstorage.read_only"]

    # Check outputs
    assert result.outputs_prefix == "GCP.Compute.Operations"
    assert result.outputs == mock_response


def test_compute_instance_service_account_set_empty_scopes(mocker):
    """
    Given: A VM instance that needs a service account assigned with empty scopes
    When: compute_instance_service_account_set is called with only a service_account_email
    Then: The function should call setServiceAccount with the email and empty scopes list
    """
    from GCP import compute_instance_service_account_set

    # Mock arguments
    args = {
        "project_id": "test-project",
        "zone": "us-central1-c",
        "resource_name": "test-instance",
        "service_account_email": "service-account@test-project.iam.gserviceaccount.com",
    }

    # Mock response
    mock_response = {
        "id": "operation-123",
        "name": "operation-123",
        "operationType": "setServiceAccount",
        "progress": "100",
        "zone": "us-central1-c",
        "status": "RUNNING",
    }

    # Use MagicMock for compute
    mock_compute = MagicMock()
    mock_compute.instances().setServiceAccount().execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="mocked markdown")

    # Execute the function
    result = compute_instance_service_account_set(mock_creds, args)

    # Verify correct parameters were used
    called_args, called_kwargs = mock_compute.instances().setServiceAccount.call_args

    # Check that email is set correctly and scopes is an empty list
    body = called_kwargs["body"]
    assert body["email"] == "service-account@test-project.iam.gserviceaccount.com"
    assert body["scopes"] == []

    # Check outputs
    assert result.outputs_prefix == "GCP.Compute.Operations"
    assert result.outputs == mock_response


def test_compute_instance_service_account_remove(mocker):
    """
    Given: A VM instance that has a service account attached
    When: compute_instance_service_account_remove is called
    Then: The function should call setServiceAccount with an empty email and scopes
    """
    from GCP import compute_instance_service_account_remove

    # Mock arguments
    args = {"project_id": "test-project", "zone": "us-central1-c", "resource_name": "test-instance"}

    # Mock response
    mock_response = {
        "id": "operation-123",
        "name": "operation-123",
        "operationType": "setServiceAccount",
        "progress": "100",
        "zone": "us-central1-c",
        "status": "RUNNING",
    }

    # Use MagicMock for compute
    mock_compute = MagicMock()
    mock_compute.instances().setServiceAccount().execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    mocker.patch("GCP.tableToMarkdown", return_value="mocked markdown")

    # Execute the function
    result = compute_instance_service_account_remove(mock_creds, args)

    # Verify correct parameters were used
    called_args, called_kwargs = mock_compute.instances().setServiceAccount.call_args

    assert called_kwargs["project"] == "test-project"
    assert called_kwargs["zone"] == "us-central1-c"
    assert called_kwargs["instance"] == "test-instance"

    # Check that email and scopes are empty
    body = called_kwargs["body"]
    assert body["email"] == ""
    assert body["scopes"] == []

    # Check outputs
    assert result.outputs_prefix == "GCP.Compute.Operations"
    assert result.outputs == mock_response


def test_iam_project_policy_binding_remove(mocker):
    """
    Given: A GCP project with an IAM policy that has members assigned to roles
    When: iam_project_policy_binding_remove is called to remove a member from a specific role
    Then: The function should call setIamPolicy with the updated policy
    """
    from GCP import iam_project_policy_binding_remove

    # Mock arguments
    args = {"project_id": "test-project", "member": "user:test@example.com,serviceAccount:sa@example.com", "role": "roles/editor"}

    # Mock policy response with multiple roles and members
    mock_policy = {
        "bindings": [
            {
                "role": "roles/editor",
                "members": ["user:test@example.com", "serviceAccount:sa@example.com", "user:keep@example.com"],
            },
            {"role": "roles/viewer", "members": ["user:test@example.com", "user:other@example.com"]},
        ],
        "etag": "BwWKmjvelug=",
    }

    # Use MagicMock for resource manager
    mock_resource_manager = MagicMock()
    mock_resource_manager.projects().getIamPolicy().execute.return_value = mock_policy
    mock_resource_manager.projects().setIamPolicy().execute.return_value = {}

    # Execute the function
    result = iam_project_policy_binding_remove(mock_resource_manager, args)

    # Verify getIamPolicy was called correctly
    get_policy_args = mock_resource_manager.projects().getIamPolicy.call_args[1]
    assert get_policy_args["resource"] == "projects/test-project"

    # Verify setIamPolicy was called with modified policy
    set_policy_args, set_policy_kwargs = mock_resource_manager.projects().setIamPolicy.call_args
    updated_policy = set_policy_kwargs["body"]["policy"]

    # Check that the members were removed from the editor role but kept in viewer role
    editor_role = next(binding for binding in updated_policy["bindings"] if binding["role"] == "roles/editor")
    viewer_role = next(binding for binding in updated_policy["bindings"] if binding["role"] == "roles/viewer")

    assert "user:test@example.com" not in editor_role["members"]
    assert "serviceAccount:sa@example.com" not in editor_role["members"]
    assert "user:keep@example.com" in editor_role["members"]
    assert "user:test@example.com" in viewer_role["members"]  # Should still be in other roles

    # Check readable output
    assert "`user:test@example.com`" in result.readable_output
    assert "`serviceAccount:sa@example.com`" in result.readable_output
    assert "successfully removed" in result.readable_output


# The following commands are currently unsupported:
# def test_iam_project_deny_policy_create(mocker):
#     """
#     Given: A GCP project that needs a deny policy created
#     When: iam_project_deny_policy_create is called with policy details
#     Then: The function should call createPolicy with the correct configuration
#     """
#     from GCP import iam_project_deny_policy_create
#
#     # Mock arguments
#     args = {
#         "project_id": "test-project",
#         "policy_id": "test-deny-policy",
#         "display_name": "Test Deny Policy",
#         "denied_principals": "user:test@example.com,serviceAccount:sa@example.com",
#         "denied_permissions": "compute.instances.create,compute.instances.delete",
#     }
#
#     # Mock response
#     mock_response = {
#         "name": "policies/cloudresourcemanager.googleapis.com%2Fprojects%2Ftest-project/denypolicies/test-deny-policy",
#         "displayName": "Test Deny Policy",
#         "createTime": "2023-08-15T12:00:00Z",
#         "updateTime": "2023-08-15T12:00:00Z",
#         "rules": [
#             {
#                 "denyRule": {
#                     "deniedPrincipals": ["user:test@example.com", "serviceAccount:sa@example.com"],
#                     "deniedPermissions": ["compute.instances.create", "compute.instances.delete"],
#                 }
#             }
#         ],
#     }
#
#     # Use MagicMock for IAM
#     mock_iam = MagicMock()
#     mock_iam.policies().createPolicy().execute.return_value = mock_response
#
#     # Mock the build function
#     mock_creds = mocker.Mock(spec=Credentials)
#     mocker.patch("GCPCOOCApiModule.build", return_value=mock_iam)
#
#     # Execute the function
#     result = iam_project_deny_policy_create(mock_creds, args)
#
#     # Verify createPolicy was called with correct parameters
#     call_args, call_kwargs = mock_iam.policies().createPolicy.call_args
#
#     assert call_kwargs["parent"] == "policies/cloudresourcemanager.googleapis.com%2Fprojects%2Ftest-project/denypolicies"
#     assert call_kwargs["policyId"] == "test-deny-policy"
#
#     body = call_kwargs["body"]
#     assert body["displayName"] == "Test Deny Policy"
#     assert body["rules"][0]["denyRule"]["deniedPrincipals"] == ["user:test@example.com", "serviceAccount:sa@example.com"]
#     assert body["rules"][0]["denyRule"]["deniedPermissions"] == ["compute.instances.create", "compute.instances.delete"]
#
#     # Check outputs
#     assert result.outputs_prefix == "GCP.IAM.DenyPolicy"
#     assert result.outputs == mock_response
#     assert "test-deny-policy" in result.readable_output
#     assert "successfully created" in result.readable_output
#
#
# def test_iam_service_account_delete(mocker):
#     """
#     Given: A GCP service account that needs to be deleted
#     When: iam_service_account_delete is called with project_id and service_account_email
#     Then: The function should call serviceAccounts().delete with the correct resource name
#     """
#     from GCP import iam_service_account_delete
#
#     # Mock arguments
#     args = {"project_id": "test-project", "service_account_email": "test-sa@test-project.iam.gserviceaccount.com"}
#
#     # Use MagicMock for IAM
#     mock_iam = MagicMock()
#     mock_iam.projects().serviceAccounts().delete().execute.return_value = {}
#
#     # Mock the build function
#     mock_creds = mocker.Mock(spec=Credentials)
#     mocker.patch("GCPCOOCApiModule.build", return_value=mock_iam)
#
#     # Execute the function
#     result = iam_service_account_delete(mock_creds, args)
#
#     # Verify delete was called with correct name
#     call_args, call_kwargs = mock_iam.projects().serviceAccounts().delete.call_args
#
#     assert call_kwargs["name"] == "projects/test-project/serviceAccounts/test-sa@test-project.iam.gserviceaccount.com"
#
#     # Check readable output
#     assert "test-sa@test-project.iam.gserviceaccount.com" in result.readable_output
#     assert "successfully deleted" in result.readable_output
#
#
# def test_iam_group_membership_delete(mocker):
#     """
#     Given: A Google Cloud Identity group with a member that needs to be removed
#     When: iam_group_membership_delete is called with group_id and membership_id
#     Then: The function should call memberships().delete with the correct membership name
#     """
#     from GCP import iam_group_membership_delete
#
#     # Mock arguments
#     args = {"group_id": "01abc123def456", "membership_id": "member789ghi"}
#
#     # Use MagicMock for Cloud Identity
#     mock_cloud_identity = MagicMock()
#     mock_cloud_identity.groups().memberships().delete().execute.return_value = {}
#
#     # Mock the build function
#     mock_creds = mocker.Mock(spec=Credentials)
#     mocker.patch("GCPCOOCApiModule.build", return_value=mock_cloud_identity)
#
#     # Execute the function
#     result = iam_group_membership_delete(mock_creds, args)
#
#     # Verify delete was called with correct name
#     call_args, call_kwargs = mock_cloud_identity.groups().memberships().delete.call_args
#
#     assert call_kwargs["name"] == "groups/01abc123def456/memberships/member789ghi"
#
#     # Check readable output
#     assert "Membership member789ghi was deleted from group 01abc123def456" in result.readable_output


def _mock_health_check_probes(mocker, failures: dict | None = None):
    """Patches the per-service client builder and connectivity probe used by GCPIntegration.health_check.

    Args:
        failures: Maps a GCPServices member to the exception message its probe should raise.

    Returns:
        The mocked ``_test_service_connectivity``.
    """
    from GCPCOOCApiModule import GCPIntegration

    failures = failures or {}

    def probe(api, service, account_id):
        if service in failures:
            raise Exception(failures[service])

    mocker.patch.object(GCPIntegration, "get_service_client", return_value=MagicMock())
    return mocker.patch.object(GCPIntegration, "_test_service_connectivity", side_effect=probe)


def test_health_check_successful(mocker):
    """
    Given: Valid GCP credentials and a project with accessible services
    When: GCPIntegration.health_check is called with proper shared credentials
    Then: The function should return None and every GCP service should be probed
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    shared_creds = {"access_token": "valid-token-123"}
    probe = _mock_health_check_probes(mocker)

    result = GCPIntegration("test-module", {}, {}).health_check(shared_creds, "test-project", "connector-123")

    assert result is None
    assert probe.call_count == len(GCPServices)


def test_health_check_missing_token(mocker):
    """
    Given: Shared credentials that are missing the access token
    When: GCPIntegration.health_check is called with invalid credentials
    Then: The function should return a HealthCheckError with connectivity error type
    """
    from GCPCOOCApiModule import GCPIntegration

    shared_creds = {"some_other_field": "value"}
    project_id = "test-project"
    connector_id = "connector-123"

    result = GCPIntegration("test-module", {}, {}).health_check(shared_creds, project_id, connector_id)

    assert result is not None
    assert result.account_id == project_id
    assert result.connector_id == connector_id
    assert "token is missing from credentials" in result.message
    assert result.error_type == "Connectivity Error"


def test_health_check_service_connectivity_failure(mocker):
    """
    Given: Valid credentials but one GCP service is not accessible
    When: GCPIntegration.health_check is called and the probe fails with a non-permission error
    Then: The function should return a list with one HealthCheckError indicating connectivity issues
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    shared_creds = {"access_token": "valid-token-123"}
    project_id = "test-project"
    connector_id = "connector-123"
    _mock_health_check_probes(mocker, {GCPServices.STORAGE: "Network timeout occurred"})

    result = GCPIntegration("test-module", {}, {}).health_check(shared_creds, project_id, connector_id)

    assert result is not None
    assert len(result) == 1
    assert result[0].account_id == project_id
    assert result[0].connector_id == connector_id
    assert "Sample check failed" in result[0].message
    assert "Network timeout occurred" in result[0].message
    assert result[0].error_type == "Connectivity Error"


def test_health_check_service_permission_failure_ignored(mocker):
    """
    Given: Valid credentials but services fail with permission-related errors
    When: GCPIntegration.health_check is called and the probes fail with permission errors
    Then: The function should return None as permission errors are expected and ignored
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    shared_creds = {"access_token": "valid-token-123"}
    _mock_health_check_probes(
        mocker,
        {
            GCPServices.STORAGE: "Permission denied for storage.buckets.list",
            GCPServices.CONTAINER: "Insufficient Permission to access container API",
        },
    )

    result = GCPIntegration("test-module", {}, {}).health_check(shared_creds, "test-project", "connector-123")

    assert result is None


def test_health_check_credentials_creation_failure(mocker):
    """
    Given: Shared credentials that cause an exception during Credentials object creation
    When: The account is checked through CloudIntegration.check_account (which wraps health_check)
    Then: A connectivity HealthCheckError carrying the exception details is returned
    """
    from GCPCOOCApiModule import GCPIntegration

    shared_creds = {"access_token": "invalid-token"}
    project_id = "test-project"
    connector_id = "connector-123"
    mocker.patch("COOCApiModule.get_connector_id", return_value=connector_id)
    mocker.patch("COOCApiModule.demisto.error")
    mocker.patch("GCPCOOCApiModule.Credentials", side_effect=ValueError("Invalid token format"))

    result = GCPIntegration("test-module", {}, {}).check_account(project_id, shared_creds)

    assert result is not None
    assert result.account_id == project_id
    assert result.connector_id == connector_id
    assert "Invalid token format" in result.message
    assert result.error_type == "Connectivity Error"


def test_health_check_service_multiple_failures(mocker):
    """
    Given: Valid credentials but two services fail with non-permission errors
    When: GCPIntegration.health_check is called
    Then: The function should return a list with a HealthCheckError per failed service
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    shared_creds = {"access_token": "valid-token-123"}
    _mock_health_check_probes(
        mocker,
        {
            GCPServices.STORAGE: "Request is prohibited by organization's policy",
            GCPServices.CONTAINER: "Request is prohibited by organization's policy",
        },
    )

    result = GCPIntegration("test-module", {}, {}).health_check(shared_creds, "test-project", "connector-123")

    assert isinstance(result, list)
    assert len(result) == 2


def test_parse_labels_valid_2_inputs():
    """
    Given: A valid labels string with multiple labels
    When: parse_labels is called
    Then: The function returns a correctly parsed dictionary
    """
    from GCP import parse_labels

    input_str = "key=label1,value=true;key=label2,value=false"
    expected = {"label1": "true", "label2": "false"}

    result = parse_labels(input_str)
    assert result == expected


def test_parse_labels_valid_1_input():
    """
    Given: A valid labels string with a single label
    When: parse_labels is called
    Then: The function returns a correctly parsed dictionary
    """
    from GCP import parse_labels

    input_str_option1 = "key=label1,value=true;"
    input_str_option2 = "key=label1,value=true"
    expected_option1 = {
        "label1": "true",
    }
    expected_option2 = {
        "label1": "true",
    }

    result_option1 = parse_labels(input_str_option1)
    result_option2 = parse_labels(input_str_option2)
    assert result_option1 == expected_option1
    assert result_option2 == expected_option2


def test_handle_permission_error_valid_json_with_matching_permission(mocker):
    """
    Given: An HttpError with JSON content containing a permission error that matches command requirements
    When: handle_permission_error is called with the error
    Then: The function should extract permission info and call return_multiple_permissions_error
    """
    from GCP import GCPIntegration
    from googleapiclient.errors import HttpError
    import json

    command_name = "gcp-compute-instance-labels-set"

    # Create mock HTTP response
    mock_resp = mocker.MagicMock()
    mock_resp.status = 403
    mock_resp.get.return_value = "application/json"

    error_content = {
        "error": {
            "errors": [{"reason": "forbidden"}],
            "message": "Required 'compute.instances.setLabels' permission for "
            "'projects/project/zones/zone/instances/instance_number'",
        }
    }

    # Create HttpError with mocked content
    http_error = HttpError(mock_resp, json.dumps(error_content).encode())

    # Mock demisto functions
    mocker.patch("GCP.demisto.debug")
    mock_return_error = mocker.patch("GCPCOOCApiModule.return_multiple_permissions_error")

    # Execute the function
    GCPIntegration.handle_permission_error(http_error, "test-project", command_name)

    # Verify return_multiple_permissions_error was called with correct parameters
    mock_return_error.assert_called_once()
    error_entries = mock_return_error.call_args[0][0]

    assert len(error_entries) == 1
    assert error_entries[0]["account_id"] == "test-project"
    assert error_entries[0]["name"] == "compute.instances.setLabels"
    assert "compute.instances.setLabels" in error_entries[0]["message"]


def test_handle_permission_error_valid_json_no_matching_permission(mocker):
    """
    Given: An HttpError with JSON content that doesn't match any command requirements
    When: handle_permission_error is called with the error
    Then: The function should use "N/A" as the permission name
    """
    from GCP import GCPIntegration
    from googleapiclient.errors import HttpError
    import json

    # Mock command requirements
    command_name = "gcp-compute-firewall-patch"

    # Create mock HTTP response
    mock_resp = mocker.MagicMock()
    mock_resp.status = 403
    mock_resp.get.return_value = "application/json"

    error_content = {"error": {"errors": [{"reason": "forbidden"}], "message": "Access denied for unknown resource"}}

    # Create HttpError with mocked content
    http_error = HttpError(mock_resp, json.dumps(error_content).encode())

    # Mock demisto functions
    mocker.patch("GCP.demisto.debug")
    mock_return_error = mocker.patch("GCPCOOCApiModule.return_multiple_permissions_error")

    # Execute the function
    GCPIntegration.handle_permission_error(http_error, "test-project", command_name)

    # Verify return_multiple_permissions_error was called with N/A permission
    error_entries = mock_return_error.call_args[0][0]

    assert len(error_entries) == 1
    assert error_entries[0]["account_id"] == "test-project"
    assert error_entries[0]["name"] == "N/A"
    assert "Access denied for unknown resource" in error_entries[0]["message"]


def test_handle_permission_error_multiple_matching_permissions(mocker):
    """
    Given: An HttpError with JSON content containing multiple permissions that match command requirements
    When: handle_permission_error is called with the error
    Then: The function should extract all matching permissions and create multiple error entries
    """
    from GCP import GCPIntegration
    from googleapiclient.errors import HttpError
    import json

    # Mock command requirements with multiple permissions
    command_name = "gcp-compute-firewall-patch"

    # Create mock HTTP response
    mock_resp = mocker.MagicMock()
    mock_resp.status = 403
    mock_resp.get.return_value = "application/json"

    error_content = {
        "error": {
            "errors": [{"reason": "forbidden"}],
            "message": "Required 'compute.firewalls.update' and compute.firewalls.get' permissions for project.",
        }
    }

    # Create HttpError with mocked content
    http_error = HttpError(mock_resp, json.dumps(error_content).encode())

    # Mock demisto functions
    mocker.patch("GCP.demisto.debug")
    mock_return_error = mocker.patch("GCPCOOCApiModule.return_multiple_permissions_error")

    # Execute the function
    GCPIntegration.handle_permission_error(http_error, "test-project", command_name)

    # Verify return_multiple_permissions_error was called with multiple permissions
    error_entries = mock_return_error.call_args[0][0]

    assert len(error_entries) == 2
    permission_names = [entry["name"] for entry in error_entries]
    assert "compute.firewalls.get" in permission_names
    assert "compute.firewalls.update" in permission_names

    for entry in error_entries:
        assert entry["account_id"] == "test-project"
        assert entry["message"] == "Required 'compute.firewalls.update' and compute.firewalls.get' permissions for project."


def test_handle_permission_error_non_json_content_type(mocker):
    """
    Given: An HttpError with non-JSON content type
    When: handle_permission_error is called with the error
    Then: The function should re-raise the original HttpError
    """
    from GCP import GCPIntegration
    from googleapiclient.errors import HttpError

    # Create mock HTTP response with non-JSON content
    mock_resp = mocker.MagicMock()
    mock_resp.status = 403
    mock_resp.get.return_value = "text/html"

    # Create HttpError
    http_error = HttpError(mock_resp, b"<html>Error page</html>")

    # Mock demisto functions
    mocker.patch("GCP.demisto.debug")

    # Execute the function and expect the same error to be raised
    with pytest.raises(SystemExit) as exc_info:
        GCPIntegration.handle_permission_error(http_error, "test-project", "some-command")

    # Verify there was a graceful exist
    assert exc_info.typename == "SystemExit"
    assert exc_info.value.code == 0


def test_handle_permission_error_missing_error_structure(mocker):
    """
    Given: An HttpError with valid JSON but missing expected error structure
    When: handle_permission_error is called with the error
    Then: The function should handle missing keys gracefully
    """
    from GCP import GCPIntegration
    from googleapiclient.errors import HttpError
    import json

    # Mock command requirements
    command_name = "gcp-compute-firewall-patch"

    # Create mock HTTP response with incomplete error structure
    mock_resp = mocker.MagicMock()
    mock_resp.status = 403
    mock_resp.get.return_value = "application/json"

    error_content = {
        "error": {
            "errors": [{}],  # Missing 'reason' key
            # Missing 'message' key
        }
    }

    # Create HttpError with mocked content
    http_error = HttpError(mock_resp, json.dumps(error_content).encode())

    # Mock demisto functions
    mocker.patch("GCP.demisto.debug")
    mock_return_error = mocker.patch("GCPCOOCApiModule.return_multiple_permissions_error")

    # Execute the function and expect a KeyError or similar handling
    # with pytest.raises(SystemExit):
    GCPIntegration.handle_permission_error(http_error, "test-project", command_name)
    error_entries = mock_return_error.call_args[0][0]

    assert len(error_entries) == 1
    assert error_entries[0]["account_id"] == "test-project"
    assert error_entries[0]["name"] == "N/A"


def test_handle_permission_error_case_insensitive_matching(mocker):
    """
    Given: An HttpError with JSON content containing permissions in different cases
    When: handle_permission_error is called with the error
    Then: The function should match permissions case-insensitively
    """
    from GCP import GCPIntegration
    from googleapiclient.errors import HttpError
    import json

    # Mock command requirements
    command_name = "gcp-compute-firewall-patch"

    # Create mock HTTP response
    mock_resp = mocker.MagicMock()
    mock_resp.status = 403
    mock_resp.get.return_value = "application/json"

    error_content = {
        "error": {"errors": [{"reason": "forbidden"}], "message": "Required 'COMPUTE.FIREWALLS.UPDATE' for the resource"}
    }

    # Create HttpError with mocked content
    http_error = HttpError(mock_resp, json.dumps(error_content).encode())

    # Mock demisto functions
    mocker.patch("GCP.demisto.debug")
    mock_return_error = mocker.patch("GCPCOOCApiModule.return_multiple_permissions_error")

    # Execute the function
    GCPIntegration.handle_permission_error(http_error, "test-project", command_name)

    # Verify return_multiple_permissions_error was called with matched permission
    error_entries = mock_return_error.call_args[0][0]

    assert len(error_entries) == 1
    assert error_entries[0]["account_id"] == "test-project"
    assert error_entries[0]["name"] == "compute.firewalls.update"


def test_gcp_compute_instances_list_command_basic_success(mocker):
    """
    Given: Valid credentials and basic arguments
    When: gcp_compute_instances_list_command is called
    Then: The function should return instances list with correct outputs
    """
    from GCP import gcp_compute_instances_list_command

    # Mock arguments
    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
    }

    # Mock API response
    mock_response = util_load_json("test_data/list_instances_response.json")

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.list.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instances_list_command(mock_creds, args)

    # Verify API call parameters
    mock_instances.list.assert_called_once_with(
        project="test-project", zone="us-central1-a", filter=None, maxResults=50, orderBy=None, pageToken=None
    )

    # Verify outputs structure
    assert "GCP.Compute.Instances(val.id && val.id == obj.id)" in result.outputs
    assert "GCP.Compute(true)" in result.outputs
    assert len(result.outputs["GCP.Compute.Instances(val.id && val.id == obj.id)"]) == 2


def test_gcp_compute_instances_list_command_with_pagination(mocker):
    """
    Given: Valid arguments with pagination
    When: gcp_compute_instances_list_command is called with page_token
    Then: The function should handle pagination correctly and return next page token
    """
    from GCP import gcp_compute_instances_list_command

    # Mock arguments
    args = {"project_id": "test-project", "zone": "us-central1-a", "limit": 1, "page_token": "current-page-token"}

    # Mock API response with next page token
    mock_response = {
        "kind": "compute#instanceList",
        "items": [
            {
                "id": "123456789",
                "name": "test-instance-1",
                "kind": "compute#instance",
                "creationTimestamp": "2023-01-01T10:00:00.000-07:00",
                "status": "RUNNING",
                "machineType": "projects/test-project/zones/us-central1-a/machineTypes/n1-standard-1",
                "zone": "projects/test-project/zones/us-central1-a",
            }
        ],
        "nextPageToken": "next-page-token-123",
        "selfLink": "https://www.googleapis.com/compute/v1/projects/test-project/zones/us-central1-a/instances",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.list.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instances_list_command(mock_creds, args)

    # Verify API call parameters include pagination
    mock_instances.list.assert_called_once_with(
        project="test-project", zone="us-central1-a", filter=None, maxResults=1, orderBy=None, pageToken="current-page-token"
    )

    # Verify pagination handling in outputs
    assert result.outputs["GCP.Compute(true)"]["InstancesNextPageToken"] == "next-page-token-123"
    assert "InstancesNextPageToken" in result.raw_response
    assert "nextPageToken" not in result.raw_response
    assert (
        "Run the following command to retrieve the next batch of instances:\n!gcp-compute-instances-list "
        "project_id=test-project zone=us-central1-a page_token=next-page-token-123 limit=1\n" in result.readable_output
    )


def test_gcp_compute_instances_list_command_with_filters_and_ordering(mocker):
    """
    Given: Valid arguments with filters and ordering
    When: gcp_compute_instances_list_command is called with filters and order_by
    Then: The function should pass filters and ordering to the API call
    """
    from GCP import gcp_compute_instances_list_command

    # Mock arguments
    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "filters": "status=RUNNING",
        "order_by": "creationTimestamp desc",
        "limit": 100,
    }

    # Mock API response
    mock_response = {
        "kind": "compute#instanceList",
        "items": [
            {
                "id": "123456789",
                "name": "test-instance-1",
                "kind": "compute#instance",
                "creationTimestamp": "2023-01-01T10:00:00.000-07:00",
                "status": "RUNNING",
                "machineType": "projects/test-project/zones/us-central1-a/machineTypes/n1-standard-1",
                "zone": "projects/test-project/zones/us-central1-a",
            }
        ],
        "selfLink": "https://www.googleapis.com/compute/v1/projects/test-project/zones/us-central1-a/instances",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.list.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instances_list_command(mock_creds, args)

    # Verify API call parameters include filters and ordering
    mock_instances.list.assert_called_once_with(
        project="test-project",
        zone="us-central1-a",
        filter="status=RUNNING",
        maxResults=100,
        orderBy="creationTimestamp desc",
        pageToken=None,
    )

    # Verify successful execution
    assert len(result.outputs["GCP.Compute.Instances(val.id && val.id == obj.id)"]) == 1


def test_gcp_compute_instances_list_command_limit_validation_too_high(mocker):
    """
    Given: Arguments with limit greater than 500
    When: gcp_compute_instances_list_command is called
    Then: The function should raise DemistoException
    """
    from GCP import gcp_compute_instances_list_command, DemistoException

    # Mock arguments with invalid limit
    args = {"project_id": "test-project", "zone": "us-central1-a", "limit": "501"}

    mock_creds = mocker.Mock(spec=Credentials)

    # Execute the function and expect exception
    with pytest.raises(DemistoException) as exc_info:
        gcp_compute_instances_list_command(mock_creds, args)

    assert "The acceptable values of the argument limit are 1 to 500" in str(exc_info.value)
    assert "501" in str(exc_info.value)


def test_gcp_compute_instances_list_command_limit_validation_too_low(mocker):
    """
    Given: Arguments with limit less than 1
    When: gcp_compute_instances_list_command is called
    Then: The function should raise DemistoException
    """
    from GCP import gcp_compute_instances_list_command, DemistoException

    # Mock arguments with invalid limit
    args = {"project_id": "test-project", "zone": "us-central1-a", "limit": "0"}

    mock_creds = mocker.Mock(spec=Credentials)

    # Execute the function and expect exception
    with pytest.raises(DemistoException) as exc_info:
        gcp_compute_instances_list_command(mock_creds, args)

    assert "The acceptable values of the argument limit are 1 to 500" in str(exc_info.value)
    assert "0" in str(exc_info.value)


def test_gcp_compute_instances_list_command_empty_response(mocker):
    """
    Given: Valid arguments but no instances found
    When: gcp_compute_instances_list_command is called
    Then: The function should handle empty response gracefully
    """
    from GCP import gcp_compute_instances_list_command

    # Mock arguments
    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
    }

    # Mock API response with no instances
    mock_response = {
        "kind": "compute#instanceList",
        "id": "projects/test-project/zones/us-central1-a/instances",
        "items": [],
        "selfLink": "https://www.googleapis.com/compute/v1/projects/test-project/zones/us-central1-a/instances",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.list.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instances_list_command(mock_creds, args)

    # Verify empty results are handled properly
    assert len(result.outputs["GCP.Compute.Instances(val.id && val.id == obj.id)"]) == 0


def test_gcp_compute_instance_get_command_basic_success(mocker):
    """
    Given: Valid credentials and basic arguments for getting an instance
    When: gcp_compute_instance_get_command is called
    Then: The function should return instance details with correct outputs
    """
    from GCP import gcp_compute_instance_get_command

    # Mock arguments
    args = {"project_id": "test-project", "zone": "us-central1-a", "instance": "test-instance-1"}

    # Mock API response
    mock_response = {
        "id": "123456789",
        "name": "test-instance-1",
        "kind": "compute#instance",
        "creationTimestamp": "2023-01-01T10:00:00.000-07:00",
        "description": "Test instance for unit testing",
        "status": "RUNNING",
        "machineType": "projects/test-project/zones/us-central1-a/machineTypes/n1-standard-1",
        "zone": "projects/test-project/zones/us-central1-a",
        "networkInterfaces": [
            {
                "network": "projects/test-project/global/networks/default",
                "subnetwork": "projects/test-project/regions/us-central1/subnetworks/default",
            }
        ],
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instance_get_command(mock_creds, args)

    # Verify API call parameters
    mock_instances.get.assert_called_once_with(project="test-project", zone="us-central1-a", instance="test-instance-1")

    # Verify outputs structure
    assert result.outputs_prefix == "GCP.Compute.Instances"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response
    assert result.raw_response == mock_response


def test_gcp_compute_instance_get_command_minimal_response(mocker):
    """
    Given: API response with minimal fields (some optional fields missing)
    When: gcp_compute_instance_get_command is called
    Then: The function should handle missing optional fields gracefully
    """
    from GCP import gcp_compute_instance_get_command

    # Mock arguments
    args = {"project_id": "test-project", "zone": "asia-east1-a", "instance": "minimal-instance"}

    # Mock API response with minimal fields
    mock_response = {
        "id": "555666777",
        "name": "minimal-instance",
        "kind": "compute#instance",
        "status": "PROVISIONING",
        "machineType": "projects/test-project/zones/asia-east1-a/machineTypes/f1-micro",
        # Missing: creationTimestamp, description
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instance_get_command(mock_creds, args)

    # Verify API call
    mock_instances.get.assert_called_once_with(project="test-project", zone="asia-east1-a", instance="minimal-instance")

    # Verify outputs handle missing fields
    assert result.outputs == mock_response
    assert result.outputs["id"] == "555666777"
    assert result.outputs["name"] == "minimal-instance"
    assert "creationTimestamp" not in result.outputs
    assert "description" not in result.outputs


def test_gcp_compute_instance_get_command_complete_response(mocker):
    """
    Given: API response with all possible fields populated
    When: gcp_compute_instance_get_command is called
    Then: The function should handle complete response correctly
    """
    from GCP import gcp_compute_instance_get_command

    # Mock arguments
    args = {"project_id": "test-project", "zone": "us-west2-c", "instance": "full-instance"}

    # Mock API response with all fields
    mock_response = {
        "id": "111222333",
        "name": "full-instance",
        "kind": "compute#instance",
        "creationTimestamp": "2023-03-15T08:45:00.000-07:00",
        "description": "Comprehensive test instance with all fields",
        "status": "RUNNING",
        "machineType": "projects/test-project/zones/us-west2-c/machineTypes/n2-standard-4",
        "zone": "projects/test-project/zones/us-west2-c",
        "tags": {"items": ["web-server", "database"]},
        "labels": {"environment": "production", "team": "backend"},
        "metadata": {"items": [{"key": "startup-script", "value": "#!/bin/bash\necho 'Hello World'"}]},
        "disks": [
            {"type": "PERSISTENT", "mode": "READ_WRITE", "source": "projects/test-project/zones/us-west2-c/disks/full-instance"}
        ],
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instance_get_command(mock_creds, args)

    # Verify complete response is returned
    assert result.outputs == mock_response
    assert result.outputs["tags"]["items"] == ["web-server", "database"]
    assert result.outputs["labels"]["environment"] == "production"
    assert result.outputs["metadata"]["items"][0]["key"] == "startup-script"


def test_gcp_compute_instance_get_command_table_generation(mocker):
    """
    Given: Valid instance data
    When: gcp_compute_instance_get_command is called
    Then: The function should generate readable output table with correct headers and data
    """
    from GCP import gcp_compute_instance_get_command

    # Mock arguments
    args = {"project_id": "test-project", "zone": "us-east1-b", "instance": "table-test-instance"}

    # Mock API response
    mock_response = {
        "id": "444555666",
        "name": "table-test-instance",
        "kind": "compute#instance",
        "creationTimestamp": "2023-04-10T12:00:00.000-07:00",
        "description": "Instance for table testing",
        "status": "TERMINATED",
        "machineType": "projects/test-project/zones/us-east1-b/machineTypes/g1-small",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Generated table output")
    mock_pascal_to_space = mocker.patch("GCP.pascalToSpace")

    # Execute the function
    result = gcp_compute_instance_get_command(mock_creds, args)

    # Verify tableToMarkdown was called with correct parameters
    mock_table.assert_called_once()
    table_call_args = mock_table.call_args

    # Check table title
    assert table_call_args[0][0] == "GCP Instance table-test-instance from zone us-east1-b"

    # Check table data
    table_data = table_call_args[0][1]
    assert table_data["id"] == "444555666"
    assert table_data["name"] == "table-test-instance"
    assert table_data["status"] == "TERMINATED"

    # Check headers
    expected_headers = [
        "id",
        "name",
        "kind",
        "creationTimestamp",
        "description",
        "status",
        "machineType",
        "labels",
        "labelFingerprint",
    ]
    assert table_call_args[1]["headers"] == expected_headers

    # Check other parameters
    assert table_call_args[1]["removeNull"] is True
    assert table_call_args[1]["headerTransform"] == mock_pascal_to_space

    # Verify readable output uses table result
    assert result.readable_output == "Generated table output"


def test_gcp_compute_instance_label_set_command_basic_success(mocker):
    """
    Given: Valid credentials and basic arguments for setting instance labels
    When: gcp_compute_instance_label_set_command is called
    Then: The function should set labels and return operation details with correct outputs
    """
    from GCP import gcp_compute_instance_label_set_command

    # Mock arguments
    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "instance": "test-instance",
        "label_fingerprint": "abc123fingerprint",
        "labels": "key=environment,value=production;key=team,value=backend",
    }

    # Mock API response
    mock_response = {
        "id": "operation-12345",
        "name": "operation-set-labels",
        "kind": "compute#operation",
        "status": "RUNNING",
        "progress": "0",
        "operationType": "setLabels",
        "zone": "projects/test-project/zones/us-central1-a",
        "targetId": "567890",
        "targetLink": "projects/test-project/zones/us-central1-a/instances/test-instance",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.setLabels.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instance_label_set_command(mock_creds, args)

    # Verify API call parameters
    expected_body = {"labels": {"environment": "production", "team": "backend"}, "labelFingerprint": "abc123fingerprint"}
    mock_instances.setLabels.assert_called_once_with(
        project="test-project", zone="us-central1-a", instance="test-instance", body=expected_body
    )

    # Verify outputs structure
    assert result.outputs_prefix == "GCP.Compute.Operations"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response
    assert result.raw_response == mock_response


def test_gcp_compute_instance_label_set_command_no_labels(mocker):
    """
    Given: Valid arguments with empty labels string
    When: gcp_compute_instance_label_set_command is called
    Then: An exception should be raised for empty labels.
    """
    from GCP import gcp_compute_instance_label_set_command

    # Mock arguments with empty labels
    args = {
        "project_id": "test-project",
        "zone": "asia-southeast1-a",
        "instance": "test-instance-3",
        "label_fingerprint": "xyz789fingerprint",
        "labels": "''",
    }

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)

    # Execute the function
    with pytest.raises(ValueError) as e:
        gcp_compute_instance_label_set_command(mock_creds, args)

    assert "Could not parse field" in str(e.value)


def test_gcp_compute_instance_label_set_command_multiple_labels(mocker):
    """
    Given: Valid arguments with multiple complex labels
    When: gcp_compute_instance_label_set_command is called
    Then: The function should parse and set all labels correctly
    """
    from GCP import gcp_compute_instance_label_set_command

    # Mock arguments with multiple labels
    args = {
        "project_id": "test-project",
        "zone": "us-east1-c",
        "instance": "multi-label-instance",
        "label_fingerprint": "multi123fingerprint",
        "labels": "key=env,value=staging;key=app,value=frontend;key=version,value=v2.1.0;key=owner,value=team-alpha",
    }

    # Mock API response
    mock_response = {
        "id": "operation-22222",
        "name": "operation-multi-labels",
        "kind": "compute#operation",
        "status": "RUNNING",
        "progress": "25",
        "operationType": "setLabels",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.setLabels.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instance_label_set_command(mock_creds, args)

    # Verify API call with all labels
    expected_body = {
        "labels": {"env": "staging", "app": "frontend", "version": "v2.1.0", "owner": "team-alpha"},
        "labelFingerprint": "multi123fingerprint",
    }
    mock_instances.setLabels.assert_called_once_with(
        project="test-project", zone="us-east1-c", instance="multi-label-instance", body=expected_body
    )

    assert result.outputs == mock_response


def test_gcp_compute_instance_label_set_command_minimal_response(mocker):
    """
    Given: API response with minimal fields
    When: gcp_compute_instance_label_set_command is called
    Then: The function should handle missing optional fields gracefully in data_res
    """
    from GCP import gcp_compute_instance_label_set_command

    # Mock arguments
    args = {
        "project_id": "test-project",
        "zone": "us-central1-b",
        "instance": "minimal-response-instance",
        "label_fingerprint": "minimal123",
        "labels": "key=test,value=minimal",
    }

    # Mock API response with minimal fields
    mock_response = {
        "id": "operation-33333",
        "kind": "compute#operation",
        "status": "DONE",
        # Missing: name, progress, operationType
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.setLabels.return_value.execute.return_value = mock_response

    # Mock the build function and table generation
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Generated table")

    # Execute the function
    result = gcp_compute_instance_label_set_command(mock_creds, args)

    # Verify table generation handles missing fields
    mock_table.assert_called_once()
    table_data = mock_table.call_args[0][1]

    assert table_data["id"] == "operation-33333"
    assert table_data["status"] == "DONE"
    assert table_data["kind"] == "compute#operation"
    assert table_data["name"] is None
    assert table_data["progress"] is None
    assert table_data["operationType"] is None

    assert result.readable_output == "Generated table"
    assert result.outputs == mock_response


def test_parse_labels_empty_string():
    """
    Given: An empty labels string
    When: parse_labels is called
    Then: The function returns an empty dictionary
    """
    from GCP import parse_labels

    input_str = ""
    expected = {}

    result = parse_labels(input_str)
    assert result == expected


def test_parse_labels_whitespace_only():
    """
    Given: A labels string with only whitespace
    When: parse_labels is called
    Then: The function returns an empty dictionary
    """
    from GCP import parse_labels

    input_str = "   "
    expected = {}

    result = parse_labels(input_str)
    assert result == expected


def test_parse_labels_single_label_with_trailing_semicolon():
    """
    Given: A valid labels string with a single label and trailing semicolon
    When: parse_labels is called
    Then: The function returns a correctly parsed dictionary
    """
    from GCP import parse_labels

    input_str = "key=environment,value=PRODUCTION;"
    expected = {"environment": "production"}

    result = parse_labels(input_str)
    assert result == expected


def test_parse_labels_case_conversion():
    """
    Given: A labels string with mixed case keys and values
    When: parse_labels is called
    Then: The function converts both keys and values to lowercase
    """
    from GCP import parse_labels

    input_str = "key=Environment,value=PRODUCTION;key=TEAM,value=Backend"
    expected = {"environment": "production", "team": "backend"}

    result = parse_labels(input_str)
    assert result == expected


def test_parse_labels_special_characters_in_values():
    """
    Given: A labels string with special characters in values
    When: parse_labels is called
    Then: The function handles special characters correctly
    """
    from GCP import parse_labels

    input_str = "key=version,value=v2.1.0;key=branch,value=feature-branch_123"
    expected = {"version": "v2.1.0", "branch": "feature-branch_123"}

    result = parse_labels(input_str)
    assert result == expected


def test_parse_labels_empty_segments():
    """
    Given: A labels string with empty segments between semicolons
    When: parse_labels is called
    Then: The function skips empty segments and processes valid ones
    """
    from GCP import parse_labels

    input_str = "key=app,value=web;;key=env,value=test;"
    expected = {"app": "web", "env": "test"}

    result = parse_labels(input_str)
    assert result == expected


def test_parse_labels_malformed_missing_key():
    """
    Given: A labels string missing the key part
    When: parse_labels is called
    Then: The function raises a ValueError with appropriate message
    """
    from GCP import parse_labels

    input_str = "value=production"
    with pytest.raises(ValueError) as e:
        parse_labels(input_str)

    assert "Could not parse field" in str(e.value)
    assert "value=production" in str(e.value)
    assert "Please make sure you provided like so: key=abc,value=123" in str(e.value)


def test_parse_labels_malformed_missing_value():
    """
    Given: A labels string missing the value part
    When: parse_labels is called
    Then: The function raises a ValueError with appropriate message
    """
    from GCP import parse_labels

    input_str = "key=environment"
    with pytest.raises(ValueError) as e:
        parse_labels(input_str)

    assert "Could not parse field" in str(e.value)
    assert "key=environment" in str(e.value)
    assert "Please make sure you provided like so: key=abc,value=123" in str(e.value)


def test_parse_labels_malformed_wrong_separator():
    """
    Given: A labels string using wrong separator between key and value
    When: parse_labels is called
    Then: The function raises a ValueError with appropriate message
    """
    from GCP import parse_labels

    input_str = "key:environment,value:production"
    with pytest.raises(ValueError) as e:
        parse_labels(input_str)

    assert "Could not parse field" in str(e.value)
    assert "key:environment,value:production" in str(e.value)
    assert "Please make sure you provided like so: key=abc,value=123" in str(e.value)


def test_parse_labels_malformed_extra_equals():
    """
    Given: A labels string with extra equals signs
    When: parse_labels is called
    Then: The function raises a ValueError with appropriate message
    """
    from GCP import parse_labels

    input_str = "key=env=prod,value=test"
    with pytest.raises(ValueError) as e:
        parse_labels(input_str)

    assert "Could not parse field" in str(e.value)
    assert "key=env=prod,value=test" in str(e.value)
    assert "Please make sure you provided like so: key=abc,value=123" in str(e.value)


def test_parse_labels_numeric_values():
    """
    Given: A labels string with numeric values
    When: parse_labels is called
    Then: The function converts numeric values to lowercase strings
    """
    from GCP import parse_labels

    input_str = "key=port,value=8080;key=instances,value=3"
    expected = {"port": "8080", "instances": "3"}

    result = parse_labels(input_str)
    assert result == expected


def test_parse_labels_duplicate_keys():
    """
    Given: A labels string with duplicate keys
    When: parse_labels is called
    Then: The function updates with the last value for duplicate keys
    """
    from GCP import parse_labels

    input_str = "key=env,value=dev;key=app,value=web;key=env,value=prod"
    expected = {"env": "prod", "app": "web"}

    result = parse_labels(input_str)
    assert result == expected


def test_parse_labels_mixed_valid_invalid():
    """
    Given: A labels string with mix of valid and invalid segments
    When: parse_labels is called
    Then: The function raises a ValueError on the first invalid segment
    """
    from GCP import parse_labels

    input_str = "key=env,value=prod;invalid_format;key=app,value=web"
    with pytest.raises(ValueError) as e:
        parse_labels(input_str)

    assert "Could not parse field" in str(e.value)
    assert "invalid_format" in str(e.value)
    assert "Please make sure you provided like so: key=abc,value=123" in str(e.value)


def test_parse_labels_empty_key_value():
    """
    Given: A labels string with empty key or value
    When: parse_labels is called
    Then: An exception is raised.
    """
    from GCP import parse_labels

    input_str = "key=,value=empty_key;key=empty_value,value="

    with pytest.raises(ValueError) as e:
        parse_labels(input_str)
    assert "Could not parse field" in str(e.value)


def test_parse_labels_complex_valid_format():
    """
    Given: A complex labels string with multiple valid labels including special characters
    When: parse_labels is called
    Then: The function returns correctly parsed dictionary with all labels
    """
    from GCP import parse_labels

    input_str = (
        "key=app-name,value=my-web-app;key=version_tag,value=v1.2.3-beta;key=environment,value=STAGING;key=owner.team,"
        "value=Platform_Team"
    )
    expected = {"app-name": "my-web-app", "version_tag": "v1.2.3-beta", "environment": "staging", "owner.team": "platform_team"}

    result = parse_labels(input_str)
    assert result == expected


def test_gcp_compute_instance_label_set_command_add_labels_true(mocker):
    """
    Given: Valid arguments with add_labels=true and existing instance labels
    When: gcp_compute_instance_label_set_command is called
    Then: The function should merge new labels with existing ones
    """
    from GCP import gcp_compute_instance_label_set_command

    # Mock arguments with add_labels=true
    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "instance": "test-instance",
        "label_fingerprint": "abc123fingerprint",
        "labels": "key=newlabel,value=newvalue;key=app,value=updated",
        "add_labels": "true",
    }

    # Mock relevant instance data with current labels
    mock_instance_response = {
        "id": "567890",
        "name": "test-instance",
        "labels": {"environment": "production", "app": "oldvalue", "team": "backend"},
    }

    # Mock setLabels operation response
    mock_operation_response = {
        "id": "operation-12345",
        "name": "operation-set-labels",
        "kind": "compute#operation",
        "status": "RUNNING",
        "progress": "0",
        "operationType": "setLabels",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.get.return_value.execute.return_value = mock_instance_response
    mock_instances.setLabels.return_value.execute.return_value = mock_operation_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instance_label_set_command(mock_creds, args)

    # Verify get was called to fetch existing labels
    mock_instances.get.assert_called_once_with(project="test-project", zone="us-central1-a", instance="test-instance")

    # Verify setLabels was called with merged labels
    expected_body = {
        "labels": {
            "environment": "production",
            "team": "backend",
            "newlabel": "newvalue",
            "app": "updated",  # Should override existing value
        },
        "labelFingerprint": "abc123fingerprint",
    }
    mock_instances.setLabels.assert_called_once_with(
        project="test-project", zone="us-central1-a", instance="test-instance", body=expected_body
    )

    assert result.outputs == mock_operation_response


def test_validate_bucket_policy_for_set_add_mode_valid():
    """
    Given: A minimal valid policy for add=true (merge mode)
    When: _validate_bucket_policy_for_set is called
    Then: No exception is raised
    """
    from GCP import _validate_bucket_policy_for_set

    policy = {"bindings": [{"role": "roles/storage.objectViewer", "members": ["user:alice@example.com"]}]}

    # Should not raise
    _validate_bucket_policy_for_set(policy, add_mode=True)


def test_validate_bucket_policy_for_set_add_mode_missing_role():
    """
    Given: A binding without role in add=true mode
    When: _validate_bucket_policy_for_set is called
    Then: DemistoException is raised mentioning 'role'
    """
    from GCP import _validate_bucket_policy_for_set, DemistoException

    policy = {"bindings": [{"members": ["allUsers"]}]}
    with pytest.raises(DemistoException) as e:
        _validate_bucket_policy_for_set(policy, add_mode=True)
    assert "role" in str(e.value)


def test_validate_bucket_policy_for_set_add_mode_members_not_list():
    """
    Given: A binding with members not as list in add=true mode
    When: _validate_bucket_policy_for_set is called
    Then: DemistoException is raised mentioning 'members'
    """
    from GCP import _validate_bucket_policy_for_set, DemistoException

    policy = {"bindings": [{"role": "roles/storage.objectViewer", "members": "allUsers"}]}
    with pytest.raises(DemistoException) as e:
        _validate_bucket_policy_for_set(policy, add_mode=True)
    assert "members" in str(e.value)


def test_validate_bucket_policy_for_set_condition_requires_version():
    """
    Given: A binding with condition but policy.version < 3
    When: _validate_bucket_policy_for_set is called
    Then: DemistoException is raised about version requirement
    """
    from GCP import _validate_bucket_policy_for_set, DemistoException

    policy = {
        "version": 1,
        "bindings": [
            {
                "role": "roles/storage.objectViewer",
                "members": ["group:security@example.com"],
                "condition": {"title": "t", "expression": "true"},
            }
        ],
    }

    with pytest.raises(DemistoException) as e:
        _validate_bucket_policy_for_set(policy, add_mode=False)
    assert "version" in str(e.value)


def test_validate_bucket_policy_for_set_replace_mode_invalid_bindings_type():
    """
    Given: Replace mode policy with invalid bindings type (dict instead of list)
    When: _validate_bucket_policy_for_set is called with add_mode=False
    Then: DemistoException is raised
    """
    from GCP import _validate_bucket_policy_for_set, DemistoException

    policy = {"bindings": {"role": "roles/storage.objectViewer", "members": ["allUsers"]}}
    with pytest.raises(DemistoException):
        _validate_bucket_policy_for_set(policy, add_mode=False)


def test_format_gcp_datetime():
    """
    Given: An RFC3339 timestamp string with Z suffix
    When: _format_gcp_datetime is called
    Then: It returns a formatted timestamp in '%Y-%m-%d %H:%M:%S'
    """
    from GCP import _format_gcp_datetime

    assert _format_gcp_datetime(None) is None
    assert _format_gcp_datetime("2023-01-01T12:34:56Z") == "2023-01-01 12:34:56"


def test_is_ubla_enabled_true_false_and_exception(mocker):
    """
    Given: Bucket metadata responses for UBLA enabled/disabled and an exception case
    When: _is_ubla_enabled is called
    Then: It returns True/False accordingly and False on exception
    """
    from GCP import _is_ubla_enabled

    # Mock storage client chain
    storage_client = mocker.MagicMock()
    buckets = storage_client.buckets.return_value

    # Enabled case
    buckets.get.return_value.execute.return_value = {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}}
    assert _is_ubla_enabled(storage_client, "b1") is True

    # Disabled case
    buckets.get.return_value.execute.return_value = {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}}}
    assert _is_ubla_enabled(storage_client, "b1") is False

    # Exception case
    buckets.get.return_value.execute.side_effect = Exception("boom")
    assert _is_ubla_enabled(storage_client, "b1") is False


def test_is_ubla_error_variants():
    """
    Given: Error objects with 400 status and UBLA phrase in content (str/bytes) and non-matching cases
    When: _is_ubla_error is called
    Then: It returns True only for 400 with UBLA phrase
    """
    from GCP import _is_ubla_error
    from googleapiclient.errors import HttpError

    class Err(HttpError):
        def __init__(self, status, content):
            self.resp = type("R", (), {"status": status})()
            self.content = content

    assert _is_ubla_error(Err(400, "Uniform Bucket-Level Access must be enabled")) is True
    assert _is_ubla_error(Err(400, b"...uniform bucket-level access is required...")) is True
    assert _is_ubla_error(Err(403, "uniform bucket-level access")) is False
    assert _is_ubla_error(Err(400, "other error")) is False


def test_storage_bucket_list_basic(mocker):
    """
    Given: Project with two buckets returned
    When: storage_bucket_list is called
    Then: API called with request params and outputs are normalized
    """
    from GCP import storage_bucket_list

    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.list.return_value.execute.return_value = {
        "items": [
            {
                "name": "b1",
                "timeCreated": "2024-01-01T00:00:00Z",
                "updated": "2024-01-02T00:00:00Z",
                "owner": {"entityId": "123"},
                "location": "US",
                "storageClass": "STANDARD",
            }
        ]
    }

    args = {"project_id": "p1", "limit": "10", "prefix": "p", "page_token": "t"}

    result = storage_bucket_list(mock_storage, args)

    mock_buckets.list.assert_called_with(project="p1", maxResults=10, prefix="p", pageToken="t")
    assert result.outputs["GCP.Storage.Buckets(val.name && val.name == obj.name)"][0]["name"] == "b1"


def test_storage_bucket_list_deprecated_command_keeps_singular_context(mocker):
    """
    Given:
        - The deprecated command name gcp-storage-bucket-list is invoked.
    When:
        - storage_bucket_list is called.
    Then:
        - The result uses the singular outputs_prefix GCP.Storage.Bucket with a plain list output,
          preserving backward compatibility for existing playbooks.
    """
    from GCP import storage_bucket_list

    # Given: the deprecated singular command name and a bucket API response
    mocker.patch.object(demisto, "command", return_value="gcp-storage-bucket-list")

    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.list.return_value.execute.return_value = {
        "items": [
            {
                "name": "b1",
                "timeCreated": "2024-01-01T00:00:00Z",
                "updated": "2024-01-02T00:00:00Z",
                "owner": {"entityId": "123"},
                "location": "US",
                "storageClass": "STANDARD",
            }
        ]
    }

    # When: the command function is executed
    result = storage_bucket_list(mock_storage, {"project_id": "p1"})

    # Then: the singular prefix and list output are preserved
    assert result.outputs_prefix == "GCP.Storage.Bucket"
    assert result.outputs[0]["name"] == "b1"


def test_storage_bucket_get_basic(mocker):
    """
    Given: A bucket exists
    When: storage_bucket_get is called
    Then: It fetches via buckets().get and returns normalized fields
    """
    from GCP import storage_bucket_get

    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.get.return_value.execute.return_value = {
        "name": "b1",
        "timeCreated": "2024-01-01T00:00:00Z",
        "updated": "2024-01-02T00:00:00Z",
        "owner": {"entityId": "123"},
        "location": "US",
        "storageClass": "STANDARD",
    }

    result = storage_bucket_get(mock_storage, {"bucket_name": "b1"})

    mock_buckets.get.assert_called_with(bucket="b1")
    assert result.outputs_prefix == "GCP.Storage.Buckets"
    assert result.outputs["name"] == "b1"


def test_storage_bucket_objects_list_basic(mocker):
    """
    Given: A bucket with two objects
    When: storage_bucket_objects_list is called
    Then: objects().list is called with args and outputs normalized
    """
    from GCP import storage_bucket_objects_list

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.list.return_value.execute.return_value = {
        "items": [
            {
                "name": "o1",
                "bucket": "b1",
                "contentType": "text/plain",
                "size": "1",
                "timeCreated": "2024-01-01T00:00:00Z",
                "updated": "2024-01-02T00:00:00Z",
                "md5Hash": "md5",
                "crc32c": "crc",
                "id": "bucket_name/object_name/generation_number",
            }
        ]
    }

    args = {"bucket_name": "b1", "prefix": "p/", "delimiter": "/", "limit": "5", "page_token": "tok"}
    result = storage_bucket_objects_list(mock_storage, args)

    mock_objects.list.assert_called_with(bucket="b1", prefix="p/", delimiter="/", maxResults=5, pageToken="tok")
    assert "GCP.Storage.Buckets(val.name && val.name == obj.name)" in result.outputs
    assert result.outputs["GCP.Storage.Buckets(val.name && val.name == obj.name)"]["Objects"][0]["name"] == "o1"


def test_storage_bucket_objects_list_merges_with_context(mocker):
    """
    Given: A bucket that already has objects in the context, and a new page holding an existing and a new object
    When: storage_bucket_objects_list is called
    Then: The existing object is replaced, the new object is appended, and other buckets are left untouched
    """
    from GCP import storage_bucket_objects_list

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.list.return_value.execute.return_value = {
        "items": [{"name": "o1", "bucket": "b1", "size": "2"}, {"name": "o2", "bucket": "b1", "size": "3"}]
    }
    mocker.patch.object(
        demisto,
        "context",
        return_value={
            "GCP": {
                "Storage": {
                    "Buckets": [
                        {"name": "b1", "Objects": [{"name": "o1", "bucket": "b1", "size": "1"}]},
                        {"name": "b2", "Objects": [{"name": "other", "bucket": "b2", "size": "9"}]},
                    ]
                }
            }
        },
    )

    result = storage_bucket_objects_list(mock_storage, {"bucket_name": "b1"})

    bucket_output = result.outputs["GCP.Storage.Buckets(val.name && val.name == obj.name)"]
    assert bucket_output["name"] == "b1"
    assert bucket_output["Objects"] == [
        {"name": "o1", "bucket": "b1", "size": "2"},
        {"name": "o2", "bucket": "b1", "size": "3"},
    ]


def test_merge_context_items_flat_layout_replaces_and_appends(mocker):
    """
    Given:
        - A context path holding a flat list of items, one of which is returned again by the new page.
    When:
        - _merge_context_items is called without items_key (flat layout).
    Then:
        - The already-known item is replaced by the fresh version, the unseen item is appended,
          and the original ordering is preserved.
    """
    # Given
    from GCP import _merge_context_items

    mocker.patch.object(
        demisto,
        "context",
        return_value={"GCP": {"Compute": {"Firewall": [{"name": "f1", "size": "1"}, {"name": "f2", "size": "2"}]}}},
    )

    # When
    merged = _merge_context_items("GCP.Compute.Firewall", [{"name": "f1", "size": "9"}, {"name": "f3", "size": "3"}])

    # Then
    assert merged == [
        {"name": "f1", "size": "9"},
        {"name": "f2", "size": "2"},
        {"name": "f3", "size": "3"},
    ]


def test_merge_context_items_flat_layout_with_custom_id_key(mocker):
    """
    Given:
        - A context path holding items identified by "id" rather than the default "name".
    When:
        - _merge_context_items is called with id_key="id".
    Then:
        - Items are de-duplicated by "id", so the existing entry is replaced instead of duplicated.
    """
    # Given
    from GCP import _merge_context_items

    mocker.patch.object(
        demisto,
        "context",
        return_value={"GCP": {"Compute": {"Snapshots": [{"id": "s1", "name": "old"}]}}},
    )

    # When
    merged = _merge_context_items(
        "GCP.Compute.Snapshots",
        [{"id": "s1", "name": "new"}, {"id": "s2", "name": "second"}],
        id_key="id",
    )

    # Then
    assert merged == [{"id": "s1", "name": "new"}, {"id": "s2", "name": "second"}]


def test_merge_context_items_flat_layout_normalizes_single_dict(mocker):
    """
    Given:
        - A context path holding a single item as a dict rather than a list.
    When:
        - _merge_context_items is called.
    Then:
        - The single dict is treated as a one-item list and merged rather than being discarded.
    """
    # Given
    from GCP import _merge_context_items

    mocker.patch.object(
        demisto,
        "context",
        return_value={"GCP": {"Compute": {"Firewall": {"name": "f1", "size": "1"}}}},
    )

    # When
    merged = _merge_context_items("GCP.Compute.Firewall", [{"name": "f2", "size": "2"}])

    # Then
    assert merged == [{"name": "f1", "size": "1"}, {"name": "f2", "size": "2"}]


def test_merge_context_items_nested_layout_merges_only_matching_parent(mocker):
    """
    Given:
        - A context path holding parent entries, each nesting its own items list.
    When:
        - _merge_context_items is called with items_key, parent_id_key and parent_id_value.
    Then:
        - Only the items of the matching parent are merged, and items of other parents are ignored.
    """
    # Given
    from GCP import _merge_context_items

    mocker.patch.object(
        demisto,
        "context",
        return_value={
            "GCP": {
                "Storage": {
                    "Buckets": [
                        {"name": "b1", "Objects": [{"name": "o1", "size": "1"}]},
                        {"name": "b2", "Objects": [{"name": "other", "size": "9"}]},
                    ]
                }
            }
        },
    )

    # When
    merged = _merge_context_items(
        "GCP.Storage.Buckets",
        [{"name": "o2", "size": "2"}],
        items_key="Objects",
        parent_id_key="name",
        parent_id_value="b1",
    )

    # Then
    assert merged == [{"name": "o1", "size": "1"}, {"name": "o2", "size": "2"}]


def test_merge_context_items_when_context_is_empty_returns_new_items_only(mocker):
    """
    Given:
        - An empty context, as on the very first page of a paginated command.
    When:
        - _merge_context_items is called.
    Then:
        - Only the newly fetched items are returned, with no error raised.
    """
    # Given
    from GCP import _merge_context_items

    mocker.patch.object(demisto, "context", return_value={})

    # When
    merged = _merge_context_items("GCP.Storage.Buckets", [{"name": "o1"}])

    # Then
    assert merged == [{"name": "o1"}]


def test_merge_context_items_skips_malformed_entries_and_items_without_id(mocker):
    """
    Given:
        - A context containing a non-dict entry, and new items where one is missing the identifying key.
    When:
        - _merge_context_items is called.
    Then:
        - The malformed context entry and the unidentifiable item are skipped instead of raising.
    """
    # Given
    from GCP import _merge_context_items

    mocker.patch.object(
        demisto,
        "context",
        return_value={"GCP": {"Compute": {"Firewall": ["not-a-dict", {"name": "f1"}, {"no_name": "x"}]}}},
    )

    # When
    merged = _merge_context_items("GCP.Compute.Firewall", [{"name": "f2"}, {"no_name": "y"}])

    # Then
    assert merged == [{"name": "f1"}, {"name": "f2"}]


def test_storage_bucket_policy_list_with_version(mocker):
    """
    Given: A bucket policy exists
    When: storage_bucket_policy_list is called with requested_policy_version
    Then: It calls getIamPolicy with optionsRequestedPolicyVersion and returns policy
    """
    from GCP import storage_bucket_policy_list

    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.getIamPolicy.return_value.execute.return_value = {"version": 3, "etag": "abc", "bindings": []}

    args = {"bucket_name": "b1", "requested_policy_version": "3"}
    result = storage_bucket_policy_list(mock_storage, args)

    mock_buckets.getIamPolicy.assert_called_with(bucket="b1", optionsRequestedPolicyVersion=3)
    assert result.outputs_prefix == "GCP.Storage.BucketPolicies"
    assert result.outputs["version"] == 3


def test_storage_bucket_policy_list_deprecated_command_keeps_singular_context(mocker):
    """
    Given:
        - The deprecated command name gcp-storage-bucket-policy-list is invoked.
    When:
        - storage_bucket_policy_list is called.
    Then:
        - The result uses the singular outputs_prefix GCP.Storage.BucketPolicy,
          preserving backward compatibility for existing playbooks.
    """
    from GCP import storage_bucket_policy_list

    # Given: the deprecated singular command name and a bucket policy API response
    mocker.patch.object(demisto, "command", return_value="gcp-storage-bucket-policy-list")

    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.getIamPolicy.return_value.execute.return_value = {"version": 3, "etag": "abc", "bindings": []}

    # When: the command function is executed
    result = storage_bucket_policy_list(mock_storage, {"bucket_name": "b1"})

    # Then: the singular prefix is preserved
    assert result.outputs_prefix == "GCP.Storage.BucketPolicy"


def test_storage_bucket_policy_set_basic(mocker):
    """
    Given: A policy document to apply
    When: storage_bucket_policy_set is called
    Then: It calls setIamPolicy with body and returns response
    """
    from GCP import storage_bucket_policy_set

    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.setIamPolicy.return_value.execute.return_value = {"version": 3, "etag": "etag1"}

    policy = {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}
    args = {"bucket_name": "b1", "policy": json.dumps(policy), "add": "false"}
    result = storage_bucket_policy_set(mock_storage, args)

    mock_buckets.setIamPolicy.assert_called_with(bucket="b1", body=policy)
    assert result.outputs_prefix == "GCP.Storage.BucketPolicies"
    assert result.outputs["etag"] == "etag1"


def test_storage_bucket_object_policy_list_normal_and_ubla(mocker):
    """
    Given: UBLA disabled and enabled scenarios
    When: storage_bucket_object_policy_list is called
    Then: It lists object ACLs when UBLA disabled, and returns bucket policy when enabled
    """
    from GCP import storage_bucket_object_policy_list

    # Case 1: UBLA disabled
    mock_storage = mocker.Mock()
    mock_oac = mocker.Mock()
    mock_storage.objectAccessControls.return_value = mock_oac
    mock_oac.list.return_value.execute.return_value = {"items": [{"entity": "allUsers", "role": "READER"}]}
    mocker.patch("GCP._is_ubla_enabled", return_value=False)

    result = storage_bucket_object_policy_list(mock_storage, {"bucket_name": "b1", "object_name": "o1"})
    mock_oac.list.assert_called_with(bucket="b1", object="o1")
    assert result.outputs_prefix == "GCP.Storage.BucketObjectPolicies"
    assert result.outputs[0]["entity"] == "allUsers"

    # Case 2: UBLA enabled -> delegates to bucket policy list
    mocker.patch("GCP._is_ubla_enabled", return_value=True)
    # Patch bucket policy list to observe delegation
    mocker.patch("GCP.storage_bucket_policy_list", return_value=MagicMock(outputs_prefix="GCP.Storage.BucketObjectPolicies"))
    result2 = storage_bucket_object_policy_list(mock_storage, {"bucket_name": "b1", "object_name": "o1"})
    assert result2.outputs_prefix == "GCP.Storage.BucketObjectPolicies"


def test_storage_bucket_object_policy_list_deprecated_command_keeps_singular_context(mocker):
    """
    Given:
        - The deprecated command name gcp-storage-bucket-object-policy-list is invoked with UBLA disabled.
    When:
        - storage_bucket_object_policy_list is called.
    Then:
        - The result uses the singular outputs_prefix GCP.Storage.BucketObjectPolicy,
          preserving backward compatibility for existing playbooks.
    """
    from GCP import storage_bucket_object_policy_list

    # Given: the deprecated singular command name, UBLA disabled, and an object ACL API response
    mocker.patch.object(demisto, "command", return_value="gcp-storage-bucket-object-policy-list")

    mock_storage = mocker.Mock()
    mock_oac = mocker.Mock()
    mock_storage.objectAccessControls.return_value = mock_oac
    mock_oac.list.return_value.execute.return_value = {"items": [{"entity": "allUsers", "role": "READER"}]}
    mocker.patch("GCP._is_ubla_enabled", return_value=False)

    # When: the command function is executed
    result = storage_bucket_object_policy_list(mock_storage, {"bucket_name": "b1", "object_name": "o1"})

    # Then: the singular prefix is preserved
    assert result.outputs_prefix == "GCP.Storage.BucketObjectPolicy"


def test_storage_bucket_object_policy_set_update_then_insert(mocker):
    """
    Given: An ACL entry to apply
    When: storage_bucket_object_policy_set is called
    Then: It tries update first; if update raises, it falls back to insert
    """
    from GCP import storage_bucket_object_policy_set

    mock_storage = mocker.Mock()
    mock_oac = mocker.Mock()
    mock_storage.objectAccessControls.return_value = mock_oac

    # Patch fails, insert succeeds
    mock_oac.patch.return_value.execute.side_effect = Exception("not found")
    mock_oac.insert.return_value.execute.return_value = {"entity": "allUsers", "role": "READER"}

    mocker.patch("GCP._is_ubla_enabled", return_value=False)

    args = {"bucket_name": "b1", "object_name": "o1", "policy": json.dumps({"entity": "allUsers", "role": "READER"})}
    result = storage_bucket_object_policy_set(mock_storage, args)

    mock_oac.patch.assert_called()
    mock_oac.insert.assert_called()
    assert result.outputs_prefix == "GCP.Storage.BucketObjectPolicies"
    assert result.outputs[0]["entity"] == "allUsers"


def test_storage_bucket_object_policy_set_update_success(mocker):
    """
    Given: An ACL entry for which update succeeds
    When: storage_bucket_object_policy_set is called
    Then: It returns the update response and does not call insert
    """
    from GCP import storage_bucket_object_policy_set

    mock_storage = mocker.Mock()
    mock_oac = mocker.Mock()
    mock_storage.objectAccessControls.return_value = mock_oac
    mock_oac.patch.return_value.execute.return_value = {"entity": "user:a@example.com", "role": "WRITER"}

    mocker.patch("GCP._is_ubla_enabled", return_value=False)

    args = {"bucket_name": "b1", "object_name": "o1", "policy": json.dumps({"entity": "user:a@example.com", "role": "WRITER"})}
    result = storage_bucket_object_policy_set(mock_storage, args)

    mock_oac.patch.assert_called()
    mock_oac.insert.assert_not_called()
    assert result.outputs[0]["role"] == "WRITER"


def test_storage_bucket_object_policy_set_ubla_short_circuit(mocker):
    """
    Given: UBLA is enabled on bucket
    When: storage_bucket_object_policy_set is called
    Then: It short-circuits with guidance and does not call ObjectAccessControls
    """
    from GCP import storage_bucket_object_policy_set

    mock_storage = mocker.Mock()
    mocker.patch("GCP._is_ubla_enabled", return_value=True)

    args = {"bucket_name": "b1", "object_name": "o1", "policy": json.dumps({"entity": "allUsers", "role": "READER"})}
    result = storage_bucket_object_policy_set(mock_storage, args)

    # Should be a guidance readable output and no outputs list
    assert "Uniform Bucket-Level Access (UBLA) is enabled" in result.readable_output


def test_gcp_compute_instance_label_set_command_add_labels_no_existing(mocker):
    """
    Given: Valid arguments with add_labels=true but instance has no existing labels
    When: gcp_compute_instance_label_set_command is called
    Then: The function should handle missing labels field gracefully
    """
    from GCP import gcp_compute_instance_label_set_command

    # Mock arguments with add_labels=true
    args = {
        "project_id": "test-project",
        "zone": "us-west1-b",
        "instance": "new-instance",
        "label_fingerprint": "xyz789fingerprint",
        "labels": "key=firstlabel,value=firstvalue",
        "add_labels": "true",
    }

    # Mock instance response without labels field
    mock_instance_response = {
        "id": "111222333",
        "name": "new-instance",
        # No labels field
    }

    # Mock setLabels operation response
    mock_operation_response = {"id": "operation-99999", "kind": "compute#operation", "status": "DONE"}

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.get.return_value.execute.return_value = mock_instance_response
    mock_instances.setLabels.return_value.execute.return_value = mock_operation_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instance_label_set_command(mock_creds, args)

    # Verify setLabels was called with only new labels (no existing to merge)
    expected_body = {"labels": {"firstlabel": "firstvalue"}, "labelFingerprint": "xyz789fingerprint"}
    mock_instances.setLabels.assert_called_once_with(
        project="test-project", zone="us-west1-b", instance="new-instance", body=expected_body
    )

    assert result.outputs == mock_operation_response


def test_gcp_compute_instance_label_set_command_add_labels_false(mocker):
    """
    Given: Valid arguments with add_labels=false (default behavior)
    When: gcp_compute_instance_label_set_command is called
    Then: The function should not fetch existing labels and only set new ones
    """
    from GCP import gcp_compute_instance_label_set_command

    # Mock arguments with add_labels=false (explicit)
    args = {
        "project_id": "test-project",
        "zone": "europe-west1-c",
        "instance": "replace-labels-instance",
        "label_fingerprint": "replace123fingerprint",
        "labels": "key=onlylabel,value=onlyvalue",
        "add_labels": "false",
    }

    # Mock setLabels operation response
    mock_operation_response = {
        "id": "operation-replace",
        "name": "operation-replace-labels",
        "kind": "compute#operation",
        "status": "RUNNING",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.setLabels.return_value.execute.return_value = mock_operation_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_instance_label_set_command(mock_creds, args)

    # Verify get was NOT called (no existing labels fetched)
    mock_instances.get.assert_not_called()

    # Verify setLabels was called with only new labels
    expected_body = {"labels": {"onlylabel": "onlyvalue"}, "labelFingerprint": "replace123fingerprint"}
    mock_instances.setLabels.assert_called_once_with(
        project="test-project", zone="europe-west1-c", instance="replace-labels-instance", body=expected_body
    )

    assert result.outputs == mock_operation_response


def test_validate_limit_valid_input():
    """
    Given: A valid limit value (between 1 and 500 inclusive)
    When: validate_limit is called
    Then: No exception is raised
    """
    from GCP import validate_limit

    # Test with minimum valid limit
    validate_limit(1)
    # Test with maximum valid limit
    validate_limit(500)
    # Test with a value in between
    validate_limit(250)


def test_validate_limit_invalid_input_too_low():
    """
    Given: An invalid limit value (less than 1)
    When: validate_limit is called
    Then: DemistoException is raised with an appropriate message
    """
    from GCP import validate_limit, DemistoException

    with pytest.raises(DemistoException) as e:
        validate_limit(0)
    assert "The acceptable values of the argument limit are 1 to 500, inclusive. Currently the value is 0" in str(e.value)


def test_validate_limit_invalid_input_too_high():
    """
    Given: An invalid limit value (greater than 500)
    When: validate_limit is called
    Then: DemistoException is raised with an appropriate message
    """
    from GCP import validate_limit, DemistoException

    with pytest.raises(DemistoException) as e:
        validate_limit(501)
    assert "The acceptable values of the argument limit are 1 to 500, inclusive. Currently the value is 501" in str(e.value)


# gcp_compute_zone_get
def test_gcp_compute_zone_get_basic_success(mocker):
    """
    Given: Valid credentials and basic arguments for getting a zone
    When: gcp_compute_zone_get is called
    Then: The function should return zone details with correct outputs
    """
    from GCP import gcp_compute_zone_get

    # Mock arguments
    args = {"project_id": "test-project", "zone": "us-central1-a"}

    # Mock API response
    mock_response = {
        "id": "2000",
        "name": "us-central1-a",
        "description": "us-central1-a",
        "status": "UP",
        "region": "https://www.googleapis.com/compute/v1/projects/test-project/regions/us-central1",
        "selfLink": "https://www.googleapis.com/compute/v1/projects/test-project/zones/us-central1-a",
        "availableCpuPlatforms": ["Intel Skylake", "Intel Broadwell"],
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_zones = mocker.Mock()
    mock_compute.zones.return_value = mock_zones
    mock_zones.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_zone_get(mock_creds, args)

    # Verify API call parameters
    mock_zones.get.assert_called_once_with(project="test-project", zone="us-central1-a")

    # Verify outputs structure
    assert result.outputs_prefix == "GCP.Compute.Zones"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response
    assert result.raw_response == mock_response


def test_gcp_compute_zone_get_minimal_response(mocker):
    """
    Given: API response with minimal fields (some optional fields missing)
    When: gcp_compute_zone_get is called
    Then: The function should handle missing optional fields gracefully
    """
    from GCP import gcp_compute_zone_get

    # Mock arguments
    args = {"project_id": "test-project", "zone": "asia-east1-b"}

    # Mock API response with minimal fields
    mock_response = {
        "id": "3000",
        "name": "asia-east1-b",
        "status": "DOWN",
        # Missing: description, region, selfLink, availableCpuPlatforms
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_zones = mocker.Mock()
    mock_compute.zones.return_value = mock_zones
    mock_zones.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_zone_get(mock_creds, args)

    # Verify API call
    mock_zones.get.assert_called_once_with(project="test-project", zone="asia-east1-b")

    # Verify outputs handle missing fields
    assert result.outputs == mock_response
    assert result.outputs["id"] == "3000"
    assert result.outputs["name"] == "asia-east1-b"
    assert result.outputs["status"] == "DOWN"


def test_gcp_compute_zone_get_table_generation(mocker):
    """
    Given: Valid zone data
    When: gcp_compute_zone_get is called
    Then: The function should generate readable output table with correct headers and data
    """
    from GCP import gcp_compute_zone_get

    # Mock arguments
    args = {"project_id": "test-project", "zone": "europe-west1-c"}

    # Mock API response
    mock_response = {
        "id": "4000",
        "name": "europe-west1-c",
        "status": "UP",
        "description": "europe-west1-c zone",
        "region": "https://www.googleapis.com/compute/v1/projects/test-project/regions/europe-west1",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_zones = mocker.Mock()
    mock_compute.zones.return_value = mock_zones
    mock_zones.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Generated table output")

    # Execute the function
    result = gcp_compute_zone_get(mock_creds, args)

    # Verify tableToMarkdown was called with correct parameters
    mock_table.assert_called_once()
    table_call_args = mock_table.call_args

    # Check table title
    assert table_call_args[0][0] == "GCP zone europe-west1-c"

    # Check table data
    table_data = table_call_args[0][1]
    assert table_data["status"] == "UP"
    assert table_data["name"] == "europe-west1-c"
    assert table_data["id"] == "4000"

    # Check headers
    expected_headers = ["id", "name", "status"]
    assert table_call_args[1]["headers"] == expected_headers

    # Check other parameters
    assert table_call_args[1]["removeNull"] is True

    # Verify readable output uses table result
    assert result.readable_output == "Generated table output"


def test_gcp_compute_zone_get_none_values_handling(mocker):
    """
    Given: API response with None values for some fields
    When: gcp_compute_zone_get is called
    Then: The function should handle None values correctly in data_res
    """
    from GCP import gcp_compute_zone_get

    # Mock arguments
    args = {"project_id": "test-project", "zone": "us-west2-a"}

    # Mock API response with None values
    mock_response = {
        "id": None,
        "name": "us-west2-a",
        "status": None,
        "description": "Test zone with None values",
        "region": "https://www.googleapis.com/compute/v1/projects/test-project/regions/us-west2",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_zones = mocker.Mock()
    mock_compute.zones.return_value = mock_zones
    mock_zones.get.return_value.execute.return_value = mock_response

    # Mock the build function and table generation
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Generated table")

    # Execute the function
    result = gcp_compute_zone_get(mock_creds, args)

    # Verify table generation handles None values
    mock_table.assert_called_once()
    table_data = mock_table.call_args[0][1]

    assert table_data["status"] is None
    assert table_data["name"] == "us-west2-a"
    assert table_data["id"] is None

    # Verify removeNull parameter is set to handle None values
    assert mock_table.call_args[1]["removeNull"] is True

    assert result.readable_output == "Generated table"
    assert result.outputs == mock_response


def test_gcp_compute_zone_get_complete_response(mocker):
    """
    Given: API response with all possible fields populated
    When: gcp_compute_zone_get is called
    Then: The function should handle complete response correctly
    """
    from GCP import gcp_compute_zone_get

    # Mock arguments
    args = {"project_id": "comprehensive-project", "zone": "us-east4-b"}

    # Mock API response with all fields
    mock_response = {
        "id": "5000",
        "name": "us-east4-b",
        "description": "Comprehensive zone for testing",
        "status": "UP",
        "region": "https://www.googleapis.com/compute/v1/projects/comprehensive-project/regions/us-east4",
        "selfLink": "https://www.googleapis.com/compute/v1/projects/comprehensive-project/zones/us-east4-b",
        "availableCpuPlatforms": ["Intel Skylake", "Intel Broadwell", "Intel Haswell"],
        "creationTimestamp": "2023-01-01T00:00:00.000-00:00",
        "kind": "compute#zone",
        "supportsPzs": True,
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_zones = mocker.Mock()
    mock_compute.zones.return_value = mock_zones
    mock_zones.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_zone_get(mock_creds, args)

    # Verify complete response is returned
    assert result.outputs == mock_response
    assert result.outputs["availableCpuPlatforms"] == ["Intel Skylake", "Intel Broadwell", "Intel Haswell"]
    assert result.outputs["supportsPzs"] is True
    assert result.outputs["creationTimestamp"] == "2023-01-01T00:00:00.000-00:00"


def test_gcp_compute_zone_get_different_project_zones(mocker):
    """
    Given: Different project and zone combinations
    When: gcp_compute_zone_get is called with various project/zone pairs
    Then: The function should handle different combinations correctly
    """
    from GCP import gcp_compute_zone_get

    test_cases = [
        ("project-alpha", "australia-southeast1-a"),
        ("project-beta", "southamerica-east1-b"),
        ("project-gamma", "northamerica-northeast1-c"),
    ]

    for project_id, zone_name in test_cases:
        # Mock arguments
        args = {"project_id": project_id, "zone": zone_name}

        # Mock API response
        mock_response = {
            "id": f"{hash(zone_name) % 10000}",
            "name": zone_name,
            "status": "UP",
            "description": f"Zone {zone_name} in project {project_id}",
        }

        # Mock the GCP API calls
        mock_compute = mocker.Mock()
        mock_zones = mocker.Mock()
        mock_compute.zones.return_value = mock_zones
        mock_zones.get.return_value.execute.return_value = mock_response

        # Mock the build function
        mock_creds = mocker.Mock(spec=Credentials)
        mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

        # Execute the function
        result = gcp_compute_zone_get(mock_creds, args)

        # Verify API call parameters
        mock_zones.get.assert_called_with(project=project_id, zone=zone_name)

        # Verify outputs
        assert result.outputs["name"] == zone_name
        assert zone_name in result.outputs["description"]


def test_gcp_compute_zone_get_special_zone_names(mocker):
    """
    Given: Zone names with special characters or patterns
    When: gcp_compute_zone_get is called
    Then: The function should handle special zone names correctly
    """
    from GCP import gcp_compute_zone_get

    # Mock arguments with special zone name
    args = {"project_id": "test-project-special", "zone": "us-central1-a"}

    # Mock API response
    mock_response = {
        "id": "6000",
        "name": "us-central1-a",
        "status": "UP",
        "description": "Zone with hyphens and numbers",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_zones = mocker.Mock()
    mock_compute.zones.return_value = mock_zones
    mock_zones.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Special zone table")

    # Execute the function
    result = gcp_compute_zone_get(mock_creds, args)

    # Verify zone name is handled correctly in table title
    mock_table.assert_called_once()
    table_title = mock_table.call_args[0][0]
    assert table_title == "GCP zone us-central1-a"

    assert result.outputs["name"] == "us-central1-a"


# gcp_compute_network_get_command
def test_gcp_compute_network_get_command_basic_success(mocker):
    """
    Given: Valid credentials and basic arguments for getting a network
    When: gcp_compute_network_get_command is called
    Then: The function should return network details with correct outputs
    """
    from GCP import gcp_compute_network_get_command

    # Mock arguments
    args = {"project_id": "test-project", "network": "default"}

    # Mock API response
    mock_response = {
        "id": "1234567890123456789",
        "name": "default",
        "kind": "compute#network",
        "description": "Default network for the project",
        "selfLink": "https://www.googleapis.com/compute/v1/projects/test-project/global/networks/default",
        "autoCreateSubnetworks": True,
        "creationTimestamp": "2023-01-01T10:00:00.000-07:00",
        "routingConfig": {"routingMode": "REGIONAL"},
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_networks = mocker.Mock()
    mock_compute.networks.return_value = mock_networks
    mock_networks.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_network_get_command(mock_creds, args)

    # Verify API call parameters
    mock_networks.get.assert_called_once_with(project="test-project", network="default")

    # Verify outputs structure
    assert result.outputs_prefix == "GCP.Compute.Networks"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response
    assert result.raw_response == mock_response


def test_gcp_compute_network_get_command_minimal_response(mocker):
    """
    Given: API response with minimal fields (some optional fields missing)
    When: gcp_compute_network_get_command is called
    Then: The function should handle missing optional fields gracefully
    """
    from GCP import gcp_compute_network_get_command

    # Mock arguments
    args = {"project_id": "test-project", "network": "minimal-network"}

    # Mock API response with minimal fields
    mock_response = {
        "id": "9876543210987654321",
        "name": "minimal-network",
        "kind": "compute#network",
        # Missing: description, selfLink, autoCreateSubnetworks, creationTimestamp, routingConfig
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_networks = mocker.Mock()
    mock_compute.networks.return_value = mock_networks
    mock_networks.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_network_get_command(mock_creds, args)

    # Verify API call
    mock_networks.get.assert_called_once_with(project="test-project", network="minimal-network")

    # Verify outputs handle missing fields
    assert result.outputs == mock_response
    assert result.outputs["id"] == "9876543210987654321"
    assert result.outputs["name"] == "minimal-network"
    assert "description" not in result.outputs
    assert "selfLink" not in result.outputs


def test_gcp_compute_network_get_command_table_generation(mocker):
    """
    Given: Valid network data
    When: gcp_compute_network_get_command is called
    Then: The function should generate readable output table with correct headers and data
    """
    from GCP import gcp_compute_network_get_command

    # Mock arguments
    args = {"project_id": "test-project", "network": "custom-vpc"}

    # Mock API response
    mock_response = {
        "id": "5555666677778888999",
        "name": "custom-vpc",
        "kind": "compute#network",
        "description": "Custom VPC network",
        "autoCreateSubnetworks": False,
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_networks = mocker.Mock()
    mock_compute.networks.return_value = mock_networks
    mock_networks.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Generated table output")

    # Execute the function
    result = gcp_compute_network_get_command(mock_creds, args)

    # Verify tableToMarkdown was called with correct parameters
    mock_table.assert_called_once()
    table_call_args = mock_table.call_args

    # Check table title
    assert table_call_args[0][0] == "GCP network custom-vpc"

    # Check table data
    table_data = table_call_args[0][1]
    assert table_data["name"] == "custom-vpc"
    assert table_data["id"] == "5555666677778888999"

    # Check headers
    expected_headers = ["id", "name", "creationTimestamp", "description"]
    assert table_call_args[1]["headers"] == expected_headers

    # Check other parameters
    assert table_call_args[1]["removeNull"] is True

    # Verify readable output uses table result
    assert result.readable_output == "Generated table output"


def test_gcp_compute_network_get_command_none_values_handling(mocker):
    """
    Given: API response with None values for some fields
    When: gcp_compute_network_get_command is called
    Then: The function should handle None values correctly in data_res
    """
    from GCP import gcp_compute_network_get_command

    # Mock arguments
    args = {"project_id": "test-project", "network": "network-with-nulls"}

    # Mock API response with None values
    mock_response = {
        "id": None,
        "name": "network-with-nulls",
        "kind": "compute#network",
        "description": None,
        "autoCreateSubnetworks": True,
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_networks = mocker.Mock()
    mock_compute.networks.return_value = mock_networks
    mock_networks.get.return_value.execute.return_value = mock_response

    # Mock the build function and table generation
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Generated table")

    # Execute the function
    result = gcp_compute_network_get_command(mock_creds, args)

    # Verify table generation handles None values
    mock_table.assert_called_once()
    table_data = mock_table.call_args[0][1]

    assert table_data["name"] == "network-with-nulls"
    assert table_data["id"] is None

    # Verify removeNull parameter is set to handle None values
    assert mock_table.call_args[1]["removeNull"] is True

    assert result.readable_output == "Generated table"
    assert result.outputs == mock_response


def test_gcp_compute_network_get_command_complete_response(mocker):
    """
    Given: API response with all possible fields populated
    When: gcp_compute_network_get_command is called
    Then: The function should handle complete response correctly
    """
    from GCP import gcp_compute_network_get_command

    # Mock arguments
    args = {"project_id": "comprehensive-project", "network": "full-feature-network"}

    # Mock API response with all fields
    mock_response = {
        "id": "1111222233334444555",
        "name": "full-feature-network",
        "kind": "compute#network",
        "description": "Network with all features enabled",
        "selfLink": "https://www.googleapis.com/compute/v1/projects/comprehensive-project/global/networks/full-feature-network",
        "autoCreateSubnetworks": False,
        "creationTimestamp": "2023-05-01T15:30:00.000-07:00",
        "routingConfig": {"routingMode": "GLOBAL"},
        "subnetworks": [
            "https://www.googleapis.com/compute/v1/projects/comprehensive-project/regions/us-central1/subnetworks/subnet1"
        ],
        "IPv4Range": "10.0.0.0/8",
        "gatewayIPv4": "10.0.0.1",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_networks = mocker.Mock()
    mock_compute.networks.return_value = mock_networks
    mock_networks.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_network_get_command(mock_creds, args)

    # Verify complete response is returned
    assert result.outputs == mock_response
    assert result.outputs["autoCreateSubnetworks"] is False
    assert result.outputs["routingConfig"]["routingMode"] == "GLOBAL"
    assert result.outputs["IPv4Range"] == "10.0.0.0/8"
    assert result.outputs["gatewayIPv4"] == "10.0.0.1"


def test_gcp_compute_network_get_command_different_project_networks(mocker):
    """
    Given: Different project and network combinations
    When: gcp_compute_network_get_command is called with various project/network pairs
    Then: The function should handle different combinations correctly
    """
    from GCP import gcp_compute_network_get_command

    test_cases = [
        ("project-alpha", "vpc-alpha"),
        ("project-beta", "shared-vpc"),
        ("project-gamma", "legacy-network"),
    ]

    for project_id, network_name in test_cases:
        # Mock arguments
        args = {"project_id": project_id, "network": network_name}

        # Mock API response
        mock_response = {
            "id": f"{hash(network_name) % 10000000000000000000}",
            "name": network_name,
            "kind": "compute#network",
            "description": f"Network {network_name} in project {project_id}",
        }

        # Mock the GCP API calls
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_compute.networks.return_value = mock_networks
        mock_networks.get.return_value.execute.return_value = mock_response

        # Mock the build function
        mock_creds = mocker.Mock(spec=Credentials)
        mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

        # Execute the function
        result = gcp_compute_network_get_command(mock_creds, args)

        # Verify API call parameters
        mock_networks.get.assert_called_with(project=project_id, network=network_name)

        # Verify outputs
        assert result.outputs["name"] == network_name
        assert network_name in result.outputs["description"]


def test_gcp_compute_network_get_command_special_network_names(mocker):
    """
    Given: Network names with special characters or patterns
    When: gcp_compute_network_get_command is called
    Then: The function should handle special network names correctly
    """
    from GCP import gcp_compute_network_get_command

    # Mock arguments with special network name
    args = {"project_id": "test-project-special", "network": "vpc-with-hyphens-123"}

    # Mock API response
    mock_response = {
        "id": "7777888899990000111",
        "name": "vpc-with-hyphens-123",
        "kind": "compute#network",
        "description": "Network with hyphens and numbers",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_networks = mocker.Mock()
    mock_compute.networks.return_value = mock_networks
    mock_networks.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Special network table")

    # Execute the function
    result = gcp_compute_network_get_command(mock_creds, args)

    # Verify network name is handled correctly in table title
    mock_table.assert_called_once()
    table_title = mock_table.call_args[0][0]
    assert table_title == "GCP network vpc-with-hyphens-123"

    assert result.outputs["name"] == "vpc-with-hyphens-123"


def test_gcp_compute_network_get_command_data_res_structure(mocker):
    """
    Given: A network API response with various fields
    When: gcp_compute_network_get_command is called
    Then: The data_res structure should only contain name and id fields
    """
    from GCP import gcp_compute_network_get_command

    # Mock arguments
    args = {"project_id": "test-project", "network": "filtered-network"}

    # Mock API response with extra fields that shouldn't be in data_res
    mock_response = {
        "id": "8888999900001111222",
        "name": "filtered-network",
        "kind": "Should not be in data_res",
        "description": "Should not be in data_res",
        "selfLink": "Should not be in data_res",
        "autoCreateSubnetworks": "Should not be in data_res",
        "extraField": "Should not be in data_res",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_networks = mocker.Mock()
    mock_compute.networks.return_value = mock_networks
    mock_networks.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Filtered data table")

    # Execute the function
    gcp_compute_network_get_command(mock_creds, args)

    # Verify tableToMarkdown was called with filtered data_res
    mock_table.assert_called_once()


# gcp_compute_image_get
def test_gcp_compute_image_get_basic_success(mocker):
    """
    Given: Valid credentials and basic arguments for getting an image
    When: gcp_compute_image_get is called
    Then: The function should return image details with correct outputs
    """
    from GCP import gcp_compute_image_get

    # Mock arguments
    args = {"project_id": "test-project", "image": "ubuntu-2004-focal-v20230724"}

    # Mock API response
    mock_response = {
        "id": "1234567890123456789",
        "name": "ubuntu-2004-focal-v20230724",
        "kind": "compute#image",
        "description": "Canonical, Ubuntu, 20.04 LTS, amd64 focal image built on 2023-07-24",
        "selfLink": "https://www.googleapis.com/compute/v1/projects/test-project/global/images/ubuntu-2004-focal-v20230724",
        "family": "ubuntu-2004-lts",
        "status": "READY",
        "creationTimestamp": "2023-07-24T10:00:00.000-07:00",
        "diskSizeGb": "10",
        "archiveSizeBytes": "1073741824",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_image_get(mock_creds, args)

    # Verify API call parameters
    mock_images.get.assert_called_once_with(project="test-project", image="ubuntu-2004-focal-v20230724")

    # Verify outputs structure
    assert result.outputs_prefix == "GCP.Compute.Images"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response


def test_gcp_compute_image_get_minimal_response(mocker):
    """
    Given: API response with minimal fields (some optional fields missing)
    When: gcp_compute_image_get is called
    Then: The function should handle missing optional fields gracefully
    """
    from GCP import gcp_compute_image_get

    # Mock arguments
    args = {"project_id": "test-project", "image": "minimal-image"}

    # Mock API response with minimal fields
    mock_response = {
        "id": "9876543210987654321",
        "name": "minimal-image",
        "kind": "compute#image",
        # Missing: description, selfLink, family, status, creationTimestamp, diskSizeGb
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_image_get(mock_creds, args)

    # Verify API call
    mock_images.get.assert_called_once_with(project="test-project", image="minimal-image")

    # Verify outputs handle missing fields
    assert result.outputs == mock_response
    assert result.outputs["id"] == "9876543210987654321"
    assert result.outputs["name"] == "minimal-image"
    assert "description" not in result.outputs
    assert "selfLink" not in result.outputs


def test_gcp_compute_image_get_table_generation(mocker):
    """
    Given: Valid image data
    When: gcp_compute_image_get is called
    Then: The function should generate readable output table with correct headers and data
    """
    from GCP import gcp_compute_image_get

    # Mock arguments
    args = {"project_id": "test-project", "image": "centos-7-v20230724"}

    # Mock API response
    mock_response = {
        "id": "5555666677778888999",
        "name": "centos-7-v20230724",
        "kind": "compute#image",
        "description": "CentOS 7 image",
        "family": "centos-7",
        "status": "READY",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Generated table output")

    # Execute the function
    result = gcp_compute_image_get(mock_creds, args)

    # Verify tableToMarkdown was called with correct parameters
    mock_table.assert_called_once()
    table_call_args = mock_table.call_args

    # Check table title
    assert table_call_args[0][0] == "GCP image centos-7-v20230724"

    # Check table data
    table_data = table_call_args[0][1]
    assert table_data["name"] == "centos-7-v20230724"
    assert table_data["id"] == "5555666677778888999"

    # Check headers
    expected_headers = ["id", "name", "creationTimestamp", "description"]
    assert table_call_args[1]["headers"] == expected_headers

    # Check other parameters
    assert table_call_args[1]["removeNull"] is True

    # Verify readable output uses table result
    assert result.readable_output == "Generated table output"


def test_gcp_compute_image_get_none_values_handling(mocker):
    """
    Given: API response with None values for some fields
    When: gcp_compute_image_get is called
    Then: The function should handle None values correctly in data_res
    """
    from GCP import gcp_compute_image_get

    # Mock arguments
    args = {"project_id": "test-project", "image": "image-with-nulls"}

    # Mock API response with None values
    mock_response = {
        "id": None,
        "name": "image-with-nulls",
        "kind": "compute#image",
        "description": None,
        "status": "READY",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.get.return_value.execute.return_value = mock_response

    # Mock the build function and table generation
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Generated table")

    # Execute the function
    result = gcp_compute_image_get(mock_creds, args)

    # Verify table generation handles None values
    mock_table.assert_called_once()
    table_data = mock_table.call_args[0][1]

    assert table_data["name"] == "image-with-nulls"
    assert table_data["id"] is None

    # Verify removeNull parameter is set to handle None values
    assert mock_table.call_args[1]["removeNull"] is True

    assert result.readable_output == "Generated table"
    assert result.outputs == mock_response


def test_gcp_compute_image_get_complete_response(mocker):
    """
    Given: API response with all possible fields populated
    When: gcp_compute_image_get is called
    Then: The function should handle complete response correctly
    """
    from GCP import gcp_compute_image_get

    # Mock arguments
    args = {"project_id": "comprehensive-project", "image": "full-feature-image"}

    # Mock API response with all fields
    mock_response = {
        "id": "1111222233334444555",
        "name": "full-feature-image",
        "kind": "compute#image",
        "description": "Comprehensive image with all features",
        "selfLink": "https://www.googleapis.com/compute/v1/projects/comprehensive-project/global/images/full-feature-image",
        "family": "custom-family",
        "status": "READY",
        "creationTimestamp": "2023-08-01T12:00:00.000-07:00",
        "diskSizeGb": "20",
        "archiveSizeBytes": "2147483648",
        "licenses": ["https://www.googleapis.com/compute/v1/projects/vm-options/global/licenses/enable-vmx"],
        "sourceType": "RAW",
        "deprecated": {"state": "ACTIVE"},
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    # Execute the function
    result = gcp_compute_image_get(mock_creds, args)

    # Verify complete response is returned
    assert result.outputs == mock_response
    assert result.outputs["family"] == "custom-family"
    assert result.outputs["diskSizeGb"] == "20"
    assert result.outputs["archiveSizeBytes"] == "2147483648"
    assert result.outputs["sourceType"] == "RAW"
    assert result.outputs["deprecated"]["state"] == "ACTIVE"


def test_gcp_compute_image_get_different_project_images(mocker):
    """
    Given: Different project and image combinations
    When: gcp_compute_image_get is called with various project/image pairs
    Then: The function should handle different combinations correctly
    """
    from GCP import gcp_compute_image_get

    test_cases = [
        ("project-alpha", "debian-11-bullseye-v20230724"),
        ("project-beta", "windows-server-2019-dc-v20230724"),
        ("project-gamma", "ubuntu-minimal-2204-jammy-v20230724"),
    ]

    for project_id, image_name in test_cases:
        # Mock arguments
        args = {"project_id": project_id, "image": image_name}

        # Mock API response
        mock_response = {
            "id": f"{hash(image_name) % 10000000000000000000}",
            "name": image_name,
            "kind": "compute#image",
            "description": f"Image {image_name} in project {project_id}",
        }

        # Mock the GCP API calls
        mock_compute = mocker.Mock()
        mock_images = mocker.Mock()
        mock_compute.images.return_value = mock_images
        mock_images.get.return_value.execute.return_value = mock_response

        # Mock the build function
        mock_creds = mocker.Mock(spec=Credentials)
        mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

        # Execute the function
        result = gcp_compute_image_get(mock_creds, args)

        # Verify API call parameters
        mock_images.get.assert_called_with(project=project_id, image=image_name)

        # Verify outputs
        assert result.outputs["name"] == image_name
        assert image_name in result.outputs["description"]


def test_gcp_compute_image_get_special_image_names(mocker):
    """
    Given: Image names with special characters or patterns
    When: gcp_compute_image_get is called
    Then: The function should handle special image names correctly
    """
    from GCP import gcp_compute_image_get

    # Mock arguments with special image name
    args = {"project_id": "test-project-special", "image": "custom-image-with-hyphens-v1-2-3"}

    # Mock API response
    mock_response = {
        "id": "7777888899990000111",
        "name": "custom-image-with-hyphens-v1-2-3",
        "kind": "compute#image",
        "description": "Custom image with hyphens and version numbers",
    }

    # Mock the GCP API calls
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.get.return_value.execute.return_value = mock_response

    # Mock the build function
    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)
    mock_table = mocker.patch("GCP.tableToMarkdown", return_value="Special image table")

    # Execute the function
    result = gcp_compute_image_get(mock_creds, args)

    # Verify image name is handled correctly in table title
    mock_table.assert_called_once()
    table_title = mock_table.call_args[0][0]
    assert table_title == "GCP image custom-image-with-hyphens-v1-2-3"

    assert result.outputs["name"] == "custom-image-with-hyphens-v1-2-3"


# gcp_compute_region_get
def test_gcp_compute_region_get_success(mocker):
    """
    Given: Valid credentials and region retrieval arguments
    When: gcp_compute_region_get is called with proper project_id and region
    Then: The function should return correct CommandResults with region data and verify API calls
    """
    from GCP import gcp_compute_region_get
    from GCP import GCPServices

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_regions = mocker.Mock()
    mock_get = mocker.Mock()

    mock_response = {
        "id": "12345",
        "name": "us-central1",
        "status": "UP",
        "description": "Test region",
        "zones": ["us-central1-a", "us-central1-b"],
    }

    mock_get.execute.return_value = mock_response
    mock_regions.get.return_value = mock_get
    mock_compute.regions.return_value = mock_regions

    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "test-project", "region": "us-central1"}

    result = gcp_compute_region_get(mock_creds, args)

    assert result.outputs_prefix == "GCP.Compute.Regions"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response
    assert "us-central1" in result.readable_output
    assert "12345" in result.readable_output

    mock_regions.get.assert_called_once_with(project="test-project", region="us-central1")


def test_gcp_compute_region_get_minimal_response(mocker):
    """
    Given: A mocked environment where the Google Compute API is set to return
           a minimal, successful response for a specific region.
    When: gcp_compute_region_get is called with valid project ID and region name ("europe-west1").
    Then: The result's structured output must match the mocked API response,
          and the readable output must contain both the region name and its ID.
    """
    from GCP import GCPServices
    from GCP import gcp_compute_region_get

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_regions = mocker.Mock()
    mock_get = mocker.Mock()

    mock_response = {"id": "67890", "name": "europe-west1"}

    mock_get.execute.return_value = mock_response
    mock_regions.get.return_value = mock_get
    mock_compute.regions.return_value = mock_regions

    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "minimal-project", "region": "europe-west1"}

    result = gcp_compute_region_get(mock_creds, args)

    assert result.outputs == mock_response
    assert "europe-west1" in result.readable_output
    assert "67890" in result.readable_output


def test_gcp_compute_region_get_empty_args(mocker):
    """
    Given: A mocked API environment configured to return a response with a status of "DOWN".
    When: gcp_compute_region_get is called with explicitly set empty arguments (project_id=None, region=None).
    Then: The function should call the API's get method with None values for project and region,
          and return the mocked response data.
    """
    from GCP import GCPServices
    from GCP import gcp_compute_region_get

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_regions = mocker.Mock()
    mock_get = mocker.Mock()

    mock_response = {"id": "11111", "name": None, "status": "DOWN"}

    mock_get.execute.return_value = mock_response
    mock_regions.get.return_value = mock_get
    mock_compute.regions.return_value = mock_regions

    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": None, "region": None}

    result = gcp_compute_region_get(mock_creds, args)

    mock_regions.get.assert_called_once_with(project=None, region=None)
    assert result.outputs == mock_response


def test_gcp_compute_region_get_api_exception(mocker):
    """
    Given: A mocked API environment configured to raise a generic Exception (API Error).
    When: gcp_compute_region_get is called with arguments that would trigger the API call.
    Then: The function call should raise the expected Exception with the matching error message ("API Error").
    """
    from GCP import GCPServices
    from GCP import gcp_compute_region_get

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_regions = mocker.Mock()
    mock_get = mocker.Mock()

    mock_get.execute.side_effect = Exception("API Error")
    mock_regions.get.return_value = mock_get
    mock_compute.regions.return_value = mock_regions

    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "error-project", "region": "invalid-region"}

    with pytest.raises(Exception, match="API Error"):
        gcp_compute_region_get(mock_creds, args)


def test_gcp_compute_region_get_all_status_values(mocker):
    """
    Given: A mocked API environment where the region API call is configured to return a region with a "DOWN" status.
    When: gcp_compute_region_get is called for the region "asia-east1".
    Then: The result's structured output must correctly show the "DOWN" status, and the readable output must also reflect the
    "DOWN" status.
    """
    from GCP import GCPServices
    from GCP import gcp_compute_region_get

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_regions = mocker.Mock()
    mock_get = mocker.Mock()

    mock_response = {"id": "22222", "name": "asia-east1", "status": "DOWN"}

    mock_get.execute.return_value = mock_response
    mock_regions.get.return_value = mock_get
    mock_compute.regions.return_value = mock_regions

    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "status-project", "region": "asia-east1"}

    result = gcp_compute_region_get(mock_creds, args)

    assert result.outputs["status"] == "DOWN"
    assert "DOWN" in result.readable_output


def test_gcp_compute_region_get_missing_keys_args(mocker):
    """
    Given: A mocked API environment where no project_id or region arguments are provided in the args dictionary.
    When: gcp_compute_region_get is called with empty arguments.
    Then: The function should handle missing keys gracefully, call the API with None values, and return the mock response.
    """
    from GCP import GCPServices
    from GCP import gcp_compute_region_get

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_regions = mocker.Mock()
    mock_get = mocker.Mock()

    mock_response = {"id": "33333", "name": "us-west1", "status": "UP"}

    mock_get.execute.return_value = mock_response
    mock_regions.get.return_value = mock_get
    mock_compute.regions.return_value = mock_regions

    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {}

    result = gcp_compute_region_get(mock_creds, args)

    mock_regions.get.assert_called_once_with(project=None, region=None)
    assert result.outputs == mock_response


# gcp_compute_instance_group_get
class TestGCPComputeInstanceGroupGet:
    def test_gcp_compute_instance_group_get_success(self, mocker):
        """
        Given: A mocked GCP Compute API environment with instance group data.
        When: gcp_compute_instance_group_get is called with valid project_id, instance_group, and zone arguments.
        Then: The function should successfully retrieve the instance group, return the correct outputs and readable output,
        and call the API with the expected parameters.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_instance_group_get

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_instance_groups = mocker.Mock()
        mock_get = mocker.Mock()

        mock_response = {
            "id": "123456789",
            "name": "test-instance-group",
            "zone": "https://www.googleapis.com/compute/v1/projects/test-project/zones/us-central1-a",
            "network": "https://www.googleapis.com/compute/v1/projects/test-project/global/networks/default",
        }

        mock_get.execute.return_value = mock_response
        mock_instance_groups.get.return_value = mock_get
        mock_compute.instanceGroups.return_value = mock_instance_groups

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)
        mocker.patch("GCP.tableToMarkdown", return_value="Mocked table output")

        args = {"project_id": "test-project", "instance_group": "test-instance-group", "zone": "us-central1-a"}

        result = gcp_compute_instance_group_get(mock_creds, args)

        assert result.outputs_prefix == "GCP.Compute.InstanceGroups"
        assert result.outputs_key_field == "id"
        assert result.outputs == mock_response
        assert result.readable_output == "Mocked table output"

        mock_instance_groups.get.assert_called_once_with(
            project="test-project", zone="us-central1-a", instanceGroup="test-instance-group"
        )

    def test_gcp_compute_instance_group_get_minimal_response(self, mocker):
        """
        Given: A mocked API environment configured to return a minimal Instance Group response.
        When: gcp_compute_instance_group_get is called with a project, instanceGroup name, and zone.
        Then: The function should return the correct minimal Instance Group data in the structured output and
        the expected readable output.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_instance_group_get

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_instance_groups = mocker.Mock()
        mock_get = mocker.Mock()

        mock_response = {"id": "987654321", "name": "minimal-group"}

        mock_get.execute.return_value = mock_response
        mock_instance_groups.get.return_value = mock_get
        mock_compute.instanceGroups.return_value = mock_instance_groups

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)
        mocker.patch("GCP.tableToMarkdown", return_value="Minimal table output")

        args = {"project_id": "test-project", "instanceGroup": "minimal-group", "zone": "us-west1-b"}

        result = gcp_compute_instance_group_get(mock_creds, args)

        assert result.outputs == mock_response
        assert result.readable_output == "Minimal table output"

    def test_gcp_compute_instance_group_get_empty_response(self, mocker):
        """
        Given: A mocked API environment configured to return an empty Instance Group response.
        When: gcp_compute_instance_group_get is called with a project, instanceGroup name, and zone.
        Then: The function should handle the empty response gracefully and return empty outputs with the expected
        readable output.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_instance_group_get

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_instance_groups = mocker.Mock()
        mock_get = mocker.Mock()

        mock_response = {}

        mock_get.execute.return_value = mock_response
        mock_instance_groups.get.return_value = mock_get
        mock_compute.instanceGroups.return_value = mock_instance_groups

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)
        mocker.patch("GCP.tableToMarkdown", return_value="Empty table output")

        args = {"project_id": "empty-project", "instanceGroup": "empty-group", "zone": "us-east1-a"}

        result = gcp_compute_instance_group_get(mock_creds, args)

        assert result.outputs == {}
        assert result.readable_output == "Empty table output"

    def test_gcp_compute_instance_group_get_missing_args(self, mocker):
        """
        Given: A mocked API environment and missing required parameters (None values for project_id,
        instanceGroup, and zone).
        When: gcp_compute_instance_group_get is called with None values for required arguments.
        Then: The function should raise an exception indicating missing required parameters.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_instance_group_get

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_instance_groups = mocker.Mock()
        mock_get = mocker.Mock()

        mock_get.execute.side_effect = Exception("Missing required parameters")
        mock_instance_groups.get.return_value = mock_get
        mock_compute.instanceGroups.return_value = mock_instance_groups

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": None, "instanceGroup": None, "zone": None}

        with pytest.raises(Exception, match="Missing required parameters"):
            gcp_compute_instance_group_get(mock_creds, args)

    def test_gcp_compute_instance_group_get_api_error(self, mocker):
        """
        Given: A mocked API environment where the API call fails with an exception.
        When: gcp_compute_instance_group_get is called with valid arguments but the API returns an error.
        Then: The function should raise an exception with the appropriate error message.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_instance_group_get

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_instance_groups = mocker.Mock()
        mock_get = mocker.Mock()

        mock_get.execute.side_effect = Exception("Instance group not found")
        mock_instance_groups.get.return_value = mock_get
        mock_compute.instanceGroups.return_value = mock_instance_groups

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": "test-project", "instanceGroup": "nonexistent-group", "zone": "us-central1-a"}

        with pytest.raises(Exception, match="Instance group not found"):
            gcp_compute_instance_group_get(mock_creds, args)


# gcp_compute_network_insert
class TestGCPComputeNetworkInsert:
    def test_gcp_compute_network_insert_minimal_required_args(self, mocker):
        """
        Given: A mocked GCP Compute service environment with minimal required arguments.
        When: gcp_compute_network_insert is called with only name and project_id.
        Then: The function should create a network with default autoCreateSubnetworks=True and return operation details.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_network_insert

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_insert = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.insert.return_value = mock_insert
        mock_insert.execute.return_value = {
            "status": "PENDING",
            "kind": "compute#operation",
            "name": "operation-123",
            "id": "123456789",
            "progress": 0,
            "operationType": "insert",
        }

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"name": "test-network", "project_id": "test-project"}

        result = gcp_compute_network_insert(mock_creds, args)

        expected_config = {"name": "test-network", "autoCreateSubnetworks": True}

        mock_networks.insert.assert_called_once_with(project="test-project", body=expected_config)
        assert result.outputs_prefix == "GCP.Compute.Operations"
        assert result.outputs_key_field == "id"

    def test_gcp_compute_network_insert_missing_name_raises_error(self, mocker):
        """
        Given: A mocked GCP Compute service environment with missing name argument.
        When: gcp_compute_network_insert is called without a name parameter.
        Then: The function should raise a ValueError indicating that the 'name' argument is required.
        """
        from GCP import gcp_compute_network_insert

        mock_creds = mocker.Mock()
        args = {"project_id": "test-project"}

        with pytest.raises(ValueError, match="The 'name' argument is required to create a network."):
            gcp_compute_network_insert(mock_creds, args)

    def test_gcp_compute_network_insert_empty_name_raises_error(self, mocker):
        """
        Given: A mocked GCP Compute service environment with an empty name argument.
        When: gcp_compute_network_insert is called with an empty string for the name parameter.
        Then: The function should raise a ValueError indicating that the 'name' argument is required.
        """
        from GCP import gcp_compute_network_insert

        mock_creds = mocker.Mock()
        args = {"name": "", "project_id": "test-project"}

        with pytest.raises(ValueError, match="The 'name' argument is required to create a network."):
            gcp_compute_network_insert(mock_creds, args)

    def test_gcp_compute_network_insert_with_description(self, mocker):
        """
        Given: A mocked GCP Compute service environment with name and description arguments.
        When: gcp_compute_network_insert is called with name and description parameters.
        Then: The function should create a network with the provided name and description, and verify the correct API
        call.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_network_insert

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_insert = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.insert.return_value = mock_insert
        mock_insert.execute.return_value = {
            "status": "DONE",
            "kind": "compute#operation",
            "name": "operation-456",
            "id": "987654321",
        }

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"name": "Network-With-Desc", "description": "Test network description", "project_id": "test-project"}

        gcp_compute_network_insert(mock_creds, args)

        expected_config = {"name": "Network-With-Desc", "description": "Test network description", "autoCreateSubnetworks": True}

        mock_networks.insert.assert_called_once_with(project="test-project", body=expected_config)

    def test_gcp_compute_network_insert_auto_create_subnets_false_string(self, mocker):
        """
        Given: A mocked GCP Compute service environment with a string 'false' value for auto_create_sub_networks.
        When: gcp_compute_network_insert is called with auto_create_sub_networks set to the string "false".
        Then: The function should create a network with auto_create_sub_networks converted to boolean False, and
        verify the correct API call.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_network_insert

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_insert = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.insert.return_value = mock_insert
        mock_insert.execute.return_value = {"status": "PENDING"}

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"name": "test-network", "auto_create_sub_networks": "false", "project_id": "test-project"}

        gcp_compute_network_insert(mock_creds, args)

        expected_config = {"name": "test-network", "autoCreateSubnetworks": False}

        mock_networks.insert.assert_called_once_with(project="test-project", body=expected_config)

    def test_gcp_compute_network_insert_auto_create_subnets_true_string(self, mocker):
        """
        Given: A mocked GCP Compute service environment with a string 'TRUE' value for autoCreateSubnetworks.
        When: gcp_compute_network_insert is called with autoCreateSubnetworks set to the string "TRUE".
        Then: The function should create a network with autoCreateSubnetworks converted to boolean True, and verify the
        correct API call.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_network_insert

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_insert = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.insert.return_value = mock_insert
        mock_insert.execute.return_value = {"status": "PENDING"}

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"name": "test-network", "autoCreateSubnetworks": "TRUE", "project_id": "test-project"}

        gcp_compute_network_insert(mock_creds, args)

        expected_config = {"name": "test-network", "autoCreateSubnetworks": True}

        mock_networks.insert.assert_called_once_with(project="test-project", body=expected_config)

    def test_gcp_compute_network_insert_auto_create_subnets_boolean_false(self, mocker):
        """
        Given: A mocked GCP Compute service environment with a boolean False value for auto_create_sub_networks.
        When: gcp_compute_network_insert is called with auto_create_sub_networks set to boolean False.
        Then: The function should create a network with auto_create_sub_networks as False, and verify the correct API call.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_network_insert

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_insert = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.insert.return_value = mock_insert
        mock_insert.execute.return_value = {"status": "PENDING"}

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"name": "test-network", "auto_create_sub_networks": False, "project_id": "test-project"}

        gcp_compute_network_insert(mock_creds, args)

        expected_config = {"name": "test-network", "autoCreateSubnetworks": False}

        mock_networks.insert.assert_called_once_with(project="test-project", body=expected_config)

    def test_gcp_compute_network_insert_routing_config_regional(self, mocker):
        """
        Given: A mocked GCP Compute service environment with routing configuration set to REGIONAL mode.
        When: gcp_compute_network_insert is called with routing_config_routing_mode set to "REGIONAL".
        Then: The function should create a network with REGIONAL routing mode, and verify the correct API call.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_network_insert

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_insert = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.insert.return_value = mock_insert
        mock_insert.execute.return_value = {"status": "PENDING"}

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"name": "test-network", "routing_config_routing_mode": "REGIONAL", "project_id": "test-project"}

        gcp_compute_network_insert(mock_creds, args)

        expected_config = {"name": "test-network", "autoCreateSubnetworks": True, "routingConfig": {"routingMode": "REGIONAL"}}

        mock_networks.insert.assert_called_once_with(project="test-project", body=expected_config)

    def test_gcp_compute_network_insert_routing_config_global(self, mocker):
        """
        Given: A mocked GCP Compute service environment with routing mode set to GLOBAL.
        When: gcp_compute_network_insert is called with routing_config_routing_mode set to "GLOBAL".
        Then: The function should create a network with GLOBAL routing mode configuration, and verify the correct API call.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_network_insert

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_insert = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.insert.return_value = mock_insert
        mock_insert.execute.return_value = {"status": "PENDING"}

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"name": "test-network", "routing_config_routing_mode": "GLOBAL", "project_id": "test-project"}

        gcp_compute_network_insert(mock_creds, args)

        expected_config = {"name": "test-network", "autoCreateSubnetworks": True, "routingConfig": {"routingMode": "GLOBAL"}}

        mock_networks.insert.assert_called_once_with(project="test-project", body=expected_config)

    def test_gcp_compute_network_insert_all_options(self, mocker):
        """
        Given: A mocked GCP Compute service environment with all network configuration options specified.
        When: gcp_compute_network_insert is called with name, description, auto_create_sub_networks set to "false", and
        routing_config_routing_mode set to "GLOBAL".
        Then: The function should create a network with all specified configurations, verify the correct API call with
        proper parameter conversion, and return operation details including progress.
        """
        from GCP import GCPServices
        from GCP import gcp_compute_network_insert

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_insert = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.insert.return_value = mock_insert
        mock_insert.execute.return_value = {
            "status": "RUNNING",
            "kind": "compute#operation",
            "name": "operation-full",
            "id": "555666777",
            "progress": 50,
            "operationType": "insert",
        }

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {
            "name": "FULL-Test-Network",
            "description": "Complete test network",
            "auto_create_sub_networks": "false",
            "routing_config_routing_mode": "GLOBAL",
            "project_id": "full-test-project",
        }

        result = gcp_compute_network_insert(mock_creds, args)

        expected_config = {
            "name": "FULL-Test-Network",
            "description": "Complete test network",
            "autoCreateSubnetworks": False,
            "routingConfig": {"routingMode": "GLOBAL"},
        }

        mock_networks.insert.assert_called_once_with(project="full-test-project", body=expected_config)
        assert "RUNNING" in result.readable_output
        assert result.outputs["progress"] == 50

    def test_gcp_compute_network_insert_response_with_missing_fields(self, mocker):
        """
        Given: A mocked GCP Compute service environment where the API response contains only some fields.
        When: gcp_compute_network_insert is called and the response has missing optional fields like 'kind'.
        Then: The function should handle the partial response gracefully, return available fields in outputs, and ensure
        missing fields are either absent or None without causing errors.
        """
        from GCP import gcp_compute_network_insert
        from GCP import GCPServices

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_insert = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.insert.return_value = mock_insert
        mock_insert.execute.return_value = {"status": "DONE", "id": "123"}

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"name": "test-network", "project_id": "test-project"}

        result = gcp_compute_network_insert(mock_creds, args)

        assert result.outputs["status"] == "DONE"
        assert result.outputs["id"] == "123"
        assert "kind" not in result.outputs or result.outputs["kind"] is None


# gcp_compute_networks_list


class TestGCPComputeNetworksList:
    def test_gcp_compute_networks_list_default_limit(self, mocker):
        """
        Given: A mocked API environment configured to return a single network item.
        When: gcp_compute_networks_list is called with only the project_id argument.
        Then: The function must call the underlying API with the default limit (maxResults=50) and return a list containing the
        single network item.
        """
        from GCP import gcp_compute_networks_list
        from GCP import GCPServices

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_list = mocker.Mock()

        mock_response = {
            "items": [{"name": "default-network", "id": "12345", "creationTimestamp": "2023-01-01T00:00:00Z", "status": "READY"}]
        }

        mock_list.execute.return_value = mock_response
        mock_networks.list.return_value = mock_list
        mock_compute.networks.return_value = mock_networks
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": "test-project"}
        result = gcp_compute_networks_list(mock_creds, args)

        mock_networks.list.assert_called_once_with(
            project="test-project", filter=None, maxResults=50, orderBy=None, pageToken=None
        )
        assert len(result.outputs["GCP.Compute.Networks(val.id && val.id == obj.id)"]) == 1

    def test_gcp_compute_networks_list_with_all_parameters(self, mocker):
        """
        Given: A mocked API environment configured to return a single network item and a next page token.
        When: gcp_compute_networks_list is called with custom values for limit, filters, order_by, and page_token.
        Then: The function must call the underlying API with all specified parameters and include the next page token and
        limit in the readable output.
        """
        from GCP import gcp_compute_networks_list
        from GCP import GCPServices

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_list = mocker.Mock()

        mock_response = {
            "items": [{"name": "custom-network", "id": "67890", "creationTimestamp": "2023-02-01T00:00:00Z", "status": "READY"}],
            "nextPageToken": "next-token-123",
        }

        mock_list.execute.return_value = mock_response
        mock_networks.list.return_value = mock_list
        mock_compute.networks.return_value = mock_networks
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {
            "project_id": "test-project",
            "limit": "25",
            "filters": "name=custom*",
            "order_by": "name",
            "page_token": "prev-token",
        }
        result = gcp_compute_networks_list(mock_creds, args)

        mock_networks.list.assert_called_once_with(
            project="test-project", filter="name=custom*", maxResults=25, orderBy="name", pageToken="prev-token"
        )
        assert "next-token-123" in result.readable_output
        assert "limit=25" in result.readable_output

    def test_gcp_compute_networks_list_with_next_page_token(self, mocker):
        """
        Given: A mocked API environment configured to return an empty item list but containing a nextPageToken and a selfLink.
        When: gcp_compute_networks_list is called with only the project_id argument.
        Then: The function must correctly parse and store the nextPageToken and the selfLink in the CommandResults structured
        output under the global 'GCP.Compute(true)' context key.
        """
        from GCP import gcp_compute_networks_list
        from GCP import GCPServices

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_list = mocker.Mock()

        mock_response = {
            "items": [],
            "nextPageToken": "token-456",
            "selfLink": "https://compute.googleapis.com/compute/v1/projects/test-project/global/networks",
        }

        mock_list.execute.return_value = mock_response
        mock_networks.list.return_value = mock_list
        mock_compute.networks.return_value = mock_networks
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": "test-project"}
        result = gcp_compute_networks_list(mock_creds, args)

        assert result.outputs["GCP.Compute(true)"]["NetworksNextPageToken"] == "token-456"
        assert (
            result.outputs["GCP.Compute(true)"]["NetworksSelfLink"]
            == "https://compute.googleapis.com/compute/v1/projects/test-project/global/networks"
        )

    def test_gcp_compute_networks_list_empty_response(self, mocker):
        """
        Given: A mocked API environment where the network list call is configured to return an empty response dictionary ({}).
        When: gcp_compute_networks_list is called with the project ID.
        Then: The structured output for networks must be an empty list, and the raw response size must be zero, confirming correct
        handling of an empty API response.
        """
        from GCP import gcp_compute_networks_list
        from GCP import GCPServices

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_list = mocker.Mock()

        mock_response = {}

        mock_list.execute.return_value = mock_response
        mock_networks.list.return_value = mock_list
        mock_compute.networks.return_value = mock_networks
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": "test-project"}
        result = gcp_compute_networks_list(mock_creds, args)

        assert result.outputs["GCP.Compute.Networks(val.id && val.id == obj.id)"] == []
        assert len(result.raw_response) == 0

    def test_gcp_compute_networks_list_with_warning(self, mocker):
        """
        Given: A mocked API environment where the network list call is configured to return a response containing a 'warning'
        block.
        When: gcp_compute_networks_list is called with the project ID.
        Then: The function must correctly parse and store the warning block in the CommandResults structured output under the
        global 'GCP.Compute(true)' context key.
        """
        from GCP import gcp_compute_networks_list
        from GCP import GCPServices

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_list = mocker.Mock()

        mock_response = {"items": [], "warning": {"code": "DEPRECATED_RESOURCE_USED", "message": "Resource is deprecated"}}

        mock_list.execute.return_value = mock_response
        mock_networks.list.return_value = mock_list
        mock_compute.networks.return_value = mock_networks
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": "test-project"}
        result = gcp_compute_networks_list(mock_creds, args)

        assert result.outputs["GCP.Compute(true)"]["outputsWarning"]["code"] == "DEPRECATED_RESOURCE_USED"

    def test_gcp_compute_networks_list_partial_network_data(self, mocker):
        """
        Given: A mocked API environment configured to return a list of networks, some of which contain only partial data (e.g.,
        missing 'name' or 'status' fields).
        When: gcp_compute_networks_list is called with the project ID.
        Then: The function must correctly process the list of networks, preserving the partial data structure and asserting that
        exactly two items are present in the structured output.
        """
        from GCP import gcp_compute_networks_list
        from GCP import GCPServices

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_list = mocker.Mock()

        mock_response = {"items": [{"name": "partial-network", "id": "11111"}, {"id": "22222", "status": "READY"}]}

        mock_list.execute.return_value = mock_response
        mock_networks.list.return_value = mock_list
        mock_compute.networks.return_value = mock_networks
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": "test-project"}
        result = gcp_compute_networks_list(mock_creds, args)

        networks_data = result.outputs["GCP.Compute.Networks(val.id && val.id == obj.id)"]
        assert len(networks_data) == 2
        assert networks_data[0]["name"] == "partial-network"
        assert networks_data[0]["id"] == "11111"
        assert networks_data[1].get("name") is None
        assert networks_data[1]["id"] == "22222"

    def test_gcp_compute_networks_list_custom_limit_in_metadata(self, mocker):
        """
        Given: A mocked API environment configured with a next page token ("custom-token").
        When: gcp_compute_networks_list is called with a custom limit of "100" and a project ID.
        Then: The resulting readable output must correctly reflect the custom limit used and the presence of the next page token.
        """
        from GCP import gcp_compute_networks_list
        from GCP import GCPServices

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_list = mocker.Mock()

        mock_response = {"items": [], "nextPageToken": "custom-token"}

        mock_list.execute.return_value = mock_response
        mock_networks.list.return_value = mock_list
        mock_compute.networks.return_value = mock_networks
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": "test-project", "limit": "100"}
        result = gcp_compute_networks_list(mock_creds, args)

        assert "limit=100" in result.readable_output
        assert "custom-token" in result.readable_output


# gcp_compute_regions_list


class TestGCPComputeRegionsList:
    def test_gcp_compute_regions_list_is_registered(self):
        """
        Given: The gcp-compute-regions-list command.
        When: Looking it up in the GCPIntegration registry, in COMMANDS_MAPPING and in COMMAND_REQUIREMENTS.
        Then: It is registered on GCPIntegration as a non-polling handler, is no longer in COMMANDS_MAPPING,
              and its permission was added to COMMAND_REQUIREMENTS by register.
        """
        from GCP import COMMAND_REQUIREMENTS, COMMANDS_MAPPING, GCPIntegration, GCPServices, gcp_compute_regions_list

        assert GCPIntegration._registry["gcp-compute-regions-list"] == (gcp_compute_regions_list, False)
        assert "gcp-compute-regions-list" not in COMMANDS_MAPPING
        assert COMMAND_REQUIREMENTS["gcp-compute-regions-list"] == (GCPServices.COMPUTE, ["compute.regions.list"])

    def test_gcp_compute_regions_list_default_limit(self, mocker):
        """
        Given: A mocked Compute API client returning a single region item.
        When: gcp_compute_regions_list is called with only the project_id argument.
        Then: The API is called with the default maxResults of 50 and the region is returned in the outputs.
        """
        from GCP import gcp_compute_regions_list

        mock_compute = mocker.Mock()
        mock_regions = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.return_value = {
            "items": [{"id": "1000", "name": "us-central1", "status": "UP", "creationTimestamp": "2023-01-01T00:00:00Z"}]
        }
        mock_regions.list.return_value = mock_list
        mock_compute.regions.return_value = mock_regions

        result = gcp_compute_regions_list(mock_compute, {"project_id": "test-project"})

        mock_regions.list.assert_called_once_with(project="test-project", maxResults=50)
        regions = result.outputs["GCP.Compute.Regions(val.id && val.id == obj.id)"]
        assert len(regions) == 1
        assert regions[0]["name"] == "us-central1"
        assert "us-central1" in result.readable_output

    def test_gcp_compute_regions_list_with_all_parameters(self, mocker):
        """
        Given: A mocked Compute API returning a region item along with a next page token.
        When: gcp_compute_regions_list is called with limit, filter, order_by and next_token.
        Then: The API is called with all the provided parameters and the next token is returned in the outputs.
        """
        from GCP import gcp_compute_regions_list

        mock_compute = mocker.Mock()
        mock_regions = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.return_value = {
            "items": [{"id": "2000", "name": "europe-west1", "status": "UP"}],
            "nextPageToken": "next-token-123",
        }
        mock_regions.list.return_value = mock_list
        mock_compute.regions.return_value = mock_regions

        args = {
            "project_id": "test-project",
            "limit": "25",
            "filter": "name=europe*",
            "order_by": "name",
            "next_token": "prev-token",
        }
        result = gcp_compute_regions_list(mock_compute, args)

        mock_regions.list.assert_called_once_with(
            project="test-project", maxResults=25, filter="name=europe*", orderBy="name", pageToken="prev-token"
        )
        assert result.outputs["GCP.Compute(true)"]["RegionsNextToken"] == "next-token-123"

    def test_gcp_compute_regions_list_empty_response(self, mocker):
        """
        Given: A mocked Compute API returning an empty response.
        When: gcp_compute_regions_list is called with the project ID.
        Then: A no-results message is returned and no context outputs are set.
        """
        from GCP import gcp_compute_regions_list

        mock_compute = mocker.Mock()
        mock_regions = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.return_value = {}
        mock_regions.list.return_value = mock_list
        mock_compute.regions.return_value = mock_regions

        result = gcp_compute_regions_list(mock_compute, {"project_id": "test-project"})

        assert result.readable_output == "No regions were found in project 'test-project'."
        assert not result.outputs

    def test_gcp_compute_regions_list_empty_items_with_next_token(self, mocker):
        """
        Given: A mocked Compute API returning no items but a next page token.
        When: gcp_compute_regions_list is called with the project ID.
        Then: A no-results message is returned and no context outputs are set.
        """
        from GCP import gcp_compute_regions_list

        mock_compute = mocker.Mock()
        mock_regions = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.return_value = {"items": [], "nextPageToken": "next-token-789"}
        mock_regions.list.return_value = mock_list
        mock_compute.regions.return_value = mock_regions

        result = gcp_compute_regions_list(mock_compute, {"project_id": "test-project"})

        assert result.readable_output == "No regions were found in project 'test-project'."
        assert not result.outputs

    @pytest.mark.parametrize("limit", ["", "0"])
    def test_gcp_compute_regions_list_falsy_limit_falls_back_to_default(self, mocker, limit):
        """
        Given: A limit argument that resolves to a falsy value (an empty string or zero).
        When: gcp_compute_regions_list is called.
        Then: The default limit is used instead of raising a TypeError or requesting zero results.
        """
        from GCP import gcp_compute_regions_list

        mock_compute = mocker.Mock()
        mock_regions = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.return_value = {"items": [{"id": "1000", "name": "us-central1", "status": "UP"}]}
        mock_regions.list.return_value = mock_list
        mock_compute.regions.return_value = mock_regions

        gcp_compute_regions_list(mock_compute, {"project_id": "test-project", "limit": limit})

        assert mock_regions.list.call_args[1]["maxResults"] == 50

    def test_gcp_compute_regions_list_api_exception(self, mocker):
        """
        Given: A mocked Compute API that raises an error when listing regions.
        When: gcp_compute_regions_list is called.
        Then: The error propagates so main can route it to the permission error handler.
        """
        from GCP import gcp_compute_regions_list

        mock_compute = mocker.Mock()
        mock_regions = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.side_effect = Exception("API Error")
        mock_regions.list.return_value = mock_list
        mock_compute.regions.return_value = mock_regions

        with pytest.raises(Exception, match="API Error"):
            gcp_compute_regions_list(mock_compute, {"project_id": "test-project"})

    def test_gcp_compute_regions_list_invalid_limit(self, mocker):
        """
        Given: A limit argument outside the acceptable range of 1 to 500.
        When: gcp_compute_regions_list is called.
        Then: A DemistoException is raised and no API call is made.
        """
        from CommonServerPython import DemistoException
        from GCP import gcp_compute_regions_list

        mock_compute = mocker.Mock()

        with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 500"):
            gcp_compute_regions_list(mock_compute, {"project_id": "test-project", "limit": "501"})

        mock_compute.regions.assert_not_called()


# gcp_compute_zones_list


class TestGCPComputeZonesList:
    def test_gcp_compute_zones_list_default_limit(self, mocker):
        """
        Given: A mocked Compute API returning a single zone item.
        When: gcp_compute_zones_list is called with only the project_id argument.
        Then: The API is called with the default maxResults of 50 and the zone is returned in the outputs.
        """
        from GCP import GCPServices, gcp_compute_zones_list

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_zones = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.return_value = {
            "items": [
                {
                    "id": "3000",
                    "name": "us-central1-a",
                    "status": "UP",
                    "region": "https://www.googleapis.com/compute/v1/projects/test-project/regions/us-central1",
                }
            ]
        }
        mock_zones.list.return_value = mock_list
        mock_compute.zones.return_value = mock_zones
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        result = gcp_compute_zones_list(mock_creds, {"project_id": "test-project"})

        mock_zones.list.assert_called_once_with(project="test-project", maxResults=50)
        zones = result.outputs["GCP.Compute.Zones(val.id && val.id == obj.id)"]
        assert len(zones) == 1
        assert zones[0]["name"] == "us-central1-a"
        assert "us-central1-a" in result.readable_output

    def test_gcp_compute_zones_list_with_all_parameters(self, mocker):
        """
        Given: A mocked Compute API returning a zone item along with a next page token.
        When: gcp_compute_zones_list is called with limit, filter, order_by and next_token.
        Then: The API is called with all the provided parameters and the next token is returned in the outputs.
        """
        from GCP import GCPServices, gcp_compute_zones_list

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_zones = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.return_value = {
            "items": [{"id": "4000", "name": "europe-west1-b", "status": "UP"}],
            "nextPageToken": "next-token-456",
        }
        mock_zones.list.return_value = mock_list
        mock_compute.zones.return_value = mock_zones
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {
            "project_id": "test-project",
            "limit": "10",
            "filter": "name=europe*",
            "order_by": "name",
            "next_token": "prev-token",
        }
        result = gcp_compute_zones_list(mock_creds, args)

        mock_zones.list.assert_called_once_with(
            project="test-project", maxResults=10, filter="name=europe*", orderBy="name", pageToken="prev-token"
        )
        assert result.outputs["GCP.Compute(true)"]["ZonesNextToken"] == "next-token-456"

    def test_gcp_compute_zones_list_empty_response(self, mocker):
        """
        Given: A mocked Compute API returning an empty response.
        When: gcp_compute_zones_list is called with the project ID.
        Then: A no-results message is returned and no context outputs are set.
        """
        from GCP import GCPServices, gcp_compute_zones_list

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_zones = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.return_value = {}
        mock_zones.list.return_value = mock_list
        mock_compute.zones.return_value = mock_zones
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        result = gcp_compute_zones_list(mock_creds, {"project_id": "test-project"})

        assert result.readable_output == "No zones were found in project 'test-project'."
        assert not result.outputs

    def test_gcp_compute_zones_list_empty_items_with_next_token(self, mocker):
        """
        Given: A mocked Compute API returning no items but a next page token.
        When: gcp_compute_zones_list is called with the project ID.
        Then: A no-results message is returned and no context outputs are set.
        """
        from GCP import GCPServices, gcp_compute_zones_list

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_zones = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.return_value = {"items": [], "nextPageToken": "next-token-abc"}
        mock_zones.list.return_value = mock_list
        mock_compute.zones.return_value = mock_zones
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        result = gcp_compute_zones_list(mock_creds, {"project_id": "test-project"})

        assert result.readable_output == "No zones were found in project 'test-project'."
        assert not result.outputs

    @pytest.mark.parametrize("limit", ["", "0"])
    def test_gcp_compute_zones_list_falsy_limit_falls_back_to_default(self, mocker, limit):
        """
        Given: A limit argument that resolves to a falsy value (an empty string or zero).
        When: gcp_compute_zones_list is called.
        Then: The default limit is used instead of raising a TypeError or requesting zero results.
        """
        from GCP import GCPServices, gcp_compute_zones_list

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_zones = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.return_value = {"items": [{"id": "3000", "name": "us-central1-a", "status": "UP"}]}
        mock_zones.list.return_value = mock_list
        mock_compute.zones.return_value = mock_zones
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        gcp_compute_zones_list(mock_creds, {"project_id": "test-project", "limit": limit})

        assert mock_zones.list.call_args[1]["maxResults"] == 50

    def test_gcp_compute_zones_list_api_exception(self, mocker):
        """
        Given: A mocked Compute API that raises an error when listing zones.
        When: gcp_compute_zones_list is called.
        Then: The error propagates so main can route it to the permission error handler.
        """
        from GCP import GCPServices, gcp_compute_zones_list

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_zones = mocker.Mock()
        mock_list = mocker.Mock()

        mock_list.execute.side_effect = Exception("API Error")
        mock_zones.list.return_value = mock_list
        mock_compute.zones.return_value = mock_zones
        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        with pytest.raises(Exception, match="API Error"):
            gcp_compute_zones_list(mock_creds, {"project_id": "test-project"})

    def test_gcp_compute_zones_list_invalid_limit(self, mocker):
        """
        Given: A limit argument outside the acceptable range of 1 to 500.
        When: gcp_compute_zones_list is called.
        Then: A DemistoException is raised and no API call is made.
        """
        from CommonServerPython import DemistoException
        from GCP import GCPServices, gcp_compute_zones_list

        mock_creds = mocker.Mock()
        mock_build = mocker.patch.object(GCPServices.COMPUTE, "build")

        with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 500"):
            gcp_compute_zones_list(mock_creds, {"project_id": "test-project", "limit": "501"})

        mock_build.assert_not_called()


# gcp_compute_machine_type_get
def test_gcp_compute_machine_type_get_success(mocker):
    """
    Given: A mocked compute client returning a machine type resource.
    When: gcp_compute_machine_type_get is called with project_id, zone and machine_type.
    Then: The API is called with the machine type parameters and the resource is returned under GCP.Compute.MachineTypes.
    """
    from GCP import GCPServices, gcp_compute_machine_type_get

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_machine_types = mocker.Mock()
    mock_get = mocker.Mock()

    mock_response = {
        "id": "3001",
        "name": "n1-standard-1",
        "memoryMb": 3840,
        "guestCpus": 1,
        "zone": "us-central1-a",
        "kind": "compute#machineType",
    }

    mock_get.execute.return_value = mock_response
    mock_machine_types.get.return_value = mock_get
    mock_compute.machineTypes.return_value = mock_machine_types
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "test-project", "zone": "us-central1-a", "machine_type": "n1-standard-1"}
    result = gcp_compute_machine_type_get(mock_creds, args)

    mock_machine_types.get.assert_called_once_with(project="test-project", zone="us-central1-a", machineType="n1-standard-1")
    assert result.outputs_prefix == "GCP.Compute.MachineTypes"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response
    assert "n1-standard-1" in result.readable_output


def test_gcp_compute_machine_type_get_extracts_zone_from_url(mocker):
    """
    Given: A mocked compute client and a zone provided as a full resource URL.
    When: gcp_compute_machine_type_get is called.
    Then: Only the zone name is passed to the API call.
    """
    from GCP import GCPServices, gcp_compute_machine_type_get

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_machine_types = mocker.Mock()
    mock_get = mocker.Mock()

    mock_get.execute.return_value = {"id": "3001", "name": "n1-standard-1"}
    mock_machine_types.get.return_value = mock_get
    mock_compute.machineTypes.return_value = mock_machine_types
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {
        "project_id": "test-project",
        "zone": "https://www.googleapis.com/compute/v1/projects/test-project/zones/us-central1-a",
        "machine_type": "n1-standard-1",
    }
    gcp_compute_machine_type_get(mock_creds, args)

    mock_machine_types.get.assert_called_once_with(project="test-project", zone="us-central1-a", machineType="n1-standard-1")


def test_gcp_compute_machine_type_get_api_error(mocker):
    """
    Given: A mocked compute client whose get call raises an HttpError.
    When: gcp_compute_machine_type_get is called.
    Then: The error propagates to the caller so main() can map it to a permission error.
    """
    from googleapiclient.errors import HttpError

    from GCP import GCPServices, gcp_compute_machine_type_get

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_machine_types = mocker.Mock()
    mock_get = mocker.Mock()

    mock_resp = mocker.Mock()
    mock_resp.status = 403
    mock_get.execute.side_effect = HttpError(resp=mock_resp, content=b'{"error": {"message": "Permission denied"}}')
    mock_machine_types.get.return_value = mock_get
    mock_compute.machineTypes.return_value = mock_machine_types
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "test-project", "zone": "us-central1-a", "machine_type": "n1-standard-1"}
    with pytest.raises(HttpError):
        gcp_compute_machine_type_get(mock_creds, args)


# gcp_compute_machine_types_list
def test_gcp_compute_machine_types_list_default_limit(mocker):
    """
    Given: A mocked compute client returning a single machine type.
    When: gcp_compute_machine_types_list is called with only project_id and zone.
    Then: The API is called with the default limit (maxResults=50), without the empty arguments,
          and the machine type is returned in the outputs.
    """
    from GCP import GCPServices, gcp_compute_machine_types_list

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_machine_types = mocker.Mock()
    mock_list = mocker.Mock()

    mock_response = {"items": [{"id": "3001", "name": "n1-standard-1", "memoryMb": 3840, "guestCpus": 1}]}

    mock_list.execute.return_value = mock_response
    mock_machine_types.list.return_value = mock_list
    mock_compute.machineTypes.return_value = mock_machine_types
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "test-project", "zone": "us-central1-a"}
    result = gcp_compute_machine_types_list(mock_creds, args)

    mock_machine_types.list.assert_called_once_with(project="test-project", zone="us-central1-a", maxResults=50)
    assert len(result.outputs["GCP.Compute.MachineTypes(val.id && val.id == obj.id)"]) == 1
    assert "n1-standard-1" in result.readable_output


def test_gcp_compute_machine_types_list_with_all_parameters(mocker):
    """
    Given: A mocked compute client returning a machine type and a next page token.
    When: gcp_compute_machine_types_list is called with limit, filter, order_by and next_token.
    Then: The API is called with all the given parameters and the next page token is returned in the outputs.
    """
    from GCP import GCPServices, gcp_compute_machine_types_list

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_machine_types = mocker.Mock()
    mock_list = mocker.Mock()

    mock_response = {
        "items": [{"id": "4001", "name": "n2-standard-4", "memoryMb": 16384, "guestCpus": 4}],
        "nextPageToken": "next-token-123",
    }

    mock_list.execute.return_value = mock_response
    mock_machine_types.list.return_value = mock_list
    mock_compute.machineTypes.return_value = mock_machine_types
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "limit": "25",
        "filter": "name=n2*",
        "order_by": "name",
        "next_token": "prev-token",
    }
    result = gcp_compute_machine_types_list(mock_creds, args)

    mock_machine_types.list.assert_called_once_with(
        project="test-project", zone="us-central1-a", filter="name=n2*", maxResults=25, orderBy="name", pageToken="prev-token"
    )
    assert result.outputs["GCP.Compute(true)"]["MachineTypesNextToken"] == "next-token-123"


def test_gcp_compute_machine_types_list_empty_response(mocker):
    """
    Given: A mocked compute client returning an empty response.
    When: gcp_compute_machine_types_list is called.
    Then: The machine types output is empty and the next page token is set to None.
    """
    from GCP import GCPServices, gcp_compute_machine_types_list

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_machine_types = mocker.Mock()
    mock_list = mocker.Mock()

    mock_list.execute.return_value = {}
    mock_machine_types.list.return_value = mock_list
    mock_compute.machineTypes.return_value = mock_machine_types
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "test-project", "zone": "us-central1-a"}
    result = gcp_compute_machine_types_list(mock_creds, args)

    assert result.outputs == {
        "GCP.Compute.MachineTypes(val.id && val.id == obj.id)": [],
        "GCP.Compute(true)": {"MachineTypesNextToken": None},
    }
    assert result.raw_response == {}


def test_gcp_compute_machine_types_list_invalid_limit(mocker):
    """
    Given: A limit argument above the maximum allowed value.
    When: gcp_compute_machine_types_list is called.
    Then: A DemistoException is raised and the API is never called.
    """
    from GCP import DemistoException, GCPServices, gcp_compute_machine_types_list

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "test-project", "zone": "us-central1-a", "limit": "501"}
    with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 500"):
        gcp_compute_machine_types_list(mock_creds, args)

    mock_compute.machineTypes.assert_not_called()


def test_gcp_compute_machine_types_list_zero_limit_falls_back_to_default(mocker):
    """
    Given: A limit argument of "0", which is falsy.
    When: gcp_compute_machine_types_list is called.
    Then: The default limit of 50 is used for the API call.
    """
    from GCP import GCPServices, gcp_compute_machine_types_list

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_machine_types = mocker.Mock()
    mock_list = mocker.Mock()

    mock_list.execute.return_value = {}
    mock_machine_types.list.return_value = mock_list
    mock_compute.machineTypes.return_value = mock_machine_types
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "test-project", "zone": "us-central1-a", "limit": "0"}
    gcp_compute_machine_types_list(mock_creds, args)

    assert mock_machine_types.list.call_args[1]["maxResults"] == 50


# gcp_compute_machine_types_aggregated_list
def test_gcp_compute_machine_types_aggregated_list_success(mocker):
    """
    Given: A mocked compute client returning machine types in several zone scopes.
    When: gcp_compute_machine_types_aggregated_list is called with project_id.
    Then: The API is called without the empty arguments and the machine types of all scopes are flattened
          into a single list in the outputs.
    """
    from GCP import GCPServices, gcp_compute_machine_types_aggregated_list

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_machine_types = mocker.Mock()
    mock_aggregated_list = mocker.Mock()

    mock_response = {
        "items": {
            "zones/us-central1-a": {
                "machineTypes": [{"id": "3001", "name": "n1-standard-1", "zone": "us-central1-a", "guestCpus": 1}]
            },
            "zones/us-east1-b": {"machineTypes": [{"id": "4001", "name": "n2-standard-4", "zone": "us-east1-b", "guestCpus": 4}]},
        }
    }

    mock_aggregated_list.execute.return_value = mock_response
    mock_machine_types.aggregatedList.return_value = mock_aggregated_list
    mock_compute.machineTypes.return_value = mock_machine_types
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "test-project"}
    result = gcp_compute_machine_types_aggregated_list(mock_creds, args)

    mock_machine_types.aggregatedList.assert_called_once_with(project="test-project", maxResults=50)
    machine_types = result.outputs["GCP.Compute.MachineTypes(val.id && val.id == obj.id)"]
    assert len(machine_types) == 2
    assert {machine_type["name"] for machine_type in machine_types} == {"n1-standard-1", "n2-standard-4"}


def test_gcp_compute_machine_types_aggregated_list_skips_warning_scopes(mocker):
    """
    Given: A mocked compute client returning a scope with a warning and a scope with machine types.
    When: gcp_compute_machine_types_aggregated_list is called.
    Then: Only the machine types of the scope without a warning are returned, and the warning is logged.
    """
    from GCP import GCPServices, gcp_compute_machine_types_aggregated_list

    debug_mock = mocker.patch("GCP.demisto.debug")
    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_machine_types = mocker.Mock()
    mock_aggregated_list = mocker.Mock()

    mock_response = {
        "items": {
            "zones/us-central1-a": {
                "machineTypes": [{"id": "3001", "name": "n1-standard-1", "zone": "us-central1-a"}],
            },
            "zones/us-west1-a": {
                "warning": {"code": "NO_RESULTS_ON_PAGE", "message": "There are no results for scope"},
                "machineTypes": [{"id": "9999", "name": "should-be-skipped", "zone": "us-west1-a"}],
            },
        }
    }

    mock_aggregated_list.execute.return_value = mock_response
    mock_machine_types.aggregatedList.return_value = mock_aggregated_list
    mock_compute.machineTypes.return_value = mock_machine_types
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    result = gcp_compute_machine_types_aggregated_list(mock_creds, {"project_id": "test-project"})

    machine_types = result.outputs["GCP.Compute.MachineTypes(val.id && val.id == obj.id)"]
    assert len(machine_types) == 1
    assert machine_types[0]["name"] == "n1-standard-1"
    assert any("returned a warning for zones/us-west1-a" in str(call_args) for call_args in debug_mock.call_args_list)


def test_gcp_compute_machine_types_aggregated_list_empty_response(mocker):
    """
    Given: A mocked compute client returning an empty response.
    When: gcp_compute_machine_types_aggregated_list is called.
    Then: The outputs are empty and the next page token is set to None.
    """
    from GCP import GCPServices, gcp_compute_machine_types_aggregated_list

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_machine_types = mocker.Mock()
    mock_aggregated_list = mocker.Mock()

    mock_aggregated_list.execute.return_value = {}
    mock_machine_types.aggregatedList.return_value = mock_aggregated_list
    mock_compute.machineTypes.return_value = mock_machine_types
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    result = gcp_compute_machine_types_aggregated_list(mock_creds, {"project_id": "test-project"})

    assert result.outputs == {
        "GCP.Compute.MachineTypes(val.id && val.id == obj.id)": [],
        "GCP.Compute(true)": {"AggregatedMachineTypesNextToken": None},
    }
    assert result.raw_response == {}


def test_gcp_compute_machine_types_aggregated_list_invalid_limit(mocker):
    """
    Given: A limit argument below the minimum allowed value.
    When: gcp_compute_machine_types_aggregated_list is called.
    Then: A DemistoException is raised and the API is never called.
    """
    from GCP import DemistoException, GCPServices, gcp_compute_machine_types_aggregated_list

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "test-project", "limit": "-1"}
    with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 500"):
        gcp_compute_machine_types_aggregated_list(mock_creds, args)

    mock_compute.machineTypes.assert_not_called()


def test_gcp_compute_machine_types_aggregated_list_zero_limit_falls_back_to_default(mocker):
    """
    Given: A limit argument of "0", which is falsy.
    When: gcp_compute_machine_types_aggregated_list is called.
    Then: The default limit of 50 is used for the API call.
    """
    from GCP import GCPServices, gcp_compute_machine_types_aggregated_list

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_machine_types = mocker.Mock()
    mock_aggregated_list = mocker.Mock()

    mock_aggregated_list.execute.return_value = {}
    mock_machine_types.aggregatedList.return_value = mock_aggregated_list
    mock_compute.machineTypes.return_value = mock_machine_types
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    args = {"project_id": "test-project", "limit": "0"}
    gcp_compute_machine_types_aggregated_list(mock_creds, args)

    assert mock_machine_types.aggregatedList.call_args[1]["maxResults"] == 50


def test_bq_dataset_policy_remove_command_remove_user(mocker):
    """
    Given:
        - Valid arguments to remove an existing user.
    When:
        - Calling bq_dataset_policy_remove_command.
    Then:
        - Ensure the patch API is called with the correct body excluding the removed user.
    """
    from GCP import bq_dataset_policy_remove_command

    args = {"project_id": "test_project", "dataset_id": "test_dataset", "email": "test@test.com"}

    mock_bigquery = MagicMock()
    mock_datasets = MagicMock()
    mock_get = MagicMock()
    mock_get.execute.return_value = {
        "access": [{"role": "READER", "userByEmail": "test@test.com"}, {"role": "WRITER", "userByEmail": "other@test.com"}]
    }
    mock_datasets.get.return_value = mock_get

    mock_patch = MagicMock()
    mock_patch.execute.return_value = {
        "id": "test_dataset",
        "datasetReference": {},
        "access": [{"role": "WRITER", "userByEmail": "other@test.com"}],
    }
    mock_datasets.patch.return_value = mock_patch

    mock_bigquery.datasets.return_value = mock_datasets

    bq_dataset_policy_remove_command(mock_bigquery, args)

    mock_datasets.patch.assert_called_once_with(
        projectId="test_project", datasetId="test_dataset", body={"access": [{"role": "WRITER", "userByEmail": "other@test.com"}]}
    )


def test_bq_dataset_policy_remove_command_remove_group(mocker):
    """
    Given:
        - Valid arguments to remove an existing group.
    When:
        - Calling bq_dataset_policy_remove_command.
    Then:
        - Ensure the patch API is called with the correct body excluding the removed group.
    """
    from GCP import bq_dataset_policy_remove_command

    args = {"project_id": "test_project", "dataset_id": "test_dataset", "email": "test@test.com"}

    mock_bigquery = MagicMock()
    mock_datasets = MagicMock()
    mock_get = MagicMock()
    mock_get.execute.return_value = {
        "access": [{"role": "READER", "groupByEmail": "test@test.com"}, {"role": "WRITER", "userByEmail": "other@test.com"}]
    }
    mock_datasets.get.return_value = mock_get

    mock_patch = MagicMock()
    mock_patch.execute.return_value = {
        "id": "test_dataset",
        "datasetReference": {},
        "access": [{"role": "WRITER", "userByEmail": "other@test.com"}],
    }
    mock_datasets.patch.return_value = mock_patch

    mock_bigquery.datasets.return_value = mock_datasets

    bq_dataset_policy_remove_command(mock_bigquery, args)

    mock_datasets.patch.assert_called_once_with(
        projectId="test_project", datasetId="test_dataset", body={"access": [{"role": "WRITER", "userByEmail": "other@test.com"}]}
    )


def test_bq_dataset_policy_remove_command_remove_user_not_found(mocker):
    """
    Given:
        - Arguments to remove a user that does not exist in the access list.
    When:
        - Calling bq_dataset_policy_remove_command.
    Then:
        - Ensure the patch API is not called and a 'No changes' message is returned.
    """
    from GCP import bq_dataset_policy_remove_command

    email = "test@test.com"
    dataset_id = "test_dataset"
    args = {"project_id": "test_project", "dataset_id": dataset_id, "email": email}

    mock_bigquery = MagicMock()
    mock_datasets = MagicMock()
    mock_get = MagicMock()
    mock_get.execute.return_value = {"access": [{"role": "WRITER", "userByEmail": "other@test.com"}]}
    mock_datasets.get.return_value = mock_get

    mock_bigquery.datasets.return_value = mock_datasets

    mock_debug = mocker.patch("demistomock.debug")

    result = bq_dataset_policy_remove_command(mock_bigquery, args)

    assert result.readable_output == f"The provided email {email} wasn't found in access list of the dataset {dataset_id}."
    mock_datasets.patch.assert_not_called()
    mock_debug.assert_called_with(f"[GCP] Email {email} not found in access list for dataset {dataset_id}")


def test_get_credentials_marketplace_service_account(mocker):
    """
    Given:
        - Integration params with a valid service account JSON in credentials.password.
    When:
        - GCPIntegration._get_google_credentials is called (marketplace path).
    Then:
        - google_service_account.Credentials.from_service_account_info is called with the
          parsed JSON and the cloud-platform scope.
        - The returned credentials object is the mock service account credentials.
    """
    from GCPCOOCApiModule import GCPIntegration

    sa_info = {
        "type": "service_account",
        "project_id": "dummy-project-id",
        "private_key_id": "dummy-private-key-id",
        "private_key": "-----BEGIN RSA PRIVATE KEY-----\ndummy_private_key\n-----END RSA PRIVATE KEY-----\n",
        "client_email": "dummy-sa@dummy-project-id.iam.gserviceaccount.com",
        "client_id": "dummy-client-id",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
    }
    params = {"credentials": {"password": json.dumps(sa_info)}}
    args: dict = {}

    mock_creds = MagicMock()
    mock_from_sa = mocker.patch(
        "GCPCOOCApiModule.google_service_account.Credentials.from_service_account_info",
        return_value=mock_creds,
    )

    result = GCPIntegration("gcp-compute-instances-list", args, params)._get_google_credentials()

    mock_from_sa.assert_called_once_with(
        sa_info,
        scopes=["https://www.googleapis.com/auth/cloud-platform"],
    )
    assert result is mock_creds


def test_get_credentials_marketplace_propagates_project_id(mocker):
    """
    Given:
        - Integration params with a service account JSON that contains project_id.
        - args dict does NOT contain project_id.
    When:
        - GCPIntegration._get_google_credentials is called.
    Then:
        - args['project_id'] and the integration account_id are set to the project_id from the
          service account JSON.
    """
    from GCPCOOCApiModule import GCPIntegration

    sa_info = {
        "type": "service_account",
        "project_id": "dummy-sa-project-id",
        "private_key": "dummy_private_key",
        "client_email": "dummy-sa@dummy-sa-project-id.iam.gserviceaccount.com",
    }
    params = {"credentials": {"password": json.dumps(sa_info)}}
    args: dict = {}

    mocker.patch(
        "GCPCOOCApiModule.google_service_account.Credentials.from_service_account_info",
        return_value=MagicMock(),
    )

    integration = GCPIntegration("gcp-compute-instances-list", args, params)
    integration._get_google_credentials()

    assert args["project_id"] == "dummy-sa-project-id"
    assert integration.account_id == "dummy-sa-project-id"


def test_get_credentials_marketplace_invalid_json_raises():
    """
    Given:
        - Integration params with an invalid (non-JSON) string in credentials.password.
    When:
        - GCPIntegration._get_google_credentials is called.
    Then:
        - DemistoException is raised with a message about invalid JSON format.
    """
    from GCPCOOCApiModule import GCPIntegration
    from CommonServerPython import DemistoException

    params = {"credentials": {"password": "not-valid-json"}}

    with pytest.raises(DemistoException, match="Invalid Service Account JSON format"):
        GCPIntegration("gcp-compute-instances-list", {}, params)._get_google_credentials()


def test_get_credentials_marketplace_missing_credentials_raises(mocker):
    """
    Given:
        - Integration params with no credentials (empty password) and no project_id in args.
        - No connector ID in context (not Cortex Platform).
    When:
        - GCPIntegration._get_google_credentials is called.
    Then:
        - DemistoException is raised indicating the identifier/project_id is missing, before CTS is called.
    """
    from GCPCOOCApiModule import GCPIntegration
    from CommonServerPython import DemistoException

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    cts = mocker.patch("COOCApiModule.get_cloud_credentials")

    with pytest.raises(DemistoException, match="Missing required parameter"):
        GCPIntegration("gcp-compute-instances-list", {}, {})._get_google_credentials()

    cts.assert_not_called()


def test_get_credentials_none_password_does_not_raise_attributeerror(mocker):
    """
    Given:
        - The 'credentials' param exists but its 'password' value is None.
        - project_id is provided in args (Cortex Platform path).
    When:
        - GCPIntegration._get_google_credentials is called.
    Then:
        - No AttributeError is raised when stripping the password (None is handled),
          and the CTS token path is used instead.
    """
    from GCPCOOCApiModule import GCPIntegration
    from google.oauth2.credentials import Credentials

    params: dict = {"credentials": {"password": None}}
    args = {"project_id": "dummy-project-id"}

    mocker.patch("COOCApiModule.get_connector_id", return_value="connector-123")
    mocker.patch("COOCApiModule.get_cloud_credentials", return_value={"access_token": "dummy-access-token"})

    result = GCPIntegration("gcp-compute-instances-list", args, params)._get_google_credentials()

    assert isinstance(result, Credentials)
    assert result.token == "dummy-access-token"


def test_get_credentials_cortex_cloud_token_path(mocker):
    """
    Given:
        - No service account JSON in params (Cortex Platform path).
        - project_id is provided in args.
        - get_cloud_credentials returns a valid access_token.
    When:
        - GCPIntegration._get_google_credentials is called.
    Then:
        - get_cloud_credentials is called with GCP cloud type and the project_id.
        - A Credentials object is returned with the token.
    """
    from GCPCOOCApiModule import GCPIntegration
    from google.oauth2.credentials import Credentials

    args = {"project_id": "dummy-project-id"}

    mocker.patch("COOCApiModule.get_connector_id", return_value="connector-123")
    mock_cts = mocker.patch("COOCApiModule.get_cloud_credentials", return_value={"access_token": "dummy-access-token"})

    result = GCPIntegration("gcp-compute-instances-list", args, {})._get_google_credentials()

    mock_cts.assert_called_once_with("GCP", "dummy-project-id", scopes=None)
    assert isinstance(result, Credentials)
    assert result.token == "dummy-access-token"


def test_get_credentials_cortex_cloud_identifier_takes_priority(mocker):
    """
    Given:
        - A global command with both 'identifier' and 'project_id' args (Cortex Platform path).
    When:
        - GCPIntegration._get_google_credentials is called.
    Then:
        - The CTS token is requested for the 'identifier' rather than the 'project_id'.
    """
    from GCPCOOCApiModule import GCPIntegration

    args = {"identifier": "organizations/123", "project_id": "dummy-project-id"}

    mocker.patch("COOCApiModule.get_connector_id", return_value="connector-123")
    mock_cts = mocker.patch("COOCApiModule.get_cloud_credentials", return_value={"access_token": "dummy-access-token"})

    GCPIntegration("gcp-resource-manager-project-create", args, {})._get_google_credentials()

    mock_cts.assert_called_once_with("GCP", "organizations/123", scopes=None)


def _mock_test_module_credentials(mocker):
    """Patches GCPIntegration._get_google_credentials so test_module does not build real credentials."""
    from GCPCOOCApiModule import GCPIntegration
    from google.oauth2.credentials import Credentials

    creds = MagicMock(spec=Credentials)
    mocker.patch.object(GCPIntegration, "_get_google_credentials", return_value=creds)
    return creds


def test_test_module_marketplace_returns_ok(mocker):
    """
    Given:
        - Valid GCP credentials (marketplace service account).
        - params contains a valid project_id.
        - Resource Manager testIamPermissions call succeeds.
    When:
        - GCPIntegration.test_module is called.
    Then:
        - Returns "ok".
        - The Resource Manager client is built first, and testIamPermissions is called with the
          correct project resource and permission.
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    creds = _mock_test_module_credentials(mocker)
    params = {"project_id": "dummy-project-id"}

    mock_rm = MagicMock()
    mock_rm.projects.return_value.testIamPermissions.return_value.execute.return_value = {
        "permissions": ["resourcemanager.projects.get"]
    }
    mock_get_client = mocker.patch.object(GCPIntegration, "get_service_client", return_value=mock_rm)

    result = GCPIntegration("test-module", {}, params).test_module()

    assert result == "ok"
    mock_get_client.assert_called_once_with(creds, GCPServices.RESOURCE_MANAGER)
    mock_rm.projects.return_value.testIamPermissions.assert_called_once_with(
        resource="projects/dummy-project-id",
        body={"permissions": ["resourcemanager.projects.get"]},
    )


def _make_http_error(status: int, content: str):
    """Builds a googleapiclient HttpError with the given status and content for tests."""
    from googleapiclient.errors import HttpError

    resp = MagicMock()
    resp.status = status
    return HttpError(resp=resp, content=content.encode("utf-8"))


@pytest.mark.parametrize(
    "status, content, expected",
    [
        # 403 with the SERVICE_DISABLED reason -> disabled.
        (403, '{"error": {"status": "PERMISSION_DENIED", "message": "... SERVICE_DISABLED"}}', True),
        # 403 with the "has not been used in project" phrasing -> disabled.
        (403, "Compute Engine API has not been used in project 123 before or it is disabled.", True),
        # Matching is case-insensitive.
        (403, "SERVICE_DISABLED", True),
        # 403 but a genuine permission denial (no disabled marker) -> not disabled.
        (403, '{"error": {"message": "caller does not have permission"}}', False),
        # Right marker but wrong status -> not disabled.
        (404, "service_disabled", False),
        # Non-decodable / empty content is handled safely -> not disabled.
        ("", "", False),
    ],
)
def test_is_service_disabled_error(status, content, expected):
    """
    Given:
        - HttpErrors with various status codes and response bodies (including a non-int
          status that makes the status comparison/content handling fall through safely).
    When:
        - _is_service_disabled_error is called.
    Then:
        - Returns True only for a 403 whose content indicates the API is disabled
          (SERVICE_DISABLED / "has not been used in project"), case-insensitively; False otherwise.
    """
    from GCPCOOCApiModule import GCPIntegration

    assert GCPIntegration._is_service_disabled_error(_make_http_error(status, content)) is expected


def test_test_module_falls_back_when_resource_manager_api_disabled(mocker):
    """
    Given:
        - The Cloud Resource Manager API is disabled on the project (403 SERVICE_DISABLED).
        - The Compute API is enabled and its probe succeeds.
    When:
        - GCPIntegration.test_module is called.
    Then:
        - The Resource Manager failure is skipped and the Compute probe is used.
        - "ok" is returned.
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    _mock_test_module_credentials(mocker)
    params = {"project_id": "dummy-project-id"}

    disabled_error = _make_http_error(
        403, '{"error": {"status": "PERMISSION_DENIED", "message": "Cloud Resource Manager API ... SERVICE_DISABLED"}}'
    )

    def probe(api, service, project_id):
        if service == GCPServices.RESOURCE_MANAGER:
            raise disabled_error

    mocker.patch.object(GCPIntegration, "get_service_client", return_value=MagicMock())
    mock_probe = mocker.patch.object(GCPIntegration, "_test_service_connectivity", side_effect=probe)

    result = GCPIntegration("test-module", {}, params).test_module()

    assert result == "ok"
    probed_services = [call.args[1] for call in mock_probe.call_args_list]
    assert probed_services == [GCPServices.RESOURCE_MANAGER, GCPServices.COMPUTE]
    assert all(call.args[2] == "dummy-project-id" for call in mock_probe.call_args_list)


def test_test_module_non_service_disabled_403_fails_immediately(mocker):
    """
    Given:
        - The Resource Manager probe returns a genuine 403 (PERMISSION_DENIED, not SERVICE_DISABLED).
    When:
        - GCPIntegration.test_module is called.
    Then:
        - The test fails immediately and does NOT fall back to other services.
    """
    from GCPCOOCApiModule import GCPIntegration
    from CommonServerPython import DemistoException

    _mock_test_module_credentials(mocker)
    params = {"project_id": "dummy-project-id"}

    real_403 = _make_http_error(403, '{"error": {"status": "PERMISSION_DENIED", "message": "caller lacks permission"}}')
    mocker.patch.object(GCPIntegration, "get_service_client", return_value=MagicMock())
    mock_probe = mocker.patch.object(GCPIntegration, "_test_service_connectivity", side_effect=real_403)

    with pytest.raises(DemistoException, match="Failed to connect to GCP project 'dummy-project-id'"):
        GCPIntegration("test-module", {}, params).test_module()
    assert mock_probe.call_count == 1


def test_test_module_all_services_disabled_raises(mocker):
    """
    Given:
        - Every probed GCP service API is disabled (403 SERVICE_DISABLED).
    When:
        - GCPIntegration.test_module is called.
    Then:
        - A DemistoException is raised indicating all probed APIs are disabled.
    """
    from GCPCOOCApiModule import GCPIntegration
    from CommonServerPython import DemistoException

    _mock_test_module_credentials(mocker)
    params = {"project_id": "dummy-project-id"}

    disabled_error = _make_http_error(403, '{"error": {"status": "PERMISSION_DENIED", "message": "SERVICE_DISABLED"}}')
    mocker.patch.object(GCPIntegration, "get_service_client", return_value=MagicMock())
    mocker.patch.object(GCPIntegration, "_test_service_connectivity", side_effect=disabled_error)

    with pytest.raises(DemistoException, match="all probed GCP service APIs are disabled"):
        GCPIntegration("test-module", {}, params).test_module()


def test_test_connectivity_resource_manager_uses_testiampermissions():
    """
    Given:
        - The RESOURCE_MANAGER service and a built API client.
    When:
        - GCPIntegration._test_service_connectivity is called.
    Then:
        - The project-level testIamPermissions endpoint is invoked with the project resource.
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    mock_client = MagicMock()

    GCPIntegration._test_service_connectivity(mock_client, GCPServices.RESOURCE_MANAGER, "dummy-project-id")

    mock_client.projects.return_value.testIamPermissions.assert_called_once_with(
        resource="projects/dummy-project-id", body={"permissions": ["resourcemanager.projects.get"]}
    )


def test_test_connectivity_compute_uses_firewalls_list():
    """
    Given:
        - The COMPUTE service and a built API client.
    When:
        - GCPIntegration._test_service_connectivity is called.
    Then:
        - A project-scoped firewalls list is invoked (Compute has no project testIamPermissions).
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    mock_client = MagicMock()

    GCPIntegration._test_service_connectivity(mock_client, GCPServices.COMPUTE, "dummy-project-id")

    mock_client.firewalls.return_value.list.assert_called_once_with(project="dummy-project-id", maxResults=1)


def test_test_connectivity_storage_uses_buckets_list_with_project():
    """
    Given:
        - The STORAGE service and a built API client.
    When:
        - GCPIntegration._test_service_connectivity is called.
    Then:
        - A project-scoped buckets list is invoked (project_id is passed as 'project', not 'bucket').
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    mock_client = MagicMock()

    GCPIntegration._test_service_connectivity(mock_client, GCPServices.STORAGE, "dummy-project-id")

    mock_client.buckets.return_value.list.assert_called_once_with(project="dummy-project-id", maxResults=1)


def test_test_connectivity_bigquery_uses_datasets_list():
    """
    Given:
        - The BIGQUERY service and a built API client.
    When:
        - GCPIntegration._test_service_connectivity is called.
    Then:
        - A project-scoped datasets list is invoked.
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    mock_client = MagicMock()

    GCPIntegration._test_service_connectivity(mock_client, GCPServices.BIGQUERY, "dummy-project-id")

    mock_client.datasets.return_value.list.assert_called_once_with(projectId="dummy-project-id", maxResults=1)


def test_test_connectivity_container_uses_clusters_list():
    """
    Given:
        - The CONTAINER service and a built API client.
    When:
        - GCPIntegration._test_service_connectivity is called.
    Then:
        - A project-scoped clusters list is invoked under the project's locations.
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    mock_client = MagicMock()

    GCPIntegration._test_service_connectivity(mock_client, GCPServices.CONTAINER, "dummy-project-id")

    mock_client.projects.return_value.locations.return_value.clusters.return_value.list.assert_called_once_with(
        parent="projects/dummy-project-id/locations/-"
    )


def test_test_connectivity_logging_uses_entries_list():
    """
    Given:
        - The LOGGING service and a built API client.
    When:
        - GCPIntegration._test_service_connectivity is called.
    Then:
        - A project-scoped log entries list is invoked (Logging has no project testIamPermissions),
          so no NotImplementedError is raised.
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    mock_client = MagicMock()

    GCPIntegration._test_service_connectivity(mock_client, GCPServices.LOGGING, "dummy-project-id")

    mock_client.entries.return_value.list.assert_called_once_with(
        body={"resourceNames": ["projects/dummy-project-id"], "pageSize": 1}
    )


def test_test_connectivity_cloud_functions_v1_uses_testiampermissions():
    """
    Given:
        - The CLOUD_FUNCTIONS_V1 service and a built API client.
    When:
        - GCPIntegration._test_service_connectivity is called.
    Then:
        - The same function-scoped testIamPermissions probe as Cloud Functions v2 is used.
    """
    from GCPCOOCApiModule import CLOUD_FUNCTIONS_PROBE_FUNCTION, CLOUD_FUNCTIONS_PROBE_LOCATION, GCPIntegration, GCPServices

    mock_client = MagicMock()

    GCPIntegration._test_service_connectivity(mock_client, GCPServices.CLOUD_FUNCTIONS_V1, "dummy-project-id")

    functions = mock_client.projects.return_value.locations.return_value.functions.return_value
    functions.testIamPermissions.assert_called_once_with(
        resource=f"projects/dummy-project-id/locations/{CLOUD_FUNCTIONS_PROBE_LOCATION}/functions/{CLOUD_FUNCTIONS_PROBE_FUNCTION}",
        body={"permissions": ["cloudfunctions.functions.get"]},
    )


def test_test_module_marketplace_missing_project_id_raises(mocker):
    """
    Given:
        - params does not contain project_id and there is no Service Account JSON to fall back to.
    When:
        - GCPIntegration.test_module is called.
    Then:
        - DemistoException is raised with a message about missing project_id.
    """
    from GCPCOOCApiModule import GCPIntegration
    from CommonServerPython import DemistoException

    _mock_test_module_credentials(mocker)

    with pytest.raises(DemistoException, match="Missing required parameter 'project_id'"):
        GCPIntegration("test-module", {}, {}).test_module()


def test_test_module_project_id_falls_back_to_service_account_json(mocker):
    """
    Given:
        - The 'GCP Project ID' param is empty.
        - The Service Account private key JSON in credentials.password contains a project_id.
    When:
        - GCPIntegration.test_module is called.
    Then:
        - The project_id is resolved from the Service Account JSON and used for the
          connectivity test, and "ok" is returned.
    """
    from GCPCOOCApiModule import GCPIntegration

    _mock_test_module_credentials(mocker)
    sa_info = {"type": "service_account", "project_id": "json-project-id", "private_key": "dummy_private_key"}
    params = {"credentials": {"password": json.dumps(sa_info)}}

    mock_rm = MagicMock()
    mock_rm.projects.return_value.testIamPermissions.return_value.execute.return_value = {
        "permissions": ["resourcemanager.projects.get"]
    }
    mocker.patch.object(GCPIntegration, "get_service_client", return_value=mock_rm)

    result = GCPIntegration("test-module", {}, params).test_module()

    assert result == "ok"
    mock_rm.projects.return_value.testIamPermissions.assert_called_once_with(
        resource="projects/json-project-id",
        body={"permissions": ["resourcemanager.projects.get"]},
    )


def test_test_module_marketplace_api_failure_raises(mocker):
    """
    Given:
        - Valid params with project_id.
        - Resource Manager testIamPermissions call raises a non-HttpError exception.
    When:
        - GCPIntegration.test_module is called.
    Then:
        - DemistoException is raised with a message about the failure.
    """
    from GCPCOOCApiModule import GCPIntegration
    from CommonServerPython import DemistoException

    _mock_test_module_credentials(mocker)
    params = {"project_id": "dummy-project-id"}

    mock_rm = MagicMock()
    mock_rm.projects.return_value.testIamPermissions.return_value.execute.side_effect = Exception("403 Permission denied")
    mocker.patch.object(GCPIntegration, "get_service_client", return_value=mock_rm)

    with pytest.raises(DemistoException, match="Failed to connect to GCP project 'dummy-project-id'"):
        GCPIntegration("test-module", {}, params).test_module()


def test_build_http_client_no_proxy_ssl_on(mocker):
    """
    Given:
        - Default connection settings (proxy off, SSL verification on).
    When:
        - build_http_client is called.
    Then:
        - An httplib2.Http with proxy_info set to None and SSL validation enabled is returned.
    """
    import GCP

    mocker.patch("GCPCOOCApiModule.handle_proxy", return_value={})
    mock_http = mocker.patch("GCPCOOCApiModule.httplib2.Http", return_value="http-obj")

    result = GCP.GCPIntegration._build_http_client(use_proxy=False, verify_ssl=True)

    assert result == "http-obj"
    _, http_kwargs = mock_http.call_args
    assert http_kwargs["proxy_info"] is None
    assert http_kwargs["disable_ssl_certificate_validation"] is False


def test_build_http_client_insecure_disables_ssl_validation(mocker):
    """
    Given:
        - 'Trust any certificate' enabled (verify_ssl is False), no proxy.
    When:
        - build_http_client is called.
    Then:
        - An httplib2.Http is returned with SSL certificate validation disabled.
    """
    import GCP

    mocker.patch("GCPCOOCApiModule.handle_proxy", return_value={})
    mock_http = mocker.patch("GCPCOOCApiModule.httplib2.Http", return_value="http-obj")

    result = GCP.GCPIntegration._build_http_client(use_proxy=False, verify_ssl=False)

    assert result == "http-obj"
    _, http_kwargs = mock_http.call_args
    assert http_kwargs["disable_ssl_certificate_validation"] is True


def test_build_http_client_ssl_verification_simulated_handshake(mocker):
    """
    Given:
        - A simulated transport that fails the TLS handshake (SSLCertVerificationError)
          when certificate validation is ON, and succeeds when it is OFF.
    When:
        - build_http_client builds an httplib2.Http and a request is made through it,
          first with 'Trust any certificate' UNCHECKED (verify_ssl=True) then CHECKED
          (verify_ssl=False).
    Then:
        - Unchecked (verify on) -> the request raises an SSL error.
        - Checked (insecure on) -> the request succeeds.
      This proves the checkbox genuinely controls SSL certificate verification end to end.
    """
    import ssl

    import GCP

    mocker.patch("GCPCOOCApiModule.handle_proxy", return_value={})

    class FakeHttp:
        """Stand-in for httplib2.Http that honors disable_ssl_certificate_validation."""

        def __init__(self, proxy_info=None, disable_ssl_certificate_validation=False, ca_certs=None):
            self.disable_ssl_certificate_validation = disable_ssl_certificate_validation

        def request(self, uri, *args, **kwargs):
            if not self.disable_ssl_certificate_validation:
                # Verification is ON -> an untrusted/self-signed cert would fail the handshake.
                raise ssl.SSLCertVerificationError("certificate verify failed: self-signed certificate")
            return ({"status": 200}, b"{}")

    mocker.patch("GCPCOOCApiModule.httplib2.Http", side_effect=FakeHttp)

    # Unchecked -> verify_ssl True -> verification enforced -> request fails.
    http_verify_on = GCP.GCPIntegration._build_http_client(use_proxy=False, verify_ssl=True)
    with pytest.raises(ssl.SSLCertVerificationError):
        http_verify_on.request("https://self-signed.example.com")

    # Checked -> verify_ssl False -> verification skipped -> request succeeds.
    http_verify_off = GCP.GCPIntegration._build_http_client(use_proxy=False, verify_ssl=False)
    status, _ = http_verify_off.request("https://self-signed.example.com")
    assert status["status"] == 200


def test_build_http_client_proxy_sets_proxy_info(mocker):
    """
    Given:
        - 'Use system proxy settings' enabled and handle_proxy returns an https proxy with credentials.
    When:
        - build_http_client is called.
    Then:
        - httplib2.ProxyInfo is constructed with the host, port, user and password parsed
          from the proxy URL, and the resulting Http object carries that proxy_info.

    Note:
        httplib2.ProxyInfo and httplib2.Http are mocked so the test does not depend on the
        optional PySocks dependency (httplib2.socks) being installed in the environment.
    """
    import GCP

    mocker.patch("GCPCOOCApiModule.handle_proxy", return_value={"https": "https://user:pass@proxy.example.com:8080"})

    mocker.patch("GCPCOOCApiModule.httplib2.socks")  # PySocks may be absent locally
    mock_proxy_info = mocker.patch("GCPCOOCApiModule.httplib2.ProxyInfo", return_value="proxy-info-obj")
    mock_http = mocker.patch("GCPCOOCApiModule.httplib2.Http", return_value="http-obj")

    result = GCP.GCPIntegration._build_http_client(use_proxy=True, verify_ssl=True)

    assert result == "http-obj"
    # ProxyInfo built from the parsed proxy URL components.
    _, proxy_kwargs = mock_proxy_info.call_args
    assert proxy_kwargs["proxy_host"] == "proxy.example.com"
    assert proxy_kwargs["proxy_port"] == 8080
    assert proxy_kwargs["proxy_user"] == "user"
    assert proxy_kwargs["proxy_pass"] == "pass"
    # Http built with that proxy_info and SSL validation enabled (verify_ssl=True).
    _, http_kwargs = mock_http.call_args
    assert http_kwargs["proxy_info"] == "proxy-info-obj"
    assert http_kwargs["disable_ssl_certificate_validation"] is False
    # ca_certs must be passed so verification uses the system/container CA bundle.
    assert "ca_certs" in http_kwargs


def test_build_http_client_proxy_without_scheme(mocker):
    """
    Given:
        - Proxy enabled and HTTPS_PROXY env var set WITHOUT an http(s):// scheme.
    When:
        - build_http_client is called.
    Then:
        - The proxy value is normalized with an https:// prefix before parsing, so the
          host and port are extracted correctly.
    """
    import GCP

    mocker.patch("GCPCOOCApiModule.handle_proxy", return_value={"https": "proxy.example.com:3128"})

    mocker.patch("GCPCOOCApiModule.httplib2.socks")  # PySocks may be absent locally
    mock_proxy_info = mocker.patch("GCPCOOCApiModule.httplib2.ProxyInfo", return_value="proxy-info-obj")
    mocker.patch("GCPCOOCApiModule.httplib2.Http", return_value="http-obj")

    GCP.GCPIntegration._build_http_client(use_proxy=True, verify_ssl=True)

    _, proxy_kwargs = mock_proxy_info.call_args
    assert proxy_kwargs["proxy_host"] == "proxy.example.com"
    assert proxy_kwargs["proxy_port"] == 3128


def test_build_http_client_proxy_without_port_defaults(mocker):
    """
    Given:
        - Proxy enabled and the proxy URL has a scheme but no explicit port.
    When:
        - build_http_client is called.
    Then:
        - proxy_port falls back to 443 for an https:// proxy (avoiding a None port).
    """
    import GCP

    mocker.patch("GCPCOOCApiModule.handle_proxy", return_value={"https": "https://proxy.example.com"})

    mocker.patch("GCPCOOCApiModule.httplib2.socks")  # PySocks may be absent locally
    mock_proxy_info = mocker.patch("GCPCOOCApiModule.httplib2.ProxyInfo", return_value="proxy-info-obj")
    mocker.patch("GCPCOOCApiModule.httplib2.Http", return_value="http-obj")

    GCP.GCPIntegration._build_http_client(use_proxy=True, verify_ssl=True)

    _, proxy_kwargs = mock_proxy_info.call_args
    assert proxy_kwargs["proxy_host"] == "proxy.example.com"
    assert proxy_kwargs["proxy_port"] == 443


def test_get_credentials_marketplace_project_id_from_params(mocker):
    """
    Given:
        - A service account JSON in credentials.password (no project_id in args).
        - params contains a 'project_id' that differs from the JSON's project_id.
    When:
        - GCPIntegration._get_google_credentials is called.
    Then:
        - args['project_id'] is taken from params (priority: args > params > JSON).
    """
    from GCPCOOCApiModule import GCPIntegration

    sa_info = {"type": "service_account", "project_id": "json-project", "private_key": "dummy_private_key"}
    params = {"credentials": {"password": json.dumps(sa_info)}, "project_id": "params-project"}
    args: dict = {}

    mocker.patch(
        "GCPCOOCApiModule.google_service_account.Credentials.from_service_account_info",
        return_value=MagicMock(),
    )

    GCPIntegration("gcp-compute-instances-list", args, params)._get_google_credentials()

    assert args["project_id"] == "params-project"


def test_get_credentials_marketplace_build_failure_raises(mocker):
    """
    Given:
        - A structurally valid service account JSON in credentials.password.
        - from_service_account_info raises (e.g. corrupt key material).
    When:
        - GCPIntegration._get_google_credentials is called.
    Then:
        - A DemistoException is raised and there is NO silent fallback to the CTS path.
    """
    from GCPCOOCApiModule import GCPIntegration
    from CommonServerPython import DemistoException

    sa_info = {"type": "service_account", "project_id": "dummy-project", "private_key": "dummy_private_key"}
    params = {"credentials": {"password": json.dumps(sa_info)}}

    mocker.patch(
        "GCPCOOCApiModule.google_service_account.Credentials.from_service_account_info",
        side_effect=Exception("bad key"),
    )
    cts = mocker.patch("COOCApiModule.get_cloud_credentials")

    with pytest.raises(DemistoException, match="Failed to build GCP credentials from service account JSON"):
        GCPIntegration("gcp-compute-instances-list", {}, params)._get_google_credentials()

    cts.assert_not_called()  # must NOT fall back to CTS on a bad marketplace key


def test_get_credentials_cortex_cloud_missing_token_raises(mocker):
    """
    Given:
        - No service account JSON (Cortex Platform path) and a project_id in args.
        - get_cloud_credentials succeeds but returns a payload WITHOUT an access_token.
    When:
        - GCPIntegration._get_google_credentials is called.
    Then:
        - The explicit "token is missing" DemistoException is raised as-is and is NOT
          re-wrapped by the CTS authentication error handler.
    """
    from GCPCOOCApiModule import GCPIntegration
    from CommonServerPython import DemistoException

    args = {"project_id": "dummy-project-id"}

    mocker.patch("COOCApiModule.get_connector_id", return_value="connector-123")
    mocker.patch("COOCApiModule.get_cloud_credentials", return_value={})

    with pytest.raises(DemistoException, match="token is missing from CTS credentials"):
        GCPIntegration("gcp-compute-instances-list", args, {})._get_google_credentials()


def test_get_credentials_cortex_cloud_no_connector_reports_missing_token(mocker):
    """
    Given:
        - No service account JSON and no connector ID in context, but a project_id in args.
    When:
        - GCPIntegration._get_google_credentials is called.
    Then:
        - CTS is not called (CloudIntegration.get_credentials returns {} without a connector), and the
          "token is missing" DemistoException is raised.
    """
    from GCPCOOCApiModule import GCPIntegration
    from CommonServerPython import DemistoException

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    cts = mocker.patch("COOCApiModule.get_cloud_credentials")

    with pytest.raises(DemistoException, match="token is missing from CTS credentials"):
        GCPIntegration("gcp-compute-instances-list", {"project_id": "dummy-project-id"}, {})._get_google_credentials()

    cts.assert_not_called()


def test_get_credentials_cortex_cloud_cts_call_failure_wrapped(mocker):
    """
    Given:
        - No service account JSON (Cortex Platform path) and a project_id in args.
        - The get_cloud_credentials (CTS) call itself raises an exception.
    When:
        - GCPIntegration._get_google_credentials is called.
    Then:
        - The failure is reported via the CTS authentication error wrapper.
    """
    from GCPCOOCApiModule import GCPIntegration
    from CommonServerPython import DemistoException

    args = {"project_id": "dummy-project-id"}

    mocker.patch("COOCApiModule.get_connector_id", return_value="connector-123")
    mocker.patch("COOCApiModule.get_cloud_credentials", side_effect=Exception("network down"))

    with pytest.raises(DemistoException, match="Failed to authenticate with GCP via CTS"):
        GCPIntegration("gcp-compute-instances-list", args, {})._get_google_credentials()


def test_get_credentials_marketplace_no_project_id_anywhere_raises(mocker):
    """
    Given:
        - A valid service account JSON in credentials.password that has NO 'project_id'.
        - No project_id in args and no project_id in params.
    When:
        - GCPIntegration._get_google_credentials is called (marketplace path).
    Then:
        - A DemistoException is raised because project_id cannot be resolved from args,
          params, or the service account JSON.
    """
    from GCPCOOCApiModule import GCPIntegration
    from CommonServerPython import DemistoException

    sa_info = {"type": "service_account", "private_key": "dummy_private_key"}
    params = {"credentials": {"password": json.dumps(sa_info)}}

    mocker.patch(
        "GCPCOOCApiModule.google_service_account.Credentials.from_service_account_info",
        return_value=mocker.MagicMock(),
    )

    with pytest.raises(DemistoException, match="Missing required parameter 'project_id'"):
        GCPIntegration("gcp-compute-instances-list", {}, params)._get_google_credentials()


@pytest.mark.parametrize(
    "region_input, expected_region",
    [
        ("us-central1", "us-central1"),
        ("  us-central1  ", "us-central1"),
        ("https://www.googleapis.com/compute/v1/projects/test-project/regions/us-central1", "us-central1"),
    ],
)
def test_extract_region_name_valid_input(region_input, expected_region):
    """
    Given: A bare region name, a padded region name or a full GCP region URL.
    When: extract_region_name is called.
    Then: The bare region name is returned.
    """
    from GCP import extract_region_name

    assert extract_region_name(region_input) == expected_region


@pytest.mark.parametrize("region_input", [None, "", "   "])
def test_extract_region_name_empty_input_raises(region_input):
    """
    Given: An empty, blank or missing region input.
    When: extract_region_name is called.
    Then: A DemistoException is raised.
    """
    from GCP import extract_region_name, DemistoException

    with pytest.raises(DemistoException, match="The region argument cannot be empty"):
        extract_region_name(region_input)


@pytest.mark.parametrize(
    "polling_args",
    [
        {},
        {"interval_in_seconds": "15", "polling_timeout": "120"},
    ],
)
def test_validate_polling_args_valid_input(polling_args):
    """
    Given: Missing polling arguments, or positive interval_in_seconds and polling_timeout arguments.
    When: _validate_polling_args is called.
    Then: No exception is raised.
    """
    from GCP import _validate_polling_args

    _validate_polling_args(polling_args)


@pytest.mark.parametrize(
    "polling_args, expected_error",
    [
        ({"interval_in_seconds": "-5"}, "The interval_in_seconds argument must be a positive number"),
        ({"polling_timeout": "-1"}, "The polling_timeout argument must be a positive number"),
    ],
)
def test_validate_polling_args_non_positive_input_raises(polling_args, expected_error):
    """
    Given: A negative interval_in_seconds or polling_timeout argument.
    When: _validate_polling_args is called.
    Then: A DemistoException naming the invalid argument is raised.
    """
    from GCP import _validate_polling_args, DemistoException

    with pytest.raises(DemistoException, match=expected_error):
        _validate_polling_args(polling_args)


# gcp-compute-zone-operation-wait / gcp-compute-region-operation-wait / gcp-compute-global-operation-wait
def test_gcp_compute_zone_operation_wait_is_registered_as_polling():
    """
    Given: The gcp-compute-zone-operation-wait command.
    When: Looking it up in the GCPIntegration registry, in COMMANDS_MAPPING and in COMMAND_REQUIREMENTS.
    Then: It is registered on GCPIntegration as a polling handler (args first), is no longer in COMMANDS_MAPPING,
          and its permission was added to COMMAND_REQUIREMENTS by register.
    """
    from GCP import COMMAND_REQUIREMENTS, COMMANDS_MAPPING, GCPIntegration, GCPServices, gcp_compute_zone_operation_wait

    assert GCPIntegration._registry["gcp-compute-zone-operation-wait"] == (gcp_compute_zone_operation_wait, True)
    assert "gcp-compute-zone-operation-wait" not in COMMANDS_MAPPING
    assert COMMAND_REQUIREMENTS["gcp-compute-zone-operation-wait"] == (GCPServices.COMPUTE, ["compute.zoneOperations.get"])


def test_gcp_compute_zone_operation_wait_dispatched_with_args_first(mocker):
    """
    Given: A GCPIntegration running the registered polling command gcp-compute-zone-operation-wait.
    When: execute_command is called.
    Then: The handler receives (args, client) with the client built by get_client, and returns the operation.
    """
    from GCP import GCPIntegration

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    args = {"project_id": "test-project", "zone": "us-central1-a", "operation_name": "operation-123"}
    mock_compute = mocker.Mock()
    mock_compute.zoneOperations.return_value.get.return_value.execute.return_value = {"name": "operation-123", "status": "DONE"}
    integration = GCPIntegration("gcp-compute-zone-operation-wait", args, {})
    get_client = mocker.patch.object(GCPIntegration, "get_client", return_value=mock_compute)

    result = integration.execute_command({})

    get_client.assert_called_once_with()
    mock_compute.zoneOperations.return_value.get.assert_called_once_with(
        project="test-project", zone="us-central1-a", operation="operation-123"
    )
    assert "operation-123 completed successfully" in result.readable_output


def test_gcp_compute_zone_operation_wait_done(mocker):
    """
    Given: A mocked GCP compute client returning a zonal operation with a DONE status.
    When: gcp_compute_zone_operation_wait is called.
    Then: The operation is returned under GCP.Compute.Operations without scheduling another poll.
    """
    from GCP import gcp_compute_zone_operation_wait

    mock_response = {
        "id": "op-1",
        "kind": "compute#operation",
        "name": "operation-123",
        "operationType": "insert",
        "progress": 100,
        "zone": "https://www.googleapis.com/compute/v1/projects/test-project/zones/us-central1-a",
        "status": "DONE",
    }

    mock_compute = mocker.Mock()
    mock_zone_operations = mocker.Mock()
    mock_compute.zoneOperations.return_value = mock_zone_operations
    mock_zone_operations.get.return_value.execute.return_value = mock_response

    args = {"project_id": "test-project", "zone": "us-central1-a", "operation_name": "operation-123"}
    result = gcp_compute_zone_operation_wait(args, mock_compute)

    mock_zone_operations.get.assert_called_once_with(project="test-project", zone="us-central1-a", operation="operation-123")
    assert result.scheduled_command is None
    assert result.outputs_prefix == "GCP.Compute.Operations"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response
    assert "operation-123 completed successfully" in result.readable_output


def test_gcp_compute_zone_operation_wait_not_done_schedules_poll(mocker):
    """
    Given: A mocked GCP compute client returning a zonal operation with a RUNNING status.
    When: gcp_compute_zone_operation_wait is called.
    Then: A ScheduledCommand is returned so the command polls again with the same arguments.
    """
    from GCP import DEFAULT_INTERVAL_IN_SECONDS, DEFAULT_TIMEOUT_POLLING_COMMAND, gcp_compute_zone_operation_wait

    mock_compute = mocker.Mock()
    mock_zone_operations = mocker.Mock()
    mock_compute.zoneOperations.return_value = mock_zone_operations
    mock_zone_operations.get.return_value.execute.return_value = {"name": "operation-123", "status": "RUNNING"}

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "operation_name": "operation-123",
    }
    result = gcp_compute_zone_operation_wait(args, mock_compute)

    assert result.scheduled_command is not None
    assert result.scheduled_command._command == "gcp-compute-zone-operation-wait"
    assert result.scheduled_command._args == args
    # The polling_function decorator hides the polling message on the following runs.
    assert args["hide_polling_output"] is True
    assert result.scheduled_command._next_run == str(DEFAULT_INTERVAL_IN_SECONDS)
    assert result.scheduled_command._timeout == str(DEFAULT_TIMEOUT_POLLING_COMMAND)
    assert "Current status: RUNNING" in result.readable_output


def test_gcp_compute_zone_operation_wait_done_with_error_raises(mocker):
    """
    Given: A mocked GCP compute client returning a DONE zonal operation carrying an error.
    When: gcp_compute_zone_operation_wait is called.
    Then: A DemistoException is raised describing the operation failure.
    """
    from GCP import gcp_compute_zone_operation_wait, DemistoException

    mock_compute = mocker.Mock()
    mock_zone_operations = mocker.Mock()
    mock_compute.zoneOperations.return_value = mock_zone_operations
    mock_zone_operations.get.return_value.execute.return_value = {
        "name": "operation-123",
        "status": "DONE",
        "error": {"errors": [{"code": "RESOURCE_NOT_FOUND", "message": "The resource was not found."}]},
    }

    args = {"project_id": "test-project", "zone": "us-central1-a", "operation_name": "operation-123"}

    with pytest.raises(DemistoException, match="Operation operation-123 completed with an error"):
        gcp_compute_zone_operation_wait(args, mock_compute)


def test_gcp_compute_zone_operation_wait_extracts_zone_from_url(mocker):
    """
    Given: A zone provided as a full GCP URL rather than a bare zone name.
    When: gcp_compute_zone_operation_wait is called.
    Then: Only the zone name is sent to the API.
    """
    from GCP import gcp_compute_zone_operation_wait

    mock_compute = mocker.Mock()
    mock_zone_operations = mocker.Mock()
    mock_compute.zoneOperations.return_value = mock_zone_operations
    mock_zone_operations.get.return_value.execute.return_value = {"name": "operation-123", "status": "DONE"}

    args = {
        "project_id": "test-project",
        "zone": "https://www.googleapis.com/compute/v1/projects/test-project/zones/us-central1-a",
        "operation_name": "operation-123",
    }
    gcp_compute_zone_operation_wait(args, mock_compute)

    mock_zone_operations.get.assert_called_once_with(project="test-project", zone="us-central1-a", operation="operation-123")


@pytest.mark.parametrize(
    "polling_args, expected_error",
    [
        ({"interval_in_seconds": "-5"}, "The interval_in_seconds argument must be a positive number"),
        ({"polling_timeout": "-1"}, "The polling_timeout argument must be a positive number"),
    ],
)
def test_gcp_compute_zone_operation_wait_non_positive_polling_args_raise(mocker, polling_args, expected_error):
    """
    Given: A negative interval_in_seconds or polling_timeout argument.
    When: gcp_compute_zone_operation_wait is called.
    Then: A DemistoException is raised and no API call is made.
    """
    from GCP import gcp_compute_zone_operation_wait, DemistoException

    mock_compute = mocker.Mock()
    args = {"project_id": "test-project", "zone": "us-central1-a", "operation_name": "operation-123"} | polling_args

    with pytest.raises(DemistoException, match=expected_error):
        gcp_compute_zone_operation_wait(args, mock_compute)
    mock_compute.zoneOperations.assert_not_called()


def test_gcp_compute_region_operation_wait_done(mocker):
    """
    Given: A mocked GCP compute client returning a regional operation with a DONE status.
    When: gcp_compute_region_operation_wait is called.
    Then: The operation is returned under GCP.Compute.Operations without scheduling another poll,
          and the region is included in the readable output.
    """
    from GCP import gcp_compute_region_operation_wait

    mock_response = {
        "id": "op-2",
        "name": "operation-456",
        "status": "DONE",
        "operationType": "delete",
        "region": "https://www.googleapis.com/compute/v1/projects/test-project/regions/us-central1",
    }

    mock_compute = mocker.Mock()
    mock_region_operations = mocker.Mock()
    mock_compute.regionOperations.return_value = mock_region_operations
    mock_region_operations.get.return_value.execute.return_value = mock_response

    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    args = {"project_id": "test-project", "region": "us-central1", "operation_name": "operation-456"}
    result = gcp_compute_region_operation_wait(args, mock_creds)

    mock_region_operations.get.assert_called_once_with(project="test-project", region="us-central1", operation="operation-456")
    assert result.scheduled_command is None
    assert result.outputs_prefix == "GCP.Compute.Operations"
    assert result.outputs == mock_response
    assert "Region" in result.readable_output


def test_gcp_compute_region_operation_wait_extracts_region_from_url(mocker):
    """
    Given: A region provided as a full GCP URL rather than a bare region name.
    When: gcp_compute_region_operation_wait is called.
    Then: Only the region name is sent to the API.
    """
    from GCP import gcp_compute_region_operation_wait

    mock_compute = mocker.Mock()
    mock_region_operations = mocker.Mock()
    mock_compute.regionOperations.return_value = mock_region_operations
    mock_region_operations.get.return_value.execute.return_value = {"name": "operation-456", "status": "DONE"}

    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    args = {
        "project_id": "test-project",
        "region": "https://www.googleapis.com/compute/v1/projects/test-project/regions/us-central1",
        "operation_name": "operation-456",
    }
    gcp_compute_region_operation_wait(args, mock_creds)

    mock_region_operations.get.assert_called_once_with(project="test-project", region="us-central1", operation="operation-456")


def test_gcp_compute_region_operation_wait_not_done_schedules_poll(mocker):
    """
    Given: A mocked GCP compute client returning a regional operation with a PENDING status.
    When: gcp_compute_region_operation_wait is called without explicit polling arguments.
    Then: A ScheduledCommand is returned using the default interval and timeout.
    """
    from GCP import gcp_compute_region_operation_wait, DEFAULT_INTERVAL_IN_SECONDS, DEFAULT_TIMEOUT_POLLING_COMMAND

    mock_compute = mocker.Mock()
    mock_region_operations = mocker.Mock()
    mock_compute.regionOperations.return_value = mock_region_operations
    mock_region_operations.get.return_value.execute.return_value = {"name": "operation-456", "status": "PENDING"}

    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    args = {"project_id": "test-project", "region": "us-central1", "operation_name": "operation-456"}
    result = gcp_compute_region_operation_wait(args, mock_creds)

    assert result.scheduled_command is not None
    assert result.scheduled_command._command == "gcp-compute-region-operation-wait"
    assert result.scheduled_command._next_run == str(DEFAULT_INTERVAL_IN_SECONDS)
    assert result.scheduled_command._timeout == str(DEFAULT_TIMEOUT_POLLING_COMMAND)


def test_gcp_compute_region_operation_wait_done_with_error_raises(mocker):
    """
    Given: A mocked GCP compute client returning a DONE regional operation carrying an error.
    When: gcp_compute_region_operation_wait is called.
    Then: A DemistoException is raised describing the operation failure.
    """
    from GCP import gcp_compute_region_operation_wait, DemistoException

    mock_compute = mocker.Mock()
    mock_region_operations = mocker.Mock()
    mock_compute.regionOperations.return_value = mock_region_operations
    mock_region_operations.get.return_value.execute.return_value = {
        "name": "operation-456",
        "status": "DONE",
        "error": {"errors": [{"code": "QUOTA_EXCEEDED", "message": "Quota exceeded."}]},
    }

    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    args = {"project_id": "test-project", "region": "us-central1", "operation_name": "operation-456"}

    with pytest.raises(DemistoException, match="Operation operation-456 completed with an error"):
        gcp_compute_region_operation_wait(args, mock_creds)


def test_gcp_compute_global_operation_wait_done(mocker):
    """
    Given: A mocked GCP compute client returning a global operation with a DONE status.
    When: gcp_compute_global_operation_wait is called.
    Then: The operation is returned under GCP.Compute.Operations without scheduling another poll.
    """
    from GCP import gcp_compute_global_operation_wait

    mock_response = {"id": "op-3", "name": "operation-789", "status": "DONE", "operationType": "insert"}

    mock_compute = mocker.Mock()
    mock_global_operations = mocker.Mock()
    mock_compute.globalOperations.return_value = mock_global_operations
    mock_global_operations.get.return_value.execute.return_value = mock_response

    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    args = {"project_id": "test-project", "operation_name": "operation-789"}
    result = gcp_compute_global_operation_wait(args, mock_creds)

    mock_global_operations.get.assert_called_once_with(project="test-project", operation="operation-789")
    assert result.scheduled_command is None
    assert result.outputs_prefix == "GCP.Compute.Operations"
    assert result.outputs == mock_response


def test_gcp_compute_global_operation_wait_not_done_schedules_poll(mocker):
    """
    Given: A mocked GCP compute client returning a global operation with a RUNNING status.
    When: gcp_compute_global_operation_wait is called.
    Then: A ScheduledCommand is returned so the command polls again.
    """
    from GCP import gcp_compute_global_operation_wait

    mock_compute = mocker.Mock()
    mock_global_operations = mocker.Mock()
    mock_compute.globalOperations.return_value = mock_global_operations
    mock_global_operations.get.return_value.execute.return_value = {"name": "operation-789", "status": "RUNNING"}

    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    args = {"project_id": "test-project", "operation_name": "operation-789"}
    result = gcp_compute_global_operation_wait(args, mock_creds)

    assert result.scheduled_command is not None
    assert result.scheduled_command._command == "gcp-compute-global-operation-wait"
    assert "Current status: RUNNING" in result.readable_output


def test_gcp_compute_global_operation_wait_done_with_error_raises(mocker):
    """
    Given: A mocked GCP compute client returning a DONE global operation carrying an error.
    When: gcp_compute_global_operation_wait is called.
    Then: A DemistoException is raised describing the operation failure.
    """
    from GCP import gcp_compute_global_operation_wait, DemistoException

    mock_compute = mocker.Mock()
    mock_global_operations = mocker.Mock()
    mock_compute.globalOperations.return_value = mock_global_operations
    mock_global_operations.get.return_value.execute.return_value = {
        "name": "operation-789",
        "status": "DONE",
        "error": {"errors": [{"code": "INTERNAL_ERROR", "message": "Internal error."}]},
    }

    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    args = {"project_id": "test-project", "operation_name": "operation-789"}

    with pytest.raises(DemistoException, match="Operation operation-789 completed with an error"):
        gcp_compute_global_operation_wait(args, mock_creds)


# ---------------------------------------------------------------------------
# Compute Disks & Disk Types command tests
# ---------------------------------------------------------------------------


def test_compute_disks_list_with_pagination_and_filter(mocker):
    """
    Given: Pagination, filter and order_by arguments for a specific zone.
    When: compute_disks_list is called.
    Then: The API is called with the mapped request params and the next token is
          returned under GCP.Compute(true).DisksNextToken.
    """
    from GCP import compute_disks_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.list.return_value.execute.return_value = {
        "items": [{"name": "disk-1", "id": "1", "sizeGb": "10"}],
        "nextPageToken": "t1",
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {
        "project_id": "p1",
        "zone": "us-central1-a",
        "limit": "2",
        "next_token": "t0",
        "filter": "name != disk-2",
        "order_by": "creationTimestamp desc",
    }
    res = compute_disks_list(mock_creds, args)

    called_kwargs = mock_disks.list.call_args[1]
    assert called_kwargs["project"] == "p1"
    assert called_kwargs["zone"] == "us-central1-a"
    assert called_kwargs["maxResults"] == 2
    assert called_kwargs["pageToken"] == "t0"
    assert called_kwargs["filter"] == "name != disk-2"
    assert called_kwargs["orderBy"] == "creationTimestamp desc"

    assert res.outputs["GCP.Compute.Disks(val.id && val.id == obj.id)"][0]["name"] == "disk-1"
    assert res.outputs["GCP.Compute(true)"]["DisksNextToken"] == "t1"


def test_compute_disks_list_no_results(mocker):
    """
    Given: A zone with no disks and no next page token.
    When: compute_disks_list is called.
    Then: An empty disk list is returned and the next token key is still emitted as
          None, so consumers can rely on the key always existing.
    """
    from GCP import compute_disks_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.list.return_value.execute.return_value = {}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disks_list(mock_creds, {"project_id": "p1", "zone": "us-central1-a"})

    assert res.outputs["GCP.Compute.Disks(val.id && val.id == obj.id)"] == []
    assert res.outputs["GCP.Compute(true)"]["DisksNextToken"] is None
    assert "DisksWarning" not in res.outputs["GCP.Compute(true)"]


def test_compute_disks_list_with_warning(mocker):
    """
    Given: A zonal disks response carrying a warning.
    When: compute_disks_list is called.
    Then: The warning is surfaced under its own DisksWarning key.
    """
    from GCP import compute_disks_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.list.return_value.execute.return_value = {
        "items": [],
        "warning": {"code": "NO_RESULTS_ON_PAGE", "message": "There are no results for scope in this page."},
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disks_list(mock_creds, {"project_id": "p1", "zone": "us-central1-a"})

    assert res.outputs["GCP.Compute(true)"]["DisksWarning"]["code"] == "NO_RESULTS_ON_PAGE"


def test_compute_disks_list_invalid_limit(mocker):
    """
    Given: A limit argument above the allowed maximum.
    When: compute_disks_list is called.
    Then: A DemistoException is raised by validate_limit before any API call.
    """
    from GCP import compute_disks_list
    from CommonServerPython import DemistoException

    mock_compute = mocker.Mock()
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 500"):
        compute_disks_list(mocker.Mock(spec=Credentials), {"project_id": "p1", "zone": "us-central1-a", "limit": "501"})

    mock_compute.disks.assert_not_called()


def test_collect_aggregated_items_excludes_warning_scopes(mocker):
    """
    Given: An aggregated response where one scope holds resources and another only holds a warning.
    When: collect_aggregated_items is called.
    Then: Only the resources of the non-warning scope are returned and the excluded scope is logged
          together with the name of the command that triggered the call.
    """
    from GCP import collect_aggregated_items

    debug_mock = mocker.patch("GCP.demisto.debug")
    mocker.patch("GCP.demisto.command", return_value="gcp-compute-disk-type-aggregated-list")
    response = {
        "items": {
            "zones/us-central1-a": {"diskTypes": [{"name": "pd-ssd", "id": "1"}]},
            "zones/europe-west1-b": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
        }
    }

    items = collect_aggregated_items(response, "diskTypes")

    assert [item["name"] for item in items] == ["pd-ssd"]
    assert any("zones/europe-west1-b" in str(call) for call in debug_mock.call_args_list)
    assert any("gcp-compute-disk-type-aggregated-list" in str(call) for call in debug_mock.call_args_list)


def test_compute_disks_aggregated_list_flattens_scoped_lists(mocker):
    """
    Given: An aggregated response containing disks in some scopes and a warning-only scope.
    When: compute_disks_aggregated_list is called.
    Then: Disks from all scopes are flattened into a single list, the warning-only
          scope contributes nothing, and the token is emitted under its own
          AggregatedDisksNextToken key so it cannot collide with the zonal list.
    """
    from GCP import compute_disks_aggregated_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.aggregatedList.return_value.execute.return_value = {
        "items": {
            "zones/us-central1-a": {"disks": [{"name": "disk-1", "id": "1"}]},
            "zones/us-east1-b": {"disks": [{"name": "disk-2", "id": "2"}]},
            "zones/europe-west1-b": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
        },
        "nextPageToken": "next",
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disks_aggregated_list(mock_creds, {"project_id": "p1", "limit": "10"})

    disks = res.outputs["GCP.Compute.Disks(val.id && val.id == obj.id)"]
    assert [disk["name"] for disk in disks] == ["disk-1", "disk-2"]
    assert res.outputs["GCP.Compute(true)"]["AggregatedDisksNextToken"] == "next"


def test_compute_disks_aggregated_list_no_results(mocker):
    """
    Given: An aggregated response with no items.
    When: compute_disks_aggregated_list is called.
    Then: An empty disk list is returned and the next token key is still emitted as None.
    """
    from GCP import compute_disks_aggregated_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.aggregatedList.return_value.execute.return_value = {"items": {}}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disks_aggregated_list(mock_creds, {"project_id": "p1"})

    assert res.outputs["GCP.Compute.Disks(val.id && val.id == obj.id)"] == []
    assert res.outputs["GCP.Compute(true)"]["AggregatedDisksNextToken"] is None
    assert "AggregatedDisksWarning" not in res.outputs["GCP.Compute(true)"]


def test_compute_disks_aggregated_list_with_warning(mocker):
    """
    Given: An aggregated response carrying a top-level warning.
    When: compute_disks_aggregated_list is called.
    Then: The warning is surfaced under its own AggregatedDisksWarning key.
    """
    from GCP import compute_disks_aggregated_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.aggregatedList.return_value.execute.return_value = {
        "items": {},
        "warning": {"code": "NO_RESULTS_ON_PAGE", "message": "There are no results for scope in this page."},
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disks_aggregated_list(mock_creds, {"project_id": "p1"})

    assert res.outputs["GCP.Compute(true)"]["AggregatedDisksWarning"]["code"] == "NO_RESULTS_ON_PAGE"


def test_compute_disk_get(mocker):
    """
    Given: A disk name that exists.
    When: compute_disk_get is called.
    Then: The disk details are returned under the GCP.Compute.Disks prefix.
    """
    from GCP import compute_disk_get

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    mock_disks.get.return_value.execute.return_value = {"name": "disk-1", "id": "1", "sizeGb": "10"}
    res = compute_disk_get(mock_creds, {"project_id": "p1", "zone": "us-central1-a", "resource_name": "disk-1"})

    assert res.outputs_prefix == "GCP.Compute.Disks"
    assert res.outputs["name"] == "disk-1"
    assert mock_disks.get.call_args[1] == {"project": "p1", "zone": "us-central1-a", "disk": "disk-1"}


def test_compute_disk_get_propagates_error(mocker):
    """
    Given: The disks get API failing with a 404 not found error.
    When: compute_disk_get is called.
    Then: The HttpError propagates so main() can surface it to the user.
    """
    from GCP import compute_disk_get
    from googleapiclient.errors import HttpError

    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    resp = mocker.MagicMock()
    resp.status = 404
    mock_disks.get.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "The resource disk-2 was not found"}}'
    )

    with pytest.raises(HttpError):
        compute_disk_get(mocker.Mock(spec=Credentials), {"project_id": "p1", "zone": "us-central1-a", "resource_name": "d"})


def test_compute_disk_insert_builds_body_and_drops_unset_args(mocker):
    """
    Given: A disk creation request with a name, type, size, labels and guest OS features.
    When: compute_disk_insert is called.
    Then: The request body contains only the provided fields, the name is lowercased,
          and the empty encryption key objects are pruned.
    """
    from GCP import compute_disk_insert

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.insert.return_value.execute.return_value = {"id": "op-1", "name": "op-insert", "status": "RUNNING"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {
        "project_id": "p1",
        "zone": "us-central1-a",
        "resource_name": "My-Disk",
        "disk_type": "pd-ssd",
        "size_gb": "20",
        "labels": "key=env,value=prod",
        "guest_os_features": "UEFI_COMPATIBLE,MULTI_IP_SUBNET",
    }
    res = compute_disk_insert(mock_creds, args)

    body = mock_disks.insert.call_args[1]["body"]
    assert body["name"] == "my-disk"
    assert body["type"] == "pd-ssd"
    assert body["sizeGb"] == 20
    assert body["labels"] == {"env": "prod"}
    assert body["guestOsFeatures"] == [{"type": "UEFI_COMPATIBLE"}, {"type": "MULTI_IP_SUBNET"}]
    assert "diskEncryptionKey" not in body
    assert "sourceSnapshot" not in body

    assert res.outputs_prefix == "GCP.Compute.Operations"
    assert res.outputs["id"] == "op-1"


def test_compute_disk_insert_with_encryption_keys(mocker):
    """
    Given: A disk creation request supplying a source snapshot and KMS encryption keys.
    When: compute_disk_insert is called.
    Then: The nested encryption key objects are built with only the supplied sub-fields.
    """
    from GCP import compute_disk_insert

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.insert.return_value.execute.return_value = {"id": "op-1"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {
        "project_id": "p1",
        "zone": "us-central1-a",
        "resource_name": "disk-1",
        "source_snapshot": "projects/p1/global/snapshots/snap-1",
        "disk_encryption_key_kms_key_name": "kms-disk",
        "source_snapshot_encryption_key_raw_key": "raw-snap",
    }
    compute_disk_insert(mock_creds, args)

    body = mock_disks.insert.call_args[1]["body"]
    assert body["sourceSnapshot"] == "projects/p1/global/snapshots/snap-1"
    assert body["diskEncryptionKey"] == {"kmsKeyName": "kms-disk"}
    assert body["sourceSnapshotEncryptionKey"] == {"rawKey": "raw-snap"}
    assert "sourceImageEncryptionKey" not in body


def test_compute_disk_insert_propagates_error(mocker):
    """
    Given: The disks insert API failing with a 403 permission error.
    When: compute_disk_insert is called.
    Then: The HttpError propagates to main() for structured permission reporting.
    """
    from GCP import compute_disk_insert
    from googleapiclient.errors import HttpError

    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    resp = mocker.MagicMock()
    resp.status = 403
    mock_disks.insert.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "Required compute.disks.create permission"}}'
    )

    with pytest.raises(HttpError):
        compute_disk_insert(
            mocker.Mock(spec=Credentials), {"project_id": "p1", "zone": "us-central1-a", "resource_name": "disk-1"}
        )


def test_compute_disk_delete_success(mocker):
    """
    Given: An existing persistent disk.
    When: compute_disk_delete is called.
    Then: The delete API is called with the disk identifiers and the operation is
          returned under GCP.Compute.Operations.
    """
    from GCP import compute_disk_delete

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.delete.return_value.execute.return_value = {"id": "op-2", "operationType": "delete", "status": "RUNNING"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disk_delete(mock_creds, {"project_id": "p1", "zone": "us-central1-a", "resource_name": "disk-1"})

    assert mock_disks.delete.call_args[1] == {"project": "p1", "zone": "us-central1-a", "disk": "disk-1"}
    assert res.outputs_prefix == "GCP.Compute.Operations"
    assert res.outputs["operationType"] == "delete"


def test_compute_disk_delete_propagates_error(mocker):
    """
    Given: The disks delete API failing with a 403 permission error.
    When: compute_disk_delete is called.
    Then: The HttpError propagates to main() for structured permission reporting.
    """
    from GCP import compute_disk_delete
    from googleapiclient.errors import HttpError

    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    resp = mocker.MagicMock()
    resp.status = 403
    mock_disks.delete.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "Required compute.disks.delete permission"}}'
    )

    with pytest.raises(HttpError):
        compute_disk_delete(
            mocker.Mock(spec=Credentials), {"project_id": "p1", "zone": "us-central1-a", "resource_name": "disk-1"}
        )


def test_compute_disk_resize_sends_numeric_size(mocker):
    """
    Given: A new disk size provided as a string argument.
    When: compute_disk_resize is called.
    Then: The request body carries the size as an integer and the operation is returned.
    """
    from GCP import compute_disk_resize

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.resize.return_value.execute.return_value = {"id": "op-3", "operationType": "resize"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disk_resize(
        mock_creds, {"project_id": "p1", "zone": "us-central1-a", "resource_name": "disk-1", "size_gb": "100"}
    )

    called_kwargs = mock_disks.resize.call_args[1]
    assert called_kwargs["disk"] == "disk-1"
    assert called_kwargs["body"] == {"sizeGb": 100}
    assert res.outputs_prefix == "GCP.Compute.Operations"


def test_compute_disk_resize_propagates_error(mocker):
    """
    Given: The disks resize API rejecting a size smaller than the current one.
    When: compute_disk_resize is called.
    Then: The HttpError propagates to main() instead of being swallowed.
    """
    from GCP import compute_disk_resize
    from googleapiclient.errors import HttpError

    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    resp = mocker.MagicMock()
    resp.status = 400
    mock_disks.resize.return_value.execute.side_effect = HttpError(resp, b'{"error": {"message": "Invalid resize request"}}')

    with pytest.raises(HttpError):
        compute_disk_resize(
            mocker.Mock(spec=Credentials),
            {"project_id": "p1", "zone": "us-central1-a", "resource_name": "disk-1", "size_gb": "1"},
        )


def test_compute_disk_labels_set_with_fingerprint(mocker):
    """
    Given: Labels and a label fingerprint for a disk.
    When: compute_disk_labels_set is called.
    Then: The parsed labels and the fingerprint are sent in the request body under
          the resource keyword expected by the setLabels API.
    """
    from GCP import compute_disk_labels_set

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.setLabels.return_value.execute.return_value = {"id": "op-4", "operationType": "setLabels"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {
        "project_id": "p1",
        "zone": "us-central1-a",
        "resource_name": "disk-1",
        "labels": "key=env,value=prod;key=team,value=cloud",
        "label_fingerprint": "fp-123",
    }
    res = compute_disk_labels_set(mock_creds, args)

    called_kwargs = mock_disks.setLabels.call_args[1]
    assert called_kwargs["resource"] == "disk-1"
    assert called_kwargs["body"] == {"labels": {"env": "prod", "team": "cloud"}, "labelFingerprint": "fp-123"}
    assert res.outputs_prefix == "GCP.Compute.Operations"


def test_compute_disk_labels_set_without_fingerprint(mocker):
    """
    Given: Labels without a label fingerprint.
    When: compute_disk_labels_set is called.
    Then: The labelFingerprint key is pruned from the request body.
    """
    from GCP import compute_disk_labels_set

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.setLabels.return_value.execute.return_value = {"id": "op-4"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    compute_disk_labels_set(
        mock_creds,
        {"project_id": "p1", "zone": "us-central1-a", "resource_name": "disk-1", "labels": "key=env,value=prod"},
    )

    body = mock_disks.setLabels.call_args[1]["body"]
    assert body == {"labels": {"env": "prod"}}


def test_compute_disk_labels_set_propagates_error(mocker):
    """
    Given: The disks setLabels API failing with a 412 fingerprint conflict.
    When: compute_disk_labels_set is called.
    Then: The HttpError propagates to main() instead of being swallowed.
    """
    from GCP import compute_disk_labels_set
    from googleapiclient.errors import HttpError

    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    resp = mocker.MagicMock()
    resp.status = 412
    mock_disks.setLabels.return_value.execute.side_effect = HttpError(resp, b'{"error": {"message": "conditionNotMet"}}')

    with pytest.raises(HttpError):
        compute_disk_labels_set(
            mocker.Mock(spec=Credentials),
            {"project_id": "p1", "zone": "us-central1-a", "resource_name": "disk-1", "labels": "key=env,value=prod"},
        )


def test_compute_disk_snapshot_create_builds_body(mocker):
    """
    Given: A snapshot request with a mixed-case name, description and labels.
    When: compute_disk_snapshot_create is called.
    Then: The snapshot name is lowercased, the labels are parsed, the empty
          encryption key objects are pruned, and the operation is returned.
    """
    from GCP import compute_disk_snapshot_create

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.createSnapshot.return_value.execute.return_value = {"id": "op-5", "operationType": "createSnapshot"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {
        "project_id": "p1",
        "zone": "us-central1-a",
        "resource_name": "disk-1",
        "snapshot_name": "My-Snap",
        "description": "nightly backup",
        "labels": "key=env,value=prod",
    }
    res = compute_disk_snapshot_create(mock_creds, args)

    called_kwargs = mock_disks.createSnapshot.call_args[1]
    assert called_kwargs["disk"] == "disk-1"
    assert called_kwargs["body"]["name"] == "my-snap"
    assert called_kwargs["body"]["description"] == "nightly backup"
    assert called_kwargs["body"]["labels"] == {"env": "prod"}
    assert "snapshotEncryptionKey" not in called_kwargs["body"]
    assert res.outputs_prefix == "GCP.Compute.Operations"


def test_compute_disk_snapshot_create_with_encryption_keys(mocker):
    """
    Given: A snapshot request supplying snapshot and source disk encryption keys.
    When: compute_disk_snapshot_create is called.
    Then: Both nested encryption key objects are built with only the supplied sub-fields.
    """
    from GCP import compute_disk_snapshot_create

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mock_disks.createSnapshot.return_value.execute.return_value = {"id": "op-5"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    args = {
        "project_id": "p1",
        "zone": "us-central1-a",
        "resource_name": "disk-1",
        "snapshot_name": "snap-1",
        "snapshot_encryption_key_raw_key": "raw-snap",
        "source_disk_encryption_key_kms_key_name": "kms-disk",
    }
    compute_disk_snapshot_create(mock_creds, args)

    body = mock_disks.createSnapshot.call_args[1]["body"]
    assert body["snapshotEncryptionKey"] == {"rawKey": "raw-snap"}
    assert body["sourceDiskEncryptionKey"] == {"kmsKeyName": "kms-disk"}


def test_compute_disk_snapshot_create_propagates_error(mocker):
    """
    Given: The disks createSnapshot API failing with a 403 permission error.
    When: compute_disk_snapshot_create is called.
    Then: The HttpError propagates to main() for structured permission reporting.
    """
    from GCP import compute_disk_snapshot_create
    from googleapiclient.errors import HttpError

    mock_compute = mocker.Mock()
    mock_disks = mocker.Mock()
    mock_compute.disks.return_value = mock_disks
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    resp = mocker.MagicMock()
    resp.status = 403
    mock_disks.createSnapshot.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "Required compute.disks.createSnapshot permission"}}'
    )

    with pytest.raises(HttpError):
        compute_disk_snapshot_create(
            mocker.Mock(spec=Credentials),
            {"project_id": "p1", "zone": "us-central1-a", "resource_name": "disk-1", "snapshot_name": "snap-1"},
        )


def test_compute_disk_types_list_with_pagination(mocker):
    """
    Given: Pagination arguments for a specific zone.
    When: compute_disk_types_list is called.
    Then: The disk types are returned and the next token is emitted under
          GCP.Compute(true).DiskTypesNextToken.
    """
    from GCP import compute_disk_types_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disk_types = mocker.Mock()
    mock_compute.diskTypes.return_value = mock_disk_types
    mock_disk_types.list.return_value.execute.return_value = {
        "items": [{"name": "pd-standard", "id": "1", "validDiskSize": "10GB-64TB"}],
        "nextPageToken": "t1",
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disk_types_list(mock_creds, {"project_id": "p1", "zone": "us-central1-a", "limit": "5", "next_token": "t0"})

    called_kwargs = mock_disk_types.list.call_args[1]
    assert called_kwargs["zone"] == "us-central1-a"
    assert called_kwargs["maxResults"] == 5
    assert called_kwargs["pageToken"] == "t0"
    assert res.outputs["GCP.Compute(true)"]["DiskTypesNextToken"] == "t1"


def test_compute_disk_types_list_no_results(mocker):
    """
    Given: A zone with no disk types.
    When: compute_disk_types_list is called.
    Then: An empty disk type list is returned and the next token key is still emitted as None.
    """
    from GCP import compute_disk_types_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disk_types = mocker.Mock()
    mock_compute.diskTypes.return_value = mock_disk_types
    mock_disk_types.list.return_value.execute.return_value = {}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disk_types_list(mock_creds, {"project_id": "p1", "zone": "us-central1-a"})

    assert res.outputs["GCP.Compute.DiskTypes(val.id && val.id == obj.id)"] == []
    assert res.outputs["GCP.Compute(true)"]["DiskTypesNextToken"] is None
    assert "DiskTypesWarning" not in res.outputs["GCP.Compute(true)"]


def test_compute_disk_types_list_with_warning(mocker):
    """
    Given: A zonal disk types response carrying a warning.
    When: compute_disk_types_list is called.
    Then: The warning is surfaced under its own DiskTypesWarning key.
    """
    from GCP import compute_disk_types_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disk_types = mocker.Mock()
    mock_compute.diskTypes.return_value = mock_disk_types
    mock_disk_types.list.return_value.execute.return_value = {
        "items": [],
        "warning": {"code": "NO_RESULTS_ON_PAGE", "message": "There are no results for scope in this page."},
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disk_types_list(mock_creds, {"project_id": "p1", "zone": "us-central1-a"})

    assert res.outputs["GCP.Compute(true)"]["DiskTypesWarning"]["code"] == "NO_RESULTS_ON_PAGE"


def test_compute_disk_types_list_invalid_limit(mocker):
    """
    Given: A limit argument below the allowed minimum.
    When: compute_disk_types_list is called.
    Then: A DemistoException is raised by validate_limit before any API call.
    """
    from GCP import compute_disk_types_list
    from CommonServerPython import DemistoException

    mock_compute = mocker.Mock()
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 500"):
        compute_disk_types_list(mocker.Mock(spec=Credentials), {"project_id": "p1", "zone": "us-central1-a", "limit": "-1"})

    mock_compute.diskTypes.assert_not_called()


def test_compute_disk_types_aggregated_list_flattens_scoped_lists(mocker):
    """
    Given: An aggregated response containing disk types in some scopes and a warning-only scope.
    When: compute_disk_types_aggregated_list is called.
    Then: Disk types from all scopes are flattened and the warning-only scope contributes nothing.
          The token uses its own AggregatedDiskTypesNextToken key.
    """
    from GCP import compute_disk_types_aggregated_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disk_types = mocker.Mock()
    mock_compute.diskTypes.return_value = mock_disk_types
    mock_disk_types.aggregatedList.return_value.execute.return_value = {
        "items": {
            "zones/us-central1-a": {"diskTypes": [{"name": "pd-standard", "id": "1"}]},
            "zones/us-east1-b": {"diskTypes": [{"name": "pd-ssd", "id": "2"}]},
            "zones/europe-west1-b": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
        }
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disk_types_aggregated_list(mock_creds, {"project_id": "p1"})

    disk_types = res.outputs["GCP.Compute.DiskTypes(val.id && val.id == obj.id)"]
    assert [disk_type["name"] for disk_type in disk_types] == ["pd-standard", "pd-ssd"]


def test_compute_disk_types_aggregated_list_no_results(mocker):
    """
    Given: An aggregated response with no items.
    When: compute_disk_types_aggregated_list is called.
    Then: An empty disk type list is returned and the next token key is still emitted as None.
    """
    from GCP import compute_disk_types_aggregated_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disk_types = mocker.Mock()
    mock_compute.diskTypes.return_value = mock_disk_types
    mock_disk_types.aggregatedList.return_value.execute.return_value = {"items": {}}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disk_types_aggregated_list(mock_creds, {"project_id": "p1"})

    assert res.outputs["GCP.Compute.DiskTypes(val.id && val.id == obj.id)"] == []
    assert res.outputs["GCP.Compute(true)"]["AggregatedDiskTypesNextToken"] is None
    assert "AggregatedDiskTypesWarning" not in res.outputs["GCP.Compute(true)"]


def test_compute_disk_types_aggregated_list_with_warning(mocker):
    """
    Given: An aggregated response carrying a top-level warning.
    When: compute_disk_types_aggregated_list is called.
    Then: The warning is surfaced under its own AggregatedDiskTypesWarning key.
    """
    from GCP import compute_disk_types_aggregated_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disk_types = mocker.Mock()
    mock_compute.diskTypes.return_value = mock_disk_types
    mock_disk_types.aggregatedList.return_value.execute.return_value = {
        "items": {},
        "warning": {"code": "NO_RESULTS_ON_PAGE", "message": "There are no results for scope in this page."},
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_disk_types_aggregated_list(mock_creds, {"project_id": "p1"})

    assert res.outputs["GCP.Compute(true)"]["AggregatedDiskTypesWarning"]["code"] == "NO_RESULTS_ON_PAGE"


def test_compute_disk_type_get(mocker):
    """
    Given: A disk type name that exists.
    When: compute_disk_type_get is called.
    Then: The disk type details are returned under the GCP.Compute.DiskTypes prefix.
    """
    from GCP import compute_disk_type_get

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_disk_types = mocker.Mock()
    mock_compute.diskTypes.return_value = mock_disk_types
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    mock_disk_types.get.return_value.execute.return_value = {"name": "pd-ssd", "id": "1", "validDiskSize": "10GB-64TB"}
    res = compute_disk_type_get(mock_creds, {"project_id": "p1", "zone": "us-central1-a", "resource_name": "pd-ssd"})

    assert res.outputs_prefix == "GCP.Compute.DiskTypes"
    assert mock_disk_types.get.call_args[1] == {"project": "p1", "zone": "us-central1-a", "diskType": "pd-ssd"}


def test_compute_disk_type_get_propagates_error(mocker):
    """
    Given: The diskTypes get API failing with a 404 not found error.
    When: compute_disk_type_get is called.
    Then: The HttpError propagates so main() can surface it to the user.
    """
    from GCP import compute_disk_type_get
    from googleapiclient.errors import HttpError

    mock_compute = mocker.Mock()
    mock_disk_types = mocker.Mock()
    mock_compute.diskTypes.return_value = mock_disk_types
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    resp = mocker.MagicMock()
    resp.status = 404
    mock_disk_types.get.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "The resource pd-bogus was not found"}}'
    )

    with pytest.raises(HttpError):
        compute_disk_type_get(
            mocker.Mock(spec=Credentials), {"project_id": "p1", "zone": "us-central1-a", "resource_name": "pd-ssd"}
        )


# ---------------------------------------------------------------------------
# YML <-> PY wiring assertion tests
#
# These tests read the integration's .yml and .py from disk and assert that
# every command, its arguments, and its output prefixes declared in the YML are
# actually wired up in the Python code. This proves the command, its args, and
# its outputs are implemented as declared.
#
# The comparison is PER-COMMAND: each YML command is resolved to its handler
# function via the module-level COMMANDS_MAPPING, and only that handler function's body
# is inspected for `args.get("...")` reads and `outputs_prefix="..."` literals.
#
# Matching is STRICT and verbatim: an argument declared in the YML must appear
# in the handler exactly as `args.get("<name>")` (same casing, snake_case vs
# camelCase, etc.). Any naming difference fails the test.
#
# The .py is inspected via the AST (parsed ONCE into _PY_TREE), never via regex
# over raw text. This matters for correctness, not just for style:
#   * Comments are invisible to the AST by construction, so the commented-out
#     "currently unsupported" handlers in GCP.py cannot leak their args or their
#     output prefixes into a neighbouring live handler.
#   * Function boundaries are exact, so a `def ` inside a docstring or a string
#     literal cannot split a body in the wrong place.
#   * Non-obvious read/write forms (`args["x"]` subscripts, `outputs_prefix`
#     declared as a function parameter default) are matched structurally.
# The single deliberate exception is
# test_command_map_parser_ignores_commented_out_entries, which MUST stay on
# regex precisely because it asserts something about comments.
#
# Quick-action commands (names ending in "-quick-action") and the built-in
# "test-module" command are intentionally excluded.
# ---------------------------------------------------------------------------


def _is_included_command(command_name: str) -> bool:
    """Return True if the command should be checked (not test-module / quick-action)."""
    return command_name != "test-module" and not command_name.endswith(QUICK_ACTION_SUFFIX)


def _build_yml_spec() -> dict:
    """Extract the command specifications from the parsed integration YML.

    Returns:
        dict mapping command_name -> {"args": [arg_names], "outputs": [contextPaths]}
        for every non-quick-action, non-test-module command.
    """
    spec: dict = {}
    for command in _YML.get("script", {}).get("commands", []):
        name = command.get("name", "")
        if not _is_included_command(name):
            continue
        arg_names = [arg["name"] for arg in (command.get("arguments") or []) if arg.get("name")]
        context_paths = [out["contextPath"] for out in (command.get("outputs") or []) if out.get("contextPath")]
        spec[name] = {"args": arg_names, "outputs": context_paths}
    return spec


# Command specifications derived once from the integration YML.
_YML_SPEC = _build_yml_spec()


def _parse_command_map(tree: ast.Module) -> dict:
    """Parse the module-level ``COMMANDS_MAPPING`` dict, mapping command name -> handler name.

    The source is read via the AST rather than a regex, so commented-out entries
    (such as the "currently unsupported" block at the end of the dict) are excluded
    by construction, and only the real top-level ``COMMANDS_MAPPING`` literal is
    considered - a stray ``"gcp-x": handler,`` pair elsewhere in the file is ignored.

    Skips test-module, quick-action entries and handlers that are not plain named
    functions, which we cannot introspect.

    Returns:
        dict mapping command_name -> handler_function_name.
    """
    mapping: dict = {}
    for node in tree.body:
        # COMMANDS_MAPPING is an annotated assignment:
        #   COMMANDS_MAPPING: dict[str, Callable] = {...}
        if isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        else:
            continue
        if not (isinstance(target, ast.Name) and target.id == "COMMANDS_MAPPING"):
            continue
        if not isinstance(value, ast.Dict):
            continue
        for key, handler in zip(value.keys, value.values):
            if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
                continue
            # Only plain named functions can be resolved to a body; this skips lambdas.
            if not isinstance(handler, ast.Name):
                continue
            if not _is_included_command(key.value):
                continue
            mapping[key.value] = handler.id

    # Guard against silent drift: if COMMANDS_MAPPING is renamed, moved or built
    # dynamically, an empty mapping would make every consumer test pass vacuously.
    assert mapping, "Parsed an empty COMMANDS_MAPPING from GCP.py - the parser is out of sync with the source"
    return mapping


def _top_level_functions(tree: ast.Module) -> dict:
    """Map every top-level function name in the .py to its AST node.

    Using the AST (instead of splitting the raw text on ``^def``) means a
    handler's body ends exactly where the function ends. A commented-out
    function that follows it is not absorbed into it, and a ``def`` appearing
    inside a docstring or string literal cannot start a bogus body.

    Returns:
        dict mapping function_name -> the ast.FunctionDef / ast.AsyncFunctionDef node.
    """
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)}

    # Guard against silent drift: an empty mapping would make every consumer
    # test pass vacuously.
    assert functions, "Found no top-level functions in GCP.py - the parser is out of sync with the source"
    return functions


def _read_register_decorator_command(decorator: ast.expr) -> str | None:
    """Return the command name of a ``@GCPIntegration.register("<command>")`` decorator, or None.

    The command name may be passed positionally or as ``command_name=``; a non-literal name
    cannot be resolved statically and returns None.
    """
    if not (
        isinstance(decorator, ast.Call)
        and isinstance(decorator.func, ast.Attribute)
        and decorator.func.attr == "register"
        and isinstance(decorator.func.value, ast.Name)
        and decorator.func.value.id == "GCPIntegration"
    ):
        return None
    command_node = decorator.args[0] if decorator.args else None
    for keyword in decorator.keywords:
        if keyword.arg == "command_name":
            command_node = keyword.value
    return _string_constant(command_node) if command_node is not None else None


def _parse_registered_commands(tree: ast.Module) -> dict:
    """Map every command registered with ``@GCPIntegration.register`` on a top-level function to its handler name.

    Returns:
        dict mapping command_name -> handler_function_name, excluding test-module and quick-action commands.
    """
    registered: dict = {}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for decorator in node.decorator_list:
            command_name = _read_register_decorator_command(decorator)
            if command_name and _is_included_command(command_name):
                registered[command_name] = node.name
    return registered


def _string_constant(node: ast.AST) -> str | None:
    """Return the value of a string-literal AST node, or None if it is not one."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _extract_args_get(function_node: ast.AST) -> set:
    """Extract every argument name read from ``args`` within the given function node.

    Recognizes both supported read forms:
      1. ``args.get("<name>")`` (with or without a default).
      2. ``args["<name>"]`` subscript access.

    Arguments read with a non-literal key (e.g. ``args.get(some_variable)``)
    cannot be resolved statically and are deliberately ignored.
    """
    names: set = set()
    for node in ast.walk(function_node):
        # Form 1: args.get("<name>") / args.get("<name>", default)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "args"
            and node.args
            and (name := _string_constant(node.args[0])) is not None
        ):
            names.add(name)
        # Form 2: args["<name>"]
        elif (
            isinstance(node, ast.Subscript)
            and isinstance(node.value, ast.Name)
            and node.value.id == "args"
            and (name := _string_constant(node.slice)) is not None
        ):
            names.add(name)
    return names


def _extract_param_default_prefixes(function_node: ast.AST) -> set:
    """Extract an ``outputs_prefix`` declared as a parameter default of the function.

    Covers the ``def handler(..., outputs_prefix: str = "GCP.Some.Path")`` form,
    where the prefix is the function's own default rather than a value written
    inside its body.
    """
    if not isinstance(function_node, ast.FunctionDef | ast.AsyncFunctionDef):
        return set()

    spec = function_node.args
    # Positional defaults bind to the LAST N positional parameters.
    positional = [*spec.posonlyargs, *spec.args]
    defaults = list(spec.defaults)
    pairs = list(zip(positional[len(positional) - len(defaults) :], defaults))
    pairs += list(zip(spec.kwonlyargs, spec.kw_defaults))

    return {value for parameter, default in pairs if parameter.arg == "outputs_prefix" and (value := _string_constant(default))}


def _extract_output_prefixes(function_node: ast.AST, function_nodes: dict | None = None, _seen: set | None = None) -> set:
    """Extract all output context prefixes declared within the given function node.

    Recognizes the supported CommandResults wiring patterns:
      1. ``outputs_prefix="GCP.Some.Path"`` keyword arguments, variable
         assignments (``outputs_prefix = "GCP.Some.Path"`` or the singular
         ``output_prefix = "GCP.Some.Path"``), and function parameter defaults
         (``outputs_prefix: str = "GCP.Some.Path"``). The assigned value may be a
         plain string literal or a command-branched conditional expression, e.g.
         ``outputs_prefix = "GCP.Some.Path" if command_name == "..." else other``;
         every ``GCP.``-prefixed literal in either branch is collected.
      2. Context paths used directly as ``outputs`` dict keys, e.g.
         ``"GCP.Some.Path(val.id && val.id == obj.id)": data``. The DT
         transformer suffix in parentheses is stripped.
      3. Delegation: when the function calls another top-level function in the
         module (e.g. a thin ``kms_key_version_enable`` handler that returns
         ``_kms_set_key_version_state(...)``), the prefixes declared in that
         callee are resolved too. ``function_nodes`` maps function name -> node;
         when provided, one or more levels of delegation are followed (recursion
         is guarded by ``_seen`` against cycles).

    A prefix forwarded from a variable (``outputs_prefix=outputs_prefix``)
    resolves through pattern 1's parameter-default branch when the function
    declares its own default; it is otherwise not resolvable statically and is
    ignored.
    """
    return _collect_output_prefixes(function_node, seen=set())


def _collect_output_prefixes(function_node: ast.AST, seen: set) -> set:
    """Recursively collect output prefixes from a function and any local helper it delegates to.

    Handlers may build their CommandResults through a shared local helper (e.g.
    ``_container_operation_result(response, title)``) that owns the
    ``outputs_prefix=...`` literal. To keep the wiring check accurate, when a
    function calls another top-level function defined in the same module, that
    callee's prefixes are folded in as well. ``seen`` guards against recursion
    cycles.
    """
    # Pattern 1c: the prefix declared as this function's own parameter default.
    prefixes: set = _extract_param_default_prefixes(function_node)

    for node in ast.walk(function_node):
        # Pattern 1a: outputs_prefix="GCP.Some.Path" passed as a keyword argument.
        # NOTE: the literal is used verbatim (no .strip()) so that a leading or
        # trailing whitespace typo in the source (e.g. " GCP.Compute.Operations")
        # is surfaced as a real wiring defect instead of being silently masked.
        if isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg == "outputs_prefix" and (value := _string_constant(keyword.value)):
                    prefixes.add(value)
            # Pattern 3 (delegation): fold in the prefixes of a called local helper function.
            if isinstance(node.func, ast.Name):
                callee_name = node.func.id
                if callee_name not in seen and (callee_node := _FUNCTION_NODES.get(callee_name)) is not None:
                    seen.add(callee_name)
                    prefixes |= _collect_output_prefixes(callee_node, seen)
        # Pattern 1b: outputs_prefix = "..." / output_prefix = "..." /
        # outputs_prefix: str = "...". The right-hand side may be a plain string
        # literal OR a command-branched conditional such as
        # ``"GCP.X" if command_name == "..." else "GCP.Y"`` (an ast.IfExp); in
        # that case every ``GCP.``-prefixed literal in either branch is collected.
        elif isinstance(node, ast.Assign | ast.AnnAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            is_prefix_target = any(
                isinstance(target, ast.Name) and target.id in ("outputs_prefix", "output_prefix") for target in targets
            )
            if is_prefix_target and node.value is not None:
                if value := _string_constant(node.value):
                    prefixes.add(value)
                else:
                    # Non-literal RHS (e.g. a conditional expression): collect any
                    # GCP.* string literals nested within it.
                    for sub_node in ast.walk(node.value):
                        if (sub_value := _string_constant(sub_node)) and sub_value.startswith("GCP."):
                            prefixes.add(sub_value)
        # Pattern 2: context paths used as outputs dict keys.
        elif isinstance(node, ast.Dict):
            for key in node.keys:
                # key is None for a ``**expansion`` entry, which has no literal path.
                if (value := _string_constant(key)) and value.startswith("GCP."):
                    # Strip only the trailing DT transformer such as
                    # "(val.id && val.id == obj.id)" or "(true)" so only the bare
                    # context path remains.
                    prefixes.add(re.sub(r"\(.*\)$", "", value))
    return prefixes


# Derived once from the single parse of GCP.py and reused by every check below.
# Commands are wired either in COMMANDS_MAPPING or with @GCPIntegration.register.
_COMMAND_MAP = _parse_command_map(_PY_TREE) | _parse_registered_commands(_PY_TREE)
_FUNCTION_NODES = _top_level_functions(_PY_TREE)


def test_parse_registered_commands_reads_register_decorators():
    """
    Given: A source with a positional and a keyword @GCPIntegration.register, and an unrelated decorated function.
    When: Parsing it with _parse_registered_commands.
    Then: Only the two registered commands are returned, mapped to their handler names.
    """
    source = (
        "@GCPIntegration.register('gcp-sample-list')\n"
        "def sample_list(client, args):\n"
        "    return None\n"
        "@GCPIntegration.register(command_name='gcp-sample-get', polling=True)\n"
        "def sample_get(args, client):\n"
        "    return None\n"
        "@other.register('gcp-not-registered')\n"
        "def not_registered(client, args):\n"
        "    return None\n"
    )

    assert _parse_registered_commands(ast.parse(source)) == {"gcp-sample-list": "sample_list", "gcp-sample-get": "sample_get"}


def test_command_map_parser_ignores_commented_out_entries():
    """
    Given: A command_map in GCP.py containing a commented-out block of currently
           unsupported commands.
    When: Parsing the command_map with _parse_command_map.
    Then: No commented-out entry is reported as wired, so a command that is enabled
          in the YML but left commented in the .py is still caught as missing.
    """
    # This is the one check that MUST scan the raw text rather than the AST: the
    # AST cannot see comments at all, so only a text scan can enumerate the
    # commented-out entries we expect to be absent from the parsed map.
    commented_out = set(re.findall(r'^\s*#\s*"([a-z0-9][a-z0-9\-]*)"\s*:', _PY_SOURCE, flags=re.MULTILINE))
    leaked = sorted(commented_out & _COMMAND_MAP.keys())

    assert not leaked, f"The following commands are commented out in GCP.py but were parsed as wired in the command_map: {leaked}"


def test_command_map_handlers_resolve_to_real_functions():
    """
    Given: The handler names referenced by the command_map in GCP.py.
    When: Resolving each of them against the top-level functions in the same file.
    Then: Every handler must resolve to a real function node, so that a renamed or
          deleted handler cannot make the arg/output checks pass vacuously against
          an empty body.
    """
    unresolved = sorted({handler for handler in _COMMAND_MAP.values() if handler not in _FUNCTION_NODES})

    assert not unresolved, (
        "The following handlers are referenced by the command_map in GCP.py but do "
        f"not resolve to a top-level function in that file: {unresolved}"
    )


def test_yml_commands_are_wired_in_py():
    """
    Given: The integration YML declaring command names.
    When: Comparing against the COMMANDS_MAPPING entries and @GCPIntegration.register commands in the .py.
    Then: Every non-quick-action YML command must be wired in the .py.
    """
    missing = sorted(name for name in _YML_SPEC if name not in _COMMAND_MAP)
    assert (
        not missing
    ), f"The following commands are declared in GCP.yml but are NOT wired in the command_map in GCP.py: {missing}"


def test_yml_args_match_py_handler_verbatim():
    """
    Given: The arguments declared per command in the integration YML.
    When: Comparing (verbatim) against the args.get("...") reads in that command's
          resolved handler function in the .py.
    Then: Each YML argument name must appear exactly as-is in the handler.
          Any naming difference (snake_case vs camelCase, casing) fails.
    """
    mismatches: list = []
    for command_name in sorted(_YML_SPEC):
        handler = _COMMAND_MAP.get(command_name)
        if handler is None:
            # Missing wiring is reported by test_yml_commands_are_wired_in_py.
            continue
        handler_node = _FUNCTION_NODES.get(handler)
        if handler_node is None:
            # An unresolvable handler is reported by
            # test_command_map_handlers_resolve_to_real_functions.
            continue
        handler_args = _extract_args_get(handler_node)
        for arg_name in _YML_SPEC[command_name]["args"]:
            if arg_name in PLATFORM_STANDARD_ARGS:
                # Resolved centrally via credentials, not per-handler args.get(...).
                continue
            if arg_name in POLLING_STANDARD_ARGS:
                # Consumed by the @polling_function decorator, not per-handler args.get(...).
                continue
            if arg_name not in handler_args:
                mismatches.append(f'{command_name} (handler {handler}) -> args.get("{arg_name}")')

    assert not mismatches, (
        "The following YML arguments are NOT read verbatim via args.get(...) in their "
        "command's handler in GCP.py (a naming difference such as snake_case vs "
        "camelCase means the YML and PY are out of sync):\n" + "\n".join(mismatches)
    )


def test_yml_output_prefixes_match_py_handler():
    """
    Given: The output contextPaths declared per command in the integration YML.
    When: Comparing against the outputs_prefix="..." literals in that command's
          resolved handler function in the .py.
    Then: Every YML output contextPath must be covered by an outputs_prefix declared
          in the handler (the outputs_prefix must be a leading segment of the contextPath).
    """

    def _is_covered(context_path: str, prefixes: set) -> bool:
        return any(context_path == prefix or context_path.startswith(prefix + ".") for prefix in prefixes)

    uncovered: list = []
    for command_name in sorted(_YML_SPEC):
        handler = _COMMAND_MAP.get(command_name)
        if handler is None:
            continue
        handler_node = _FUNCTION_NODES.get(handler)
        if handler_node is None:
            continue
        handler_prefixes = _extract_output_prefixes(handler_node, _FUNCTION_NODES)
        for context_path in _YML_SPEC[command_name]["outputs"]:
            if _is_covered(context_path, PLATFORM_STANDARD_OUTPUT_PREFIXES):
                # Built by the platform (War Room file entry), not by a handler prefix.
                continue
            if not _is_covered(context_path, handler_prefixes):
                uncovered.append(f"{command_name} (handler {handler}) -> {context_path}")

    assert not uncovered, (
        "The following YML output contextPaths are NOT covered by any output prefix "
        "(outputs_prefix=... or an outputs dict key) in their command's handler in "
        "GCP.py:\n" + "\n".join(uncovered)
    )


# ---------------------------------------------------------------------------
# Regression tests for the AST extractors used by the checks above.
#
# These run against small synthetic sources rather than GCP.py, so they pin the
# extractors' behaviour independently of the integration's current contents.
# They exist because the extractors are the trust anchor of the checks above: a
# silently over-permissive extractor would make those checks pass vacuously.
# ---------------------------------------------------------------------------


def test_extractors_ignore_commented_out_code():
    """
    Given: A function whose body is followed by a fully commented-out function that
           reads its own args and declares its own outputs_prefix.
    When: Extracting the args and output prefixes of the live function.
    Then: Nothing from the commented-out block is attributed to the live function.
          A text-based parser would glue the dead body onto the live one and let a
          handler satisfy a YML contract it does not actually implement.
    """
    source = (
        "def live_handler(creds, args):\n"
        '    name = args.get("live_arg")\n'
        '    return CommandResults(outputs_prefix="GCP.Live.Path", outputs=name)\n'
        "\n"
        "\n"
        "# def dead_handler(creds, args):\n"
        '#     name = args.get("dead_arg")\n'
        '#     return CommandResults(outputs_prefix="GCP.Dead.Path", outputs=name)\n'
    )
    live_handler = _top_level_functions(ast.parse(source))["live_handler"]

    assert _extract_args_get(live_handler) == {"live_arg"}
    assert _extract_output_prefixes(live_handler) == {"GCP.Live.Path"}


def test_extract_args_get_reads_subscript_access():
    """
    Given: A handler that reads one argument via args.get(...), another via the
           args["..."] subscript form, and a third via a non-literal key.
    When: Extracting its argument names.
    Then: Both literal forms are reported and the dynamic key is ignored, so a YML
          argument implemented only as args["name"] is not falsely reported missing.
    """
    source = (
        "def handler(creds, args):\n"
        '    a = args.get("via_get")\n'
        '    b = args["via_subscript"]\n'
        "    c = args.get(dynamic_key)\n"
        "    return a, b, c\n"
    )
    handler = _top_level_functions(ast.parse(source))["handler"]

    assert _extract_args_get(handler) == {"via_get", "via_subscript"}


def test_extract_output_prefixes_covers_all_declaration_forms():
    """
    Given: Handlers declaring an output prefix as a parameter default, as a local
           assignment, as a command-branched conditional assignment (both to
           ``outputs_prefix`` and to the singular ``output_prefix``), and as
           outputs dict keys.
    When: Extracting their output prefixes.
    Then: Every form is recognized, both branches of a conditional are collected,
          the DT transformer suffix is stripped from dict keys, and a non-GCP dict
          key is not treated as a context path.
    """
    source = (
        'def param_default(creds, args, outputs_prefix: str = "GCP.Storage.BucketPolicy"):\n'
        "    return CommandResults(outputs_prefix=outputs_prefix)\n"
        "\n"
        "\n"
        "def local_assignment(creds, args):\n"
        '    outputs_prefix = "GCP.Assigned.Path"\n'
        "    return CommandResults(outputs_prefix=outputs_prefix)\n"
        "\n"
        "\n"
        "def conditional_outputs_prefix(creds, args, outputs_prefix='GCP.Storage.BucketPolicies'):\n"
        "    command_name = demisto.command()\n"
        '    outputs_prefix = "GCP.Storage.BucketPolicy"'
        ' if command_name == "gcp-storage-bucket-policy-list" else outputs_prefix\n'
        "    return CommandResults(outputs_prefix=outputs_prefix)\n"
        "\n"
        "\n"
        "def conditional_output_prefix_singular(creds, args):\n"
        "    command_name = demisto.command()\n"
        "    output_prefix = (\n"
        '        "GCP.Storage.BucketObjectPolicy"\n'
        '        if command_name == "gcp-storage-bucket-object-policy-list"\n'
        '        else "GCP.Storage.BucketObjectPolicies"\n'
        "    )\n"
        "    return CommandResults(outputs_prefix=output_prefix)\n"
        "\n"
        "\n"
        "def dict_keys(creds, args):\n"
        "    outputs = {\n"
        '        "GCP.Compute.Firewall(val.name && val.name == obj.name)": [],\n'
        '        "GCP.Compute(true)": {"FirewallNextToken": None},\n'
        '        "NotGCP.Other": [],\n'
        "    }\n"
        "    return CommandResults(outputs=outputs)\n"
    )
    functions = _top_level_functions(ast.parse(source))

    # The parameter default is resolved, so forwarding it as outputs_prefix=outputs_prefix
    # does not leave the handler with no prefix at all.
    assert _extract_output_prefixes(functions["param_default"]) == {"GCP.Storage.BucketPolicy"}
    assert _extract_output_prefixes(functions["local_assignment"]) == {"GCP.Assigned.Path"}
    # A command-branched conditional contributes the singular literal plus the
    # plural parameter default it falls back to.
    assert _extract_output_prefixes(functions["conditional_outputs_prefix"]) == {
        "GCP.Storage.BucketPolicy",
        "GCP.Storage.BucketPolicies",
    }
    # The singular ``output_prefix`` target with a two-branch conditional yields both literals.
    assert _extract_output_prefixes(functions["conditional_output_prefix_singular"]) == {
        "GCP.Storage.BucketObjectPolicy",
        "GCP.Storage.BucketObjectPolicies",
    }
    assert _extract_output_prefixes(functions["dict_keys"]) == {"GCP.Compute.Firewall", "GCP.Compute"}


def test_extract_output_prefixes_does_not_strip_whitespace_typos():
    """
    Given: A handler whose outputs_prefix literal has a leading space typo.
    When: Extracting its output prefixes.
    Then: The value is reported verbatim, so the typo surfaces as a real wiring
          defect instead of being silently normalized away.
    """
    source = 'def handler(creds, args):\n    return CommandResults(outputs_prefix=" GCP.Compute.Operations")\n'
    handler = _top_level_functions(ast.parse(source))["handler"]

    assert _extract_output_prefixes(handler) == {" GCP.Compute.Operations"}


# ---------------------------------------------------------------------------
# Resource Manager (Projects & Organizations) command tests
# ---------------------------------------------------------------------------

_RM_PROJECT_RESPONSE = {
    "name": "projects/415104041262",
    "projectId": "tokyo-rain-123",
    "displayName": "My Project",
    "state": "ACTIVE",
    "createTime": "2020-01-01T00:00:00.000Z",
    "parent": "organizations/1234",
    "labels": {"color": "red"},
}

_RM_OPERATION_RESPONSE = {
    "name": "operations/cp.1234567890",
    "done": False,
    "metadata": {"@type": "type.googleapis.com/google.cloud.resourcemanager.v3.CreateProjectMetadata"},
}

_RM_ORGANIZATION_RESPONSE = {
    "name": "organizations/1234",
    "displayName": "example.com",
    "state": "ACTIVE",
    "directoryCustomerId": "C012ba3ba",
    "createTime": "2019-01-01T00:00:00.000Z",
}


@pytest.mark.parametrize(
    "command_name, handler_name, service_name, permissions",
    [
        (
            "gcp-iam-project-policy-binding-remove",
            "iam_project_policy_binding_remove",
            "RESOURCE_MANAGER",
            [
                "resourcemanager.projects.getIamPolicy",
                "resourcemanager.projects.setIamPolicy",
            ],
        ),
        (
            "gcp-resource-manager-project-create",
            "resource_manager_project_create",
            "RESOURCE_MANAGER",
            ["resourcemanager.projects.create"],
        ),
        (
            "gcp-resource-manager-project-get",
            "resource_manager_project_get",
            "RESOURCE_MANAGER",
            ["resourcemanager.projects.get"],
        ),
        (
            "gcp-resource-manager-project-search",
            "resource_manager_project_search",
            "RESOURCE_MANAGER",
            ["resourcemanager.projects.get"],
        ),
        (
            "gcp-resource-manager-project-update",
            "resource_manager_project_update",
            "RESOURCE_MANAGER",
            ["resourcemanager.projects.update"],
        ),
        (
            "gcp-resource-manager-project-delete",
            "resource_manager_project_delete",
            "RESOURCE_MANAGER",
            ["resourcemanager.projects.delete"],
        ),
        (
            "gcp-resource-manager-project-undelete",
            "resource_manager_project_undelete",
            "RESOURCE_MANAGER",
            ["resourcemanager.projects.undelete"],
        ),
        (
            "gcp-resource-manager-organization-search",
            "resource_manager_organization_search",
            "RESOURCE_MANAGER",
            ["resourcemanager.organizations.get"],
        ),
        (
            "gcp-resource-manager-organization-get",
            "resource_manager_organization_get",
            "RESOURCE_MANAGER",
            ["resourcemanager.organizations.get"],
        ),
        (
            "gcp-bq-dataset-policy-remove",
            "bq_dataset_policy_remove_command",
            "BIGQUERY",
            [
                "bigquery.datasets.update",
                "bigquery.datasets.get",
                "bigquery.datasets.getIamPolicy",
                "bigquery.datasets.setIamPolicy",
            ],
        ),
    ],
)
def test_resource_manager_iam_bigquery_commands_are_registered(command_name, handler_name, service_name, permissions):
    """
    Given: A Resource Manager, IAM or BigQuery command that was migrated to the new architecture.
    When: Looking it up in the GCPIntegration registry, in COMMANDS_MAPPING and in COMMAND_REQUIREMENTS.
    Then: It is registered as a non-polling handler, is no longer in COMMANDS_MAPPING, resolves to the expected
          service, and keeps exactly the permissions it declared before the migration.
    """
    import GCP
    from GCP import COMMAND_REQUIREMENTS, COMMANDS_MAPPING, GCPIntegration, GCPServices

    handler = getattr(GCP, handler_name)
    assert GCPIntegration._registry[command_name] == (handler, False)
    assert command_name not in COMMANDS_MAPPING
    assert GCPIntegration._resolve_service(command_name) == GCPServices[service_name]
    assert COMMAND_REQUIREMENTS[command_name] == (GCPServices[service_name], permissions)


def test_resource_manager_project_create_success(mocker):
    """
    Given: A mocked Resource Manager client whose projects.create returns a long-running Operation.
    When: resource_manager_project_create is called with a project ID and parent.
    Then: It returns CommandResults with the GCP.ResourceManager.Operations prefix and the operation outputs.
    """
    from GCP import resource_manager_project_create

    mock_rm = MagicMock()
    mock_rm.projects().create().execute.return_value = _RM_OPERATION_RESPONSE

    args = {"project_id": "tokyo-rain-123", "parent": "organizations/1234", "display_name": "My Project"}
    result = resource_manager_project_create(mock_rm, args)

    assert result.outputs_prefix == "GCP.ResourceManager.Operations"
    assert result.outputs_key_field == "name"
    assert result.outputs == _RM_OPERATION_RESPONSE
    body = mock_rm.projects().create.call_args[1]["body"]
    assert body["projectId"] == "tokyo-rain-123"
    assert body["parent"] == "organizations/1234"
    assert body["displayName"] == "My Project"


def test_resource_manager_project_create_with_labels(mocker):
    """
    Given: A mocked Resource Manager client and create args including a labels string.
    When: resource_manager_project_create is called.
    Then: The request body includes the labels mapping parsed by parse_labels.
    """
    from GCP import resource_manager_project_create

    mock_rm = MagicMock()
    mock_rm.projects().create().execute.return_value = _RM_OPERATION_RESPONSE

    args = {
        "project_id": "tokyo-rain-123",
        "parent": "folders/567",
        "labels": "key=color,value=red;key=size,value=big",
    }
    resource_manager_project_create(mock_rm, args)

    body = mock_rm.projects().create.call_args[1]["body"]
    assert body["labels"] == {"color": "red", "size": "big"}


def test_resource_manager_project_create_malformed_labels(mocker):
    """
    Given: create args with a malformed labels string.
    When: resource_manager_project_create is called.
    Then: A ValueError is raised before any API call.
    """
    from GCP import resource_manager_project_create

    args = {"project_id": "tokyo-rain-123", "parent": "folders/567", "labels": "color=red"}
    with pytest.raises(ValueError, match="Could not parse field"):
        resource_manager_project_create(MagicMock(), args)


def test_resource_manager_project_get_success(mocker):
    """
    Given: A mocked Resource Manager client whose projects.get returns a Project.
    When: resource_manager_project_get is called with a project ID.
    Then: It returns CommandResults with the project and calls get with the resource name.
    """
    from GCP import resource_manager_project_get

    mock_rm = MagicMock()
    mock_rm.projects().get().execute.return_value = _RM_PROJECT_RESPONSE

    result = resource_manager_project_get(mock_rm, {"project_id": "tokyo-rain-123"})

    assert result.outputs_prefix == "GCP.ResourceManager.Projects"
    assert result.outputs["projectId"] == "tokyo-rain-123"
    assert mock_rm.projects().get.call_args[1]["name"] == "projects/tokyo-rain-123"


def test_resource_manager_project_search_success(mocker):
    """
    Given: A mocked Resource Manager client whose projects.search returns projects and a next page token.
    When: resource_manager_project_search is called with a query, a limit, and a next_token.
    Then: It returns the projects and next-page-token output, and passes query, pageSize, and pageToken to the API.
    """
    from GCP import resource_manager_project_search

    mock_rm = MagicMock()
    mock_rm.projects().search().execute.return_value = {
        "projects": [_RM_PROJECT_RESPONSE],
        "nextPageToken": "next-token",
    }

    args = {"query": "state:ACTIVE", "limit": "1", "next_token": "prev-token"}
    result = resource_manager_project_search(mock_rm, args)

    projects_output = result.outputs["GCP.ResourceManager.Projects(val.projectId && val.projectId == obj.projectId)"]
    assert projects_output == [_RM_PROJECT_RESPONSE]
    assert result.outputs["GCP.ResourceManager(true)"]["ProjectsNextToken"] == "next-token"
    call_kwargs = mock_rm.projects().search.call_args[1]
    assert call_kwargs["query"] == "state:ACTIVE"
    assert call_kwargs["pageSize"] == 1
    assert call_kwargs["pageToken"] == "prev-token"


def test_resource_manager_project_search_no_next_token(mocker):
    """
    Given: A mocked Resource Manager client whose projects.search returns projects without a nextPageToken.
    When: resource_manager_project_search is called.
    Then: No ProjectsNextToken output is emitted.
    """
    from GCP import resource_manager_project_search

    mock_rm = MagicMock()
    mock_rm.projects().search().execute.return_value = {"projects": [_RM_PROJECT_RESPONSE]}

    result = resource_manager_project_search(mock_rm, {"limit": "5"})

    projects_output = result.outputs["GCP.ResourceManager.Projects(val.projectId && val.projectId == obj.projectId)"]
    assert projects_output == [_RM_PROJECT_RESPONSE]
    assert "GCP.ResourceManager(true)" not in result.outputs


def test_resource_manager_project_search_empty(mocker):
    """
    Given: A mocked Resource Manager client whose projects.search returns no projects.
    When: resource_manager_project_search is called.
    Then: It returns CommandResults with a 'No projects found.' message and no outputs.
    """
    from GCP import resource_manager_project_search

    mock_rm = MagicMock()
    mock_rm.projects().search().execute.return_value = {"projects": []}

    result = resource_manager_project_search(mock_rm, {"limit": "50"})

    assert result.readable_output == "No projects found."
    assert not result.outputs


@pytest.mark.parametrize("bad_arg", [{"limit": "0"}, {"limit": "-1"}, {"limit": "501"}])
def test_resource_manager_project_search_rejects_invalid_limit(mocker, bad_arg):
    """
    Given: A limit outside the accepted 1-500 range.
    When: resource_manager_project_search is called.
    Then: A DemistoException is raised before any API call.
    """
    from GCP import resource_manager_project_search, DemistoException

    with pytest.raises(DemistoException, match="acceptable values of the argument limit"):
        resource_manager_project_search(MagicMock(), bad_arg)


def test_resource_manager_project_update_success(mocker):
    """
    Given: A mocked Resource Manager client whose projects.patch returns a long-running Operation.
    When: resource_manager_project_update is called with a new display name.
    Then: It returns CommandResults with the Operations prefix and calls patch with the correct updateMask.
    """
    from GCP import resource_manager_project_update

    mock_rm = MagicMock()
    mock_rm.projects().patch().execute.return_value = _RM_OPERATION_RESPONSE

    args = {"project_id": "tokyo-rain-123", "display_name": "New Name"}
    result = resource_manager_project_update(mock_rm, args)

    assert result.outputs_prefix == "GCP.ResourceManager.Operations"
    assert result.outputs_key_field == "name"
    assert result.outputs == _RM_OPERATION_RESPONSE
    call_kwargs = mock_rm.projects().patch.call_args[1]
    assert call_kwargs["name"] == "projects/tokyo-rain-123"
    assert call_kwargs["updateMask"] == "displayName"
    assert call_kwargs["body"]["displayName"] == "New Name"


def test_resource_manager_project_update_labels_mask(mocker):
    """
    Given: An update request providing only labels.
    When: resource_manager_project_update is called.
    Then: The updateMask contains 'labels' and the body includes the labels mapping.
    """
    from GCP import resource_manager_project_update

    mock_rm = MagicMock()
    mock_rm.projects().patch().execute.return_value = _RM_OPERATION_RESPONSE

    args = {"project_id": "tokyo-rain-123", "labels": "key=color,value=blue"}
    resource_manager_project_update(mock_rm, args)

    call_kwargs = mock_rm.projects().patch.call_args[1]
    assert call_kwargs["updateMask"] == "labels"
    assert call_kwargs["body"]["labels"] == {"color": "blue"}


def test_resource_manager_project_update_no_fields(mocker):
    """
    Given: An update request with no updatable fields.
    When: resource_manager_project_update is called.
    Then: A ValueError is raised before any API call.
    """
    from GCP import resource_manager_project_update

    with pytest.raises(ValueError, match="At least one of"):
        resource_manager_project_update(MagicMock(), {"project_id": "tokyo-rain-123"})


def test_resource_manager_project_delete_success(mocker):
    """
    Given: A mocked Resource Manager client whose projects.delete returns a long-running Operation.
    When: resource_manager_project_delete is called.
    Then: It returns CommandResults with the Operations prefix and calls delete with the resource name.
    """
    from GCP import resource_manager_project_delete

    mock_rm = MagicMock()
    mock_rm.projects().delete().execute.return_value = _RM_OPERATION_RESPONSE

    result = resource_manager_project_delete(mock_rm, {"project_id": "tokyo-rain-123"})

    assert result.outputs_prefix == "GCP.ResourceManager.Operations"
    assert result.outputs_key_field == "name"
    assert result.outputs == _RM_OPERATION_RESPONSE
    assert mock_rm.projects().delete.call_args[1]["name"] == "projects/tokyo-rain-123"


def test_resource_manager_project_undelete_success(mocker):
    """
    Given: A mocked Resource Manager client whose projects.undelete returns a long-running Operation.
    When: resource_manager_project_undelete is called.
    Then: It returns CommandResults with the Operations prefix and calls undelete with the resource name and empty body.
    """
    from GCP import resource_manager_project_undelete

    mock_rm = MagicMock()
    mock_rm.projects().undelete().execute.return_value = _RM_OPERATION_RESPONSE

    result = resource_manager_project_undelete(mock_rm, {"project_id": "tokyo-rain-123"})

    assert result.outputs_prefix == "GCP.ResourceManager.Operations"
    assert result.outputs_key_field == "name"
    assert result.outputs == _RM_OPERATION_RESPONSE
    call_kwargs = mock_rm.projects().undelete.call_args[1]
    assert call_kwargs["name"] == "projects/tokyo-rain-123"
    assert call_kwargs["body"] == {}


def test_resource_manager_organization_search_success(mocker):
    """
    Given: A mocked Resource Manager client whose organizations.search returns organizations and a next page token.
    When: resource_manager_organization_search is called with a query, a limit, and a next_token.
    Then: It returns the organizations and next-token output, and passes query, pageSize, and pageToken to the API.
    """
    from GCP import resource_manager_organization_search

    mock_rm = MagicMock()
    mock_rm.organizations().search().execute.return_value = {
        "organizations": [_RM_ORGANIZATION_RESPONSE],
        "nextPageToken": "next-token",
    }

    args = {"query": "domain:example.com", "limit": "1", "next_token": "prev-token"}
    result = resource_manager_organization_search(mock_rm, args)

    orgs_output = result.outputs["GCP.ResourceManager.Organizations(val.name && val.name == obj.name)"]
    assert orgs_output == [_RM_ORGANIZATION_RESPONSE]
    assert result.outputs["GCP.ResourceManager(true)"]["OrganizationsNextToken"] == "next-token"
    call_kwargs = mock_rm.organizations().search.call_args[1]
    assert call_kwargs["query"] == "domain:example.com"
    assert call_kwargs["pageSize"] == 1
    assert call_kwargs["pageToken"] == "prev-token"


def test_resource_manager_organization_search_empty(mocker):
    """
    Given: A mocked Resource Manager client whose organizations.search returns no organizations.
    When: resource_manager_organization_search is called.
    Then: It returns CommandResults with a 'No organizations found.' message.
    """
    from GCP import resource_manager_organization_search

    mock_rm = MagicMock()
    mock_rm.organizations().search().execute.return_value = {}

    result = resource_manager_organization_search(mock_rm, {"limit": "50"})

    assert result.readable_output == "No organizations found."
    assert not result.outputs


@pytest.mark.parametrize("bad_arg", [{"limit": "0"}, {"limit": "-1"}, {"limit": "501"}])
def test_resource_manager_organization_search_rejects_invalid_limit(mocker, bad_arg):
    """
    Given: A limit outside the accepted 1-500 range.
    When: resource_manager_organization_search is called.
    Then: A DemistoException is raised before any API call.
    """
    from GCP import resource_manager_organization_search, DemistoException

    with pytest.raises(DemistoException, match="acceptable values of the argument limit"):
        resource_manager_organization_search(MagicMock(), bad_arg)


def test_resource_manager_organization_get_success(mocker):
    """
    Given: A mocked Resource Manager client whose organizations.get returns an Organization.
    When: resource_manager_organization_get is called with a resource name.
    Then: It returns CommandResults with the organization and calls get with that name.
    """
    from GCP import resource_manager_organization_get

    mock_rm = MagicMock()
    mock_rm.organizations().get().execute.return_value = _RM_ORGANIZATION_RESPONSE

    result = resource_manager_organization_get(mock_rm, {"name": "organizations/1234"})

    assert result.outputs_prefix == "GCP.ResourceManager.Organizations"
    assert result.outputs["name"] == "organizations/1234"
    assert mock_rm.organizations().get.call_args[1]["name"] == "organizations/1234"


# ---------------------------------------------------------------------------
# Container (GKE) commands - migrated from the legacy GoogleKubernetesEngine pack
# ---------------------------------------------------------------------------


def test_container_cluster_list_success(mocker):
    """
    Given: Valid credentials and snake_case args for listing GKE clusters in a location.
    When: container_cluster_list is called.
    Then: It calls the container clusters().list endpoint with the correct parent and
          returns CommandResults with the GCP.GKE.Clusters prefix.
    """
    from GCP import gke_clusters_list

    mock_response = {"clusters": [{"name": "mock-cluster-1", "status": "RUNNING", "location": "us-central1-c"}]}

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().list().execute.return_value = mock_response

    args = {"project_id": "mock_project_id", "region": "us-central1-c"}
    result = gke_clusters_list(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().clusters().list.call_args
    assert called_kwargs["parent"] == "projects/mock_project_id/locations/us-central1-c"
    assert result.outputs_prefix == "GCP.GKE.Clusters"
    assert result.outputs == mock_response.get("clusters")


def test_container_cluster_list_no_results(mocker):
    """
    Given: A container client returning no clusters.
    When: container_cluster_list is called.
    Then: It returns no outputs and a readable output indicating no clusters were found.
    """
    from GCP import gke_clusters_list

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().list().execute.return_value = {}

    args = {"project_id": "mock_project_id", "region": "us-central1-c"}
    result = gke_clusters_list(mock_container, args)

    assert result.outputs is None
    assert "No clusters found" in result.readable_output


def test_container_cluster_get_success(mocker):
    """
    Given: Valid credentials and snake_case args identifying a single GKE cluster.
    When: gke_cluster_get is called.
    Then: It calls clusters().get with the correct name and returns the cluster in
          the GCP.GKE.Clusters context.
    """
    from GCP import gke_cluster_get

    mock_response = {"name": "mock-cluster-1", "status": "RUNNING", "location": "us-central1-c"}

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().get().execute.return_value = mock_response

    args = {"project_id": "mock_project_id", "region": "us-central1-c", "resource_name": "mock-cluster-1"}
    result = gke_cluster_get(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().clusters().get.call_args
    assert called_kwargs["name"] == "projects/mock_project_id/locations/us-central1-c/clusters/mock-cluster-1"
    assert result.outputs_prefix == "GCP.GKE.Clusters"
    assert result.outputs == mock_response


def test_container_node_pool_list_success(mocker):
    """
    Given: Valid credentials and snake_case args for listing node pools of a cluster.
    When: container_node_pool_list is called.
    Then: It calls nodePools().list with the correct parent and returns the node pools
          in the GCP.GKE.NodePools context.
    """
    from GCP import gke_node_pools_list

    mock_response = {"nodePools": [{"name": "mock-pool-1", "status": "RUNNING", "version": "1.29"}]}

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().nodePools().list().execute.return_value = mock_response

    args = {"project_id": "mock_project_id", "region": "us-central1-c", "cluster": "mock-cluster-1"}
    result = gke_node_pools_list(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().clusters().nodePools().list.call_args
    assert called_kwargs["parent"] == "projects/mock_project_id/locations/us-central1-c/clusters/mock-cluster-1"
    assert result.outputs_prefix == "GCP.GKE.NodePools"
    assert result.outputs == mock_response.get("nodePools")


def test_container_node_pool_get_success(mocker):
    """
    Given: Valid credentials and snake_case args identifying a single node pool.
    When: gke_node_pool_get is called.
    Then: It calls nodePools().get with the correct name and returns the node pool in
          the GCP.GKE.NodePools context.
    """
    from GCP import gke_node_pool_get

    mock_response = {"name": "mock-pool-1", "status": "RUNNING", "version": "1.29"}

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().nodePools().get().execute.return_value = mock_response

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "cluster": "mock-cluster-1",
        "node_pool": "mock-pool-1",
    }
    result = gke_node_pool_get(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().clusters().nodePools().get.call_args
    assert (
        called_kwargs["name"] == "projects/mock_project_id/locations/us-central1-c/clusters/mock-cluster-1/nodePools/mock-pool-1"
    )
    assert result.outputs_prefix == "GCP.GKE.NodePools"
    assert result.outputs == mock_response


def test_container_node_pool_management_set_success(mocker):
    """
    Given: Valid credentials and snake_case args toggling node-pool auto-repair/auto-upgrade.
    When: gke_node_pool_management_set is called.
    Then: It calls nodePools().setManagement with the correct name and management body and
          returns the operation in the GCP.GKE.Operations context.
    """
    from GCP import gke_node_pool_management_set

    mock_response = {"name": "operation-123", "status": "RUNNING"}

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().nodePools().setManagement().execute.return_value = mock_response

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "cluster": "mock-cluster-1",
        "node_pool": "mock-pool-1",
        "auto_repair": "true",
        "auto_upgrade": "false",
    }
    result = gke_node_pool_management_set(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().clusters().nodePools().setManagement.call_args
    assert (
        called_kwargs["name"] == "projects/mock_project_id/locations/us-central1-c/clusters/mock-cluster-1/nodePools/mock-pool-1"
    )
    assert called_kwargs["body"]["management"]["autoRepair"] is True
    assert called_kwargs["body"]["management"]["autoUpgrade"] is False
    assert result.outputs_prefix == "GCP.GKE.Operations"
    assert result.outputs == mock_response


def test_container_operation_list_success(mocker):
    """
    Given: Valid credentials and snake_case args for listing GKE operations in a location.
    When: container_operation_list is called.
    Then: It calls operations().list with the correct parent and returns the operations in
          the GCP.GKE.Operations context.
    """
    from GCP import gke_operations_list

    mock_response = {"operations": [{"name": "operation-123", "status": "DONE", "operationType": "UPGRADE_MASTER"}]}

    mock_container = MagicMock()
    mock_container.projects().locations().operations().list().execute.return_value = mock_response

    args = {"project_id": "mock_project_id", "region": "us-central1-c"}
    result = gke_operations_list(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().operations().list.call_args
    assert called_kwargs["parent"] == "projects/mock_project_id/locations/us-central1-c"
    assert result.outputs_prefix == "GCP.GKE.Operations"
    assert result.outputs == mock_response.get("operations")


def test_container_operation_get_success(mocker):
    """
    Given: Valid credentials and snake_case args identifying a single GKE operation.
    When: gke_operation_get is called.
    Then: It calls operations().get with the correct name and returns the operation in
          the GCP.GKE.Operations context.
    """
    from GCP import gke_operation_get

    mock_response = {"name": "operation-123", "status": "DONE", "operationType": "UPGRADE_MASTER"}

    mock_container = MagicMock()
    mock_container.projects().locations().operations().get().execute.return_value = mock_response

    args = {"project_id": "mock_project_id", "region": "us-central1-c", "operation": "operation-123"}
    result = gke_operation_get(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().operations().get.call_args
    assert called_kwargs["name"] == "projects/mock_project_id/locations/us-central1-c/operations/operation-123"
    assert result.outputs_prefix == "GCP.GKE.Operations"
    assert result.outputs == mock_response


def test_container_operation_get_api_error_propagates(mocker):
    """
    Given: A container client whose operations().get raises an HttpError.
    When: gke_operation_get is called.
    Then: The error propagates (handled centrally in main), rather than being swallowed.
    """
    from googleapiclient.errors import HttpError

    from GCP import gke_operation_get

    mock_resp = mocker.Mock(status=403, reason="Forbidden")
    http_error = HttpError(resp=mock_resp, content=b'{"error": {"message": "permission denied"}}')

    mock_container = MagicMock()
    mock_container.projects().locations().operations().get().execute.side_effect = http_error

    args = {"project_id": "mock_project_id", "region": "us-central1-c", "operation": "operation-123"}
    with pytest.raises(HttpError):
        gke_operation_get(mock_container, args)


@pytest.mark.parametrize(
    "command_name, handler_name, permissions",
    [
        (
            "gcp-container-cluster-security-update",
            "container_cluster_security_update",
            ["container.clusters.update", "container.clusters.get", "container.clusters.list"],
        ),
        (
            "gcp-gke-cluster-security-update",
            "container_cluster_security_update",
            ["container.clusters.update", "container.clusters.get", "container.clusters.list"],
        ),
        (
            "gcp-container-cluster-security-update-enable-gke-cluster-intra-node-visibility-quick-action",
            "container_cluster_security_update",
            ["container.clusters.update", "container.clusters.get", "container.clusters.list"],
        ),
        (
            "gcp-container-cluster-security-update-enable-master-authorized-networks-on-gke-quick-action",
            "container_cluster_security_update",
            ["container.clusters.update", "container.clusters.get", "container.clusters.list"],
        ),
        ("gcp-gke-cluster-legacy-abac-auth-set", "gke_cluster_legacy_abac_auth_set", ["container.clusters.update"]),
        ("gcp-gke-clusters-list", "gke_clusters_list", ["container.clusters.list"]),
        ("gcp-gke-cluster-get", "gke_cluster_get", ["container.clusters.get"]),
        ("gcp-gke-node-pools-list", "gke_node_pools_list", ["container.clusters.get"]),
        ("gcp-gke-node-pool-get", "gke_node_pool_get", ["container.clusters.get"]),
        ("gcp-gke-node-pool-management-set", "gke_node_pool_management_set", ["container.clusters.update"]),
        ("gcp-gke-operations-list", "gke_operations_list", ["container.operations.list"]),
        ("gcp-gke-operation-get", "gke_operation_get", ["container.operations.get"]),
        ("gcp-gke-operation-cancel", "gke_operation_cancel", ["container.operations.update"]),
    ],
)
def test_container_commands_are_registered(command_name, handler_name, permissions):
    """
    Given: A GKE / Container command (or one of the security-update aliases and quick actions) that was migrated.
    When: Looking it up in the GCPIntegration registry, in COMMANDS_MAPPING and in COMMAND_REQUIREMENTS.
    Then: It is registered as a non-polling handler, is no longer in COMMANDS_MAPPING, resolves to the CONTAINER service,
          and has its permissions. The two security-update quick actions had no entry before and now inherit the base
          command's permissions.
    """
    import GCP
    from GCP import COMMAND_REQUIREMENTS, COMMANDS_MAPPING, GCPIntegration, GCPServices

    assert GCPIntegration._registry[command_name] == (getattr(GCP, handler_name), False)
    assert command_name not in COMMANDS_MAPPING
    assert GCPIntegration._resolve_service(command_name) == GCPServices.CONTAINER
    assert COMMAND_REQUIREMENTS[command_name] == (GCPServices.CONTAINER, permissions)


@pytest.mark.parametrize(
    "command_name, expected_prefix",
    [
        ("gcp-container-cluster-security-update", "GCP.Container.Operations"),
        ("gcp-gke-cluster-security-update", "GCP.GKE.Operations"),
        ("gcp-container-cluster-security-update-enable-gke-cluster-intra-node-visibility-quick-action", "GCP.GKE.Operations"),
    ],
)
def test_container_cluster_security_update_output_prefix_follows_invoked_command(mocker, command_name, expected_prefix):
    """
    Given: One handler registered under several command names.
    When: GCPIntegration.execute_command dispatches each name to it.
    Then: The output prefix still depends on the invoked command name, exactly as before the migration:
          GCP.Container.Operations for the base command and GCP.GKE.Operations for the aliases and quick actions.
    """
    from GCP import GCPIntegration

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    mocker.patch("GCP.demisto.command", return_value=command_name)
    mock_container = MagicMock()
    mock_container.projects().locations().clusters().update().execute.return_value = {"name": "operation-1"}
    mocker.patch.object(GCPIntegration, "get_client", return_value=mock_container)
    args = {
        "project_id": "p1",
        "region": "us-central1",
        "resource_name": "cluster-1",
        "enable_intra_node_visibility": "true",
    }

    result = GCPIntegration(command_name, args, {}).execute_command({})

    assert result.outputs_prefix == expected_prefix


def test_container_cluster_security_update_no_flag_raises(mocker):
    """
    Given: A security update request that provides none of the mutually-exclusive security flags.
    When: container_cluster_security_update is called.
    Then: It raises a DemistoException indicating exactly one flag is required.
    """
    from GCP import DemistoException, container_cluster_security_update

    args = {"project_id": "mock_project_id", "region": "us-central1-c", "resource_name": "mock-cluster-1"}
    with pytest.raises(DemistoException, match="Only one update can be applied"):
        container_cluster_security_update(MagicMock(), args)


def test_container_operation_cancel_success(mocker):
    """
    Given: Valid credentials and snake_case args identifying a GKE operation to cancel.
    When: gke_operation_cancel is called.
    Then: It calls operations().cancel with the correct name and returns a readable
          output confirming cancellation.
    """
    from GCP import gke_operation_cancel

    mock_container = MagicMock()
    mock_container.projects().locations().operations().cancel().execute.return_value = {}

    args = {"project_id": "mock_project_id", "region": "us-central1-c", "operation": "operation-123"}
    result = gke_operation_cancel(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().operations().cancel.call_args
    assert called_kwargs["name"] == "projects/mock_project_id/locations/us-central1-c/operations/operation-123"
    assert "operation-123" in result.readable_output
    assert "cancel" in result.readable_output.lower()


def test_container_cluster_security_update_binary_authorization(mocker):
    """
    Given: A GKE cluster needs Binary Authorization enabled.
    When: container_cluster_security_update is called with enable_binary_authorization.
    Then: The function issues an update with the desiredBinaryAuthorization body and returns
          the operation in the GCP.Container.Operations context.
    """
    from GCP import container_cluster_security_update

    mock_response = {"name": "operation-123", "status": "RUNNING"}

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().update().execute.return_value = mock_response

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "resource_name": "mock-cluster-1",
        "enable_binary_authorization": "true",
    }
    result = container_cluster_security_update(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().clusters().update.call_args
    assert called_kwargs["name"] == "projects/mock_project_id/locations/us-central1-c/clusters/mock-cluster-1"
    assert called_kwargs["body"]["update"]["desiredBinaryAuthorization"]["enabled"] is True
    assert result.outputs == mock_response


def test_container_cluster_security_update_addons(mocker):
    """
    Given: A GKE cluster needs an addon (HTTP load balancing) toggled.
    When: container_cluster_security_update is called with enable_http_load_balancing.
    Then: The function issues an update with the desiredAddonsConfig body and returns the
          operation in the GCP.Container.Operations context.
    """
    from GCP import container_cluster_security_update

    mock_response = {"name": "operation-123", "status": "RUNNING"}

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().update().execute.return_value = mock_response

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "resource_name": "mock-cluster-1",
        "enable_http_load_balancing": "false",
    }
    result = container_cluster_security_update(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().clusters().update.call_args
    addons = called_kwargs["body"]["update"]["desiredAddonsConfig"]
    assert addons["httpLoadBalancing"]["disabled"] is True
    assert result.outputs == mock_response


def test_container_cluster_legacy_abac_auth_set(mocker):
    """
    Given: A GKE cluster needs legacy ABAC authorization enabled.
    When: gke_cluster_legacy_abac_auth_set is called with enabled=true.
    Then: The function calls the dedicated setLegacyAbac endpoint with enabled True, returning the
          operation in the GCP.GKE.Operations context.
    """
    from GCP import gke_cluster_legacy_abac_auth_set

    mock_response = {"name": "operation-123", "status": "RUNNING"}

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().setLegacyAbac().execute.return_value = mock_response

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "resource_name": "mock-cluster-1",
        "enabled": "true",
    }
    result = gke_cluster_legacy_abac_auth_set(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().clusters().setLegacyAbac.call_args
    assert called_kwargs["name"] == "projects/mock_project_id/locations/us-central1-c/clusters/mock-cluster-1"
    assert called_kwargs["body"]["enabled"] is True
    assert result.outputs == mock_response


def test_container_cluster_legacy_abac_auth_set_disable(mocker):
    """
    Given: A GKE cluster needs legacy ABAC authorization disabled.
    When: gke_cluster_legacy_abac_auth_set is called with enabled=false.
    Then: The function calls the dedicated setLegacyAbac endpoint with enabled False.
    """
    from GCP import gke_cluster_legacy_abac_auth_set

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().setLegacyAbac().execute.return_value = {"name": "operation-123"}

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "resource_name": "mock-cluster-1",
        "enabled": "false",
    }
    gke_cluster_legacy_abac_auth_set(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().clusters().setLegacyAbac.call_args
    assert called_kwargs["body"]["enabled"] is False


def test_container_cluster_security_update_stackdriver_kubernetes(mocker):
    """
    Given: A GKE cluster needs Stackdriver Kubernetes monitoring/logging enabled.
    When: container_cluster_security_update is called with enable_stackdriver_kubernetes=true.
    Then: The function issues a clusters.update with the desiredMonitoringService and
          desiredLoggingService fields set to the kubernetes-integrated services.
    """
    from GCP import container_cluster_security_update

    mock_response = {"name": "operation-123", "status": "RUNNING"}

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().update().execute.return_value = mock_response

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "resource_name": "mock-cluster-1",
        "enable_stackdriver_kubernetes": "true",
    }
    result = container_cluster_security_update(mock_container, args)

    called_args, called_kwargs = mock_container.projects().locations().clusters().update.call_args
    update_body = called_kwargs["body"]["update"]
    assert update_body["desiredMonitoringService"] == "monitoring.googleapis.com/kubernetes"
    assert update_body["desiredLoggingService"] == "logging.googleapis.com/kubernetes"
    assert result.outputs == mock_response


def test_container_node_pool_list_no_results(mocker):
    """
    Given: A container client returning no node pools for a cluster.
    When: gke_node_pools_list is called.
    Then: It returns no outputs and a readable output indicating no node pools were found.
    """
    from GCP import gke_node_pools_list

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().nodePools().list().execute.return_value = {}

    args = {"project_id": "mock_project_id", "region": "us-central1-c", "cluster": "mock-cluster-1"}
    result = gke_node_pools_list(mock_container, args)

    assert result.outputs is None
    assert "No node pools found" in result.readable_output


def test_container_operation_list_no_results(mocker):
    """
    Given: A container client returning no operations for a location.
    When: gke_operations_list is called.
    Then: It returns no outputs and a readable output indicating no operations were found.
    """
    from GCP import gke_operations_list

    mock_container = MagicMock()
    mock_container.projects().locations().operations().list().execute.return_value = {}

    args = {"project_id": "mock_project_id", "region": "us-central1-c"}
    result = gke_operations_list(mock_container, args)

    assert result.outputs is None
    assert "No operations found" in result.readable_output


def test_container_node_pool_management_set_no_flag_raises(mocker):
    """
    Given: A node-pool management request that provides neither auto_repair nor auto_upgrade.
    When: gke_node_pool_management_set is called.
    Then: It raises a DemistoException indicating at least one flag is required.
    """
    from GCP import DemistoException, gke_node_pool_management_set

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "cluster": "mock-cluster-1",
        "node_pool": "mock-pool-1",
    }
    with pytest.raises(DemistoException, match="at least one of 'auto_repair' or 'auto_upgrade'"):
        gke_node_pool_management_set(MagicMock(), args)


def test_container_clusters_list_api_error_propagates(mocker):
    """
    Given: A container client whose clusters().list raises an HttpError.
    When: gke_clusters_list is called.
    Then: The error propagates (handled centrally in main), rather than being swallowed.
    """
    from googleapiclient.errors import HttpError

    from GCP import gke_clusters_list

    mock_resp = mocker.Mock(status=403, reason="Forbidden")
    http_error = HttpError(resp=mock_resp, content=b'{"error": {"message": "permission denied"}}')

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().list().execute.side_effect = http_error

    args = {"project_id": "mock_project_id", "region": "us-central1-c"}
    with pytest.raises(HttpError):
        gke_clusters_list(mock_container, args)


def test_container_cluster_get_api_error_propagates(mocker):
    """
    Given: A container client whose clusters().get raises an HttpError.
    When: gke_cluster_get is called.
    Then: The error propagates rather than being swallowed.
    """
    from googleapiclient.errors import HttpError

    from GCP import gke_cluster_get

    mock_resp = mocker.Mock(status=404, reason="Not Found")
    http_error = HttpError(resp=mock_resp, content=b'{"error": {"message": "cluster not found"}}')

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().get().execute.side_effect = http_error

    args = {"project_id": "mock_project_id", "region": "us-central1-c", "resource_name": "mock-cluster-1"}
    with pytest.raises(HttpError):
        gke_cluster_get(mock_container, args)


def test_container_node_pools_list_api_error_propagates(mocker):
    """
    Given: A container client whose nodePools().list raises an HttpError.
    When: gke_node_pools_list is called.
    Then: The error propagates rather than being swallowed.
    """
    from googleapiclient.errors import HttpError

    from GCP import gke_node_pools_list

    mock_resp = mocker.Mock(status=403, reason="Forbidden")
    http_error = HttpError(resp=mock_resp, content=b'{"error": {"message": "permission denied"}}')

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().nodePools().list().execute.side_effect = http_error

    args = {"project_id": "mock_project_id", "region": "us-central1-c", "cluster": "mock-cluster-1"}
    with pytest.raises(HttpError):
        gke_node_pools_list(mock_container, args)


def test_container_node_pool_get_api_error_propagates(mocker):
    """
    Given: A container client whose nodePools().get raises an HttpError.
    When: gke_node_pool_get is called.
    Then: The error propagates rather than being swallowed.
    """
    from googleapiclient.errors import HttpError

    from GCP import gke_node_pool_get

    mock_resp = mocker.Mock(status=404, reason="Not Found")
    http_error = HttpError(resp=mock_resp, content=b'{"error": {"message": "node pool not found"}}')

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().nodePools().get().execute.side_effect = http_error

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "cluster": "mock-cluster-1",
        "node_pool": "mock-pool-1",
    }
    with pytest.raises(HttpError):
        gke_node_pool_get(mock_container, args)


def test_container_node_pool_management_set_api_error_propagates(mocker):
    """
    Given: A container client whose nodePools().setManagement raises an HttpError.
    When: gke_node_pool_management_set is called.
    Then: The error propagates rather than being swallowed.
    """
    from googleapiclient.errors import HttpError

    from GCP import gke_node_pool_management_set

    mock_resp = mocker.Mock(status=403, reason="Forbidden")
    http_error = HttpError(resp=mock_resp, content=b'{"error": {"message": "permission denied"}}')

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().nodePools().setManagement().execute.side_effect = http_error

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "cluster": "mock-cluster-1",
        "node_pool": "mock-pool-1",
        "auto_repair": "true",
    }
    with pytest.raises(HttpError):
        gke_node_pool_management_set(mock_container, args)


def test_container_operations_list_api_error_propagates(mocker):
    """
    Given: A container client whose operations().list raises an HttpError.
    When: gke_operations_list is called.
    Then: The error propagates rather than being swallowed.
    """
    from googleapiclient.errors import HttpError

    from GCP import gke_operations_list

    mock_resp = mocker.Mock(status=403, reason="Forbidden")
    http_error = HttpError(resp=mock_resp, content=b'{"error": {"message": "permission denied"}}')

    mock_container = MagicMock()
    mock_container.projects().locations().operations().list().execute.side_effect = http_error

    args = {"project_id": "mock_project_id", "region": "us-central1-c"}
    with pytest.raises(HttpError):
        gke_operations_list(mock_container, args)


def test_container_operation_cancel_api_error_propagates(mocker):
    """
    Given: A container client whose operations().cancel raises an HttpError.
    When: gke_operation_cancel is called.
    Then: The error propagates rather than being swallowed.
    """
    from googleapiclient.errors import HttpError

    from GCP import gke_operation_cancel

    mock_resp = mocker.Mock(status=404, reason="Not Found")
    http_error = HttpError(resp=mock_resp, content=b'{"error": {"message": "operation not found"}}')

    mock_container = MagicMock()
    mock_container.projects().locations().operations().cancel().execute.side_effect = http_error

    args = {"project_id": "mock_project_id", "region": "us-central1-c", "operation": "operation-123"}
    with pytest.raises(HttpError):
        gke_operation_cancel(mock_container, args)


def test_container_cluster_legacy_abac_auth_set_api_error_propagates(mocker):
    """
    Given: A container client whose clusters().setLegacyAbac raises an HttpError.
    When: gke_cluster_legacy_abac_auth_set is called.
    Then: The error propagates rather than being swallowed.
    """
    from googleapiclient.errors import HttpError

    from GCP import gke_cluster_legacy_abac_auth_set

    mock_resp = mocker.Mock(status=403, reason="Forbidden")
    http_error = HttpError(resp=mock_resp, content=b'{"error": {"message": "permission denied"}}')

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().setLegacyAbac().execute.side_effect = http_error

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "resource_name": "mock-cluster-1",
        "enabled": "true",
    }
    with pytest.raises(HttpError):
        gke_cluster_legacy_abac_auth_set(mock_container, args)


def test_container_cluster_security_update_api_error_propagates(mocker):
    """
    Given: A container client whose clusters().update raises an HttpError.
    When: container_cluster_security_update is called with a valid single flag.
    Then: The error propagates rather than being swallowed.
    """
    from googleapiclient.errors import HttpError

    from GCP import container_cluster_security_update

    mock_resp = mocker.Mock(status=403, reason="Forbidden")
    http_error = HttpError(resp=mock_resp, content=b'{"error": {"message": "permission denied"}}')

    mock_container = MagicMock()
    mock_container.projects().locations().clusters().update().execute.side_effect = http_error

    args = {
        "project_id": "mock_project_id",
        "region": "us-central1-c",
        "resource_name": "mock-cluster-1",
        "enable_binary_authorization": "true",
    }
    with pytest.raises(HttpError):
        container_cluster_security_update(mock_container, args)


# ---------------------------------------------------------------------------
# gcp-storage-bucket-create
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "command_name, handler_name, permissions",
    [
        ("gcp-storage-bucket-create", "storage_bucket_create", ["storage.buckets.create"]),
        (
            "gcp-storage-bucket-delete",
            "storage_bucket_delete",
            ["storage.buckets.delete", "storage.objects.list", "storage.objects.delete"],
        ),
        ("gcp-storage-bucket-get", "storage_bucket_get", ["storage.buckets.get"]),
        ("gcp-storage-bucket-list", "storage_bucket_list", ["storage.buckets.list"]),
        ("gcp-storage-buckets-list", "storage_bucket_list", ["storage.buckets.list"]),
        ("gcp-storage-bucket-metadata-update", "storage_bucket_metadata_update", ["storage.buckets.update"]),
        (
            "gcp-storage-bucket-metadata-update-enable-GCP-bucket-versioning-quick-action",
            "storage_bucket_metadata_update",
            ["storage.buckets.update"],
        ),
        (
            "gcp-storage-bucket-metadata-update-set-GCP-bucket-access-to-uniform-quick-action",
            "storage_bucket_metadata_update",
            ["storage.buckets.update"],
        ),
        ("gcp-storage-bucket-object-copy", "storage_bucket_object_copy", ["storage.objects.get", "storage.objects.create"]),
        ("gcp-storage-bucket-object-delete", "storage_bucket_object_delete", ["storage.objects.delete"]),
        (
            "gcp-storage-bucket-object-policy-delete",
            "storage_bucket_object_policy_delete",
            ["storage.objects.get", "storage.objects.update"],
        ),
        ("gcp-storage-bucket-object-policy-list", "storage_bucket_object_policy_list", ["storage.objects.getIamPolicy"]),
        ("gcp-storage-bucket-object-policies-list", "storage_bucket_object_policy_list", ["storage.objects.getIamPolicy"]),
        ("gcp-storage-bucket-object-policy-set", "storage_bucket_object_policy_set", ["storage.objects.setIamPolicy"]),
        ("gcp-storage-bucket-object-upload", "storage_bucket_object_upload", ["storage.objects.create"]),
        ("gcp-storage-bucket-objects-list", "storage_bucket_objects_list", ["storage.objects.list"]),
        ("gcp-storage-bucket-policy-list", "storage_bucket_policy_list", ["storage.buckets.getIamPolicy", "storage.buckets.get"]),
        (
            "gcp-storage-bucket-policies-list",
            "storage_bucket_policy_list",
            ["storage.buckets.getIamPolicy", "storage.buckets.get"],
        ),
        ("gcp-storage-bucket-policy-set", "storage_bucket_policy_set", ["storage.buckets.setIamPolicy"]),
        (
            "gcp-storage-bucket-public-access-block",
            "storage_bucket_public_access_block",
            ["storage.buckets.update", "storage.buckets.setIamPolicy"],
        ),
    ],
)
def test_storage_commands_are_registered(command_name, handler_name, permissions):
    """
    Given: A Cloud Storage command (including aliases and quick actions) that was migrated to the new architecture.
    When: Looking it up in the GCPIntegration registry, in COMMANDS_MAPPING and in COMMAND_REQUIREMENTS.
    Then: It is registered as a non-polling handler, is no longer in COMMANDS_MAPPING, resolves to the STORAGE service,
          and has its permissions. The two metadata-update quick actions had no entry before and now inherit the
          base command's permissions.
    """
    import GCP
    from GCP import COMMAND_REQUIREMENTS, COMMANDS_MAPPING, GCPIntegration, GCPServices

    assert GCPIntegration._registry[command_name] == (getattr(GCP, handler_name), False)
    assert command_name not in COMMANDS_MAPPING
    assert GCPIntegration._resolve_service(command_name) == GCPServices.STORAGE
    assert COMMAND_REQUIREMENTS[command_name] == (GCPServices.STORAGE, permissions)


def test_storage_bucket_list_output_shape_follows_invoked_command(mocker):
    """
    Given: storage_bucket_list registered under the names gcp-storage-bucket-list and gcp-storage-buckets-list.
    When: GCPIntegration.execute_command dispatches each name to it.
    Then: The output shape still depends on the invoked command name, exactly as before the migration: the singular
          name returns the buckets under the GCP.Storage.Bucket prefix, the plural name returns a DT-expression
          outputs dict under GCP.Storage.Buckets plus the BucketsNextToken sibling.
    """
    from GCP import GCPIntegration

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    mock_storage = MagicMock()
    mock_storage.buckets().list().execute.return_value = {"items": [{"name": "b1", "id": "b1"}]}
    mocker.patch.object(GCPIntegration, "get_client", return_value=mock_storage)

    mocker.patch("GCP.demisto.command", return_value="gcp-storage-bucket-list")
    singular = GCPIntegration("gcp-storage-bucket-list", {"project_id": "p1"}, {}).execute_command({})
    assert singular.outputs_prefix == "GCP.Storage.Bucket"
    assert singular.outputs == [{"name": "b1", "id": "b1"}]

    mocker.patch("GCP.demisto.command", return_value="gcp-storage-buckets-list")
    plural = GCPIntegration("gcp-storage-buckets-list", {"project_id": "p1"}, {}).execute_command({})
    assert plural.outputs_prefix is None
    assert "GCP.Storage.Buckets(val.name && val.name == obj.name)" in plural.outputs
    assert "GCP.Storage(true)" in plural.outputs


def test_storage_bucket_create_success(mocker):
    """
    Given: A bucket name, location, and project ID.
    When: storage_bucket_create is called.
    Then: It calls buckets().insert with the correct body and returns the bucket outputs.
    """
    from GCP import storage_bucket_create

    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.insert.return_value.execute.return_value = {"name": "b1", "id": "b1", "location": "US"}

    args = {"project_id": "p1", "bucket_name": "b1", "location": "US"}
    result = storage_bucket_create(mock_storage, args)

    call_kwargs = mock_buckets.insert.call_args[1]
    assert call_kwargs["project"] == "p1"
    assert call_kwargs["body"]["name"] == "b1"
    assert call_kwargs["body"]["location"] == "US"
    assert result.outputs_prefix == "GCP.Storage.Buckets"
    assert result.outputs["name"] == "b1"


def test_storage_bucket_create_with_ubla_and_acls(mocker):
    """
    Given: A bucket name with UBLA enabled and predefined ACLs.
    When: storage_bucket_create is called.
    Then: The request includes iamConfiguration and the predefined ACL params.
    """
    from GCP import storage_bucket_create

    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.insert.return_value.execute.return_value = {"name": "b1", "id": "b1"}

    args = {
        "project_id": "p1",
        "bucket_name": "b1",
        "uniform_bucket_level_access": "true",
        "bucket_acl": "private",
        "default_object_acl": "projectPrivate",
    }
    storage_bucket_create(mock_storage, args)

    call_kwargs = mock_buckets.insert.call_args[1]
    assert call_kwargs["body"]["iamConfiguration"]["uniformBucketLevelAccess"]["enabled"] is True
    assert call_kwargs["predefinedAcl"] == "private"
    assert call_kwargs["predefinedDefaultObjectAcl"] == "projectPrivate"


def test_storage_bucket_create_api_error(mocker):
    """
    Given: A storage client whose insert raises an exception.
    When: storage_bucket_create is called.
    Then: The exception propagates to the caller (handled by main()).
    """
    from GCP import storage_bucket_create

    mock_storage = mocker.Mock()
    mock_storage.buckets.return_value.insert.return_value.execute.side_effect = Exception("API Error")

    with pytest.raises(Exception, match="API Error"):
        storage_bucket_create(mock_storage, {"project_id": "p1", "bucket_name": "b1"})


# ---------------------------------------------------------------------------
# gcp-storage-bucket-delete
# ---------------------------------------------------------------------------
def test_storage_bucket_delete_success(mocker):
    """
    Given: A bucket name.
    When: storage_bucket_delete is called.
    Then: It calls buckets().delete with the bucket and returns a confirmation.
    """
    from GCP import storage_bucket_delete

    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.delete.return_value.execute.return_value = ""

    result = storage_bucket_delete(mock_storage, {"project_id": "p1", "bucket_name": "b1"})

    mock_buckets.delete.assert_called_once_with(bucket="b1")
    assert "b1 was deleted successfully" in result.readable_output


def test_storage_bucket_delete_force_deletes_objects_first(mocker):
    """
    Given: A non-empty bucket and force set to true.
    When: storage_bucket_delete is called.
    Then: All object generations are deleted before the bucket itself is deleted.
    """
    from GCP import storage_bucket_delete

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_storage.buckets.return_value = mock_buckets
    mock_objects.list.return_value.execute.return_value = {
        "items": [{"name": "o1", "generation": "1"}, {"name": "o2", "generation": "2"}]
    }
    mock_buckets.delete.return_value.execute.return_value = ""

    result = storage_bucket_delete(mock_storage, {"project_id": "p1", "bucket_name": "b1", "force": "true"})

    assert mock_objects.delete.call_count == 2
    mock_objects.delete.assert_any_call(bucket="b1", object="o1", generation="1")
    mock_objects.delete.assert_any_call(bucket="b1", object="o2", generation="2")
    mock_buckets.delete.assert_called_once_with(bucket="b1")
    assert "b1 was deleted successfully" in result.readable_output
    assert "2 object(s) were deleted from the bucket before deletion." in result.readable_output


def test_storage_bucket_delete_without_force_skips_object_listing(mocker):
    """
    Given: A bucket and force omitted.
    When: storage_bucket_delete is called.
    Then: No objects are listed or deleted, only the bucket itself.
    """
    from GCP import storage_bucket_delete

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_storage.buckets.return_value.delete.return_value.execute.return_value = ""

    storage_bucket_delete(mock_storage, {"project_id": "p1", "bucket_name": "b1"})

    mock_objects.list.assert_not_called()
    mock_objects.delete.assert_not_called()


def test_storage_bucket_delete_api_error(mocker):
    """
    Given: A storage client whose delete raises an exception.
    When: storage_bucket_delete is called.
    Then: The exception propagates to the caller.
    """
    from GCP import storage_bucket_delete

    mock_storage = mocker.Mock()
    mock_storage.buckets.return_value.delete.return_value.execute.side_effect = Exception("API Error")

    with pytest.raises(Exception, match="API Error"):
        storage_bucket_delete(mock_storage, {"project_id": "p1", "bucket_name": "b1"})


# ---------------------------------------------------------------------------
# gcp-storage-bucket-public-access-block
# ---------------------------------------------------------------------------
def test_storage_bucket_public_access_block_enforced(mocker):
    """
    Given: A bucket name with the default enforced setting.
    When: storage_bucket_public_access_block is called.
    Then: It patches the bucket with publicAccessPrevention=enforced.
    """
    from GCP import storage_bucket_public_access_block

    mock_storage = mocker.Mock()
    mock_buckets = mocker.Mock()
    mock_storage.buckets.return_value = mock_buckets
    mock_buckets.patch.return_value.execute.return_value = {"name": "b1"}

    result = storage_bucket_public_access_block(mock_storage, {"project_id": "p1", "bucket_name": "b1"})

    call_kwargs = mock_buckets.patch.call_args[1]
    assert call_kwargs["body"]["iamConfiguration"]["publicAccessPrevention"] == "enforced"
    assert "enforced" in result.readable_output


def test_storage_bucket_public_access_block_inherited(mocker):
    """
    Given: A bucket name with public_access_prevention set to inherited.
    When: storage_bucket_public_access_block is called.
    Then: It patches the bucket with publicAccessPrevention=inherited.
    """
    from GCP import storage_bucket_public_access_block

    mock_storage = mocker.Mock()
    mock_storage.buckets.return_value.patch.return_value.execute.return_value = {"name": "b1"}

    result = storage_bucket_public_access_block(
        mock_storage, {"project_id": "p1", "bucket_name": "b1", "public_access_prevention": "inherited"}
    )
    assert "inherited" in result.readable_output


def test_storage_bucket_public_access_block_outputs(mocker):
    """
    Given: A bucket that returns its updated IAM configuration.
    When: storage_bucket_public_access_block is called.
    Then: The full API response is returned under the shared bucket outputs prefix.
    """
    from GCP import storage_bucket_public_access_block

    response = {"name": "b1", "id": "b1", "iamConfiguration": {"publicAccessPrevention": "enforced"}}
    mock_storage = mocker.Mock()
    mock_storage.buckets.return_value.patch.return_value.execute.return_value = response

    result = storage_bucket_public_access_block(mock_storage, {"project_id": "p1", "bucket_name": "b1"})

    assert result.outputs_prefix == "GCP.Storage.Buckets"
    assert result.outputs_key_field == "name"
    assert result.outputs == response
    assert result.raw_response == response


# ---------------------------------------------------------------------------
# gcp-storage-bucket-object-upload
# ---------------------------------------------------------------------------
def test_storage_bucket_object_upload_success(mocker):
    """
    Given: An entry ID pointing to a War Room file and a target bucket/object.
    When: storage_bucket_object_upload is called.
    Then: It uploads the file via objects().insert and returns a confirmation.
    """
    from GCP import storage_bucket_object_upload

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.insert.return_value.execute.return_value = {"name": "o1", "bucket": "b1"}
    mocker.patch("GCP.demisto.getFilePath", return_value={"path": "/tmp/f", "name": "f.txt"})
    mocker.patch("GCP.MediaFileUpload", return_value=mocker.Mock())

    args = {"project_id": "p1", "bucket_name": "b1", "object_name": "o1", "entry_id": "1@1"}
    result = storage_bucket_object_upload(mock_storage, args)

    call_kwargs = mock_objects.insert.call_args[1]
    assert call_kwargs["bucket"] == "b1"
    assert call_kwargs["name"] == "o1"
    assert "f.txt was successfully uploaded" in result.readable_output
    assert result.outputs == {
        "GCP.Storage.Buckets(val.name && val.name == obj.name)": {
            "name": "b1",
            "Objects": [{"name": "o1", "bucket": "b1"}],
        }
    }


def test_storage_bucket_object_upload_with_acl(mocker):
    """
    Given: An upload with a predefined object ACL.
    When: storage_bucket_object_upload is called.
    Then: The predefinedAcl parameter is forwarded to objects().insert.
    """
    from GCP import storage_bucket_object_upload

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.insert.return_value.execute.return_value = {"name": "o1"}
    mocker.patch("GCP.demisto.getFilePath", return_value={"path": "/tmp/f", "name": "f.txt"})
    mocker.patch("GCP.MediaFileUpload", return_value=mocker.Mock())

    args = {
        "project_id": "p1",
        "bucket_name": "b1",
        "object_name": "o1",
        "entry_id": "1@1",
        "object_acl": "publicRead",
    }
    storage_bucket_object_upload(mock_storage, args)

    call_kwargs = mock_objects.insert.call_args[1]
    assert call_kwargs["predefinedAcl"] == "publicRead"


def test_storage_bucket_object_upload_api_error(mocker):
    """
    Given: A storage client whose insert raises an exception.
    When: storage_bucket_object_upload is called.
    Then: The exception propagates to the caller.
    """
    from GCP import storage_bucket_object_upload

    mock_storage = mocker.Mock()
    mock_storage.objects.return_value.insert.return_value.execute.side_effect = Exception("API Error")
    mocker.patch("GCP.demisto.getFilePath", return_value={"path": "/tmp/f", "name": "f.txt"})
    mocker.patch("GCP.MediaFileUpload", return_value=mocker.Mock())

    args = {"project_id": "p1", "bucket_name": "b1", "object_name": "o1", "entry_id": "1@1"}
    with pytest.raises(Exception, match="API Error"):
        storage_bucket_object_upload(mock_storage, args)


@pytest.mark.parametrize(
    "file_path_result",
    [
        {"name": "f.txt"},  # missing "path"
        {"path": "/tmp/f"},  # missing "name"
        {},  # empty entry
        None,  # entry could not be resolved at all
    ],
)
def test_storage_bucket_object_upload_missing_file_path_keys(mocker, file_path_result):
    """
    Given: A War Room entry that does not expose both a path and a name.
    When: storage_bucket_object_upload is called.
    Then: A DemistoException naming the entry ID is raised instead of an unhandled
          KeyError or TypeError.
    """
    from GCP import DemistoException, storage_bucket_object_upload

    mocker.patch("GCP.demisto.getFilePath", return_value=file_path_result)

    args = {"project_id": "p1", "bucket_name": "b1", "object_name": "o1", "entry_id": "1@1"}
    with pytest.raises(DemistoException, match="Failed to retrieve the file path or name for entry ID 1@1"):
        storage_bucket_object_upload(mocker.Mock(), args)


# ---------------------------------------------------------------------------
# gcp-storage-bucket-object-download
# ---------------------------------------------------------------------------
def test_storage_bucket_object_download_success(mocker):
    """
    Given: A bucket and object name.
    When: storage_bucket_object_download is called.
    Then: It streams the object and returns a fileResult with the resolved name.
    """
    from GCP import storage_bucket_object_download

    mock_storage = mocker.Mock()
    mock_storage.objects.return_value.get_media.return_value = mocker.Mock()

    mock_downloader = mocker.Mock()
    mock_downloader.next_chunk.return_value = (None, True)
    mocker.patch("GCP.MediaIoBaseDownload", return_value=mock_downloader)
    mock_file_result = mocker.patch("GCP.fileResult", return_value={"File": "o1"})

    result = storage_bucket_object_download(mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "dir/o1"})

    mock_storage.objects.return_value.get_media.assert_called_once_with(bucket="b1", object="dir/o1")
    # Default saved file name is the last path segment.
    assert mock_file_result.call_args[0][0] == "o1"
    assert result == {"File": "o1"}


def test_storage_bucket_object_download_custom_name(mocker):
    """
    Given: A bucket, object name, and explicit saved_file_name.
    When: storage_bucket_object_download is called.
    Then: The war room file entry is created with the provided saved_file_name.
    """
    from GCP import storage_bucket_object_download

    mock_storage = mocker.Mock()
    mock_storage.objects.return_value.get_media.return_value = mocker.Mock()

    mock_downloader = mocker.Mock()
    mock_downloader.next_chunk.return_value = (None, True)
    mocker.patch("GCP.MediaIoBaseDownload", return_value=mock_downloader)
    mock_file_result = mocker.patch("GCP.fileResult", return_value={"File": "custom.txt"})

    storage_bucket_object_download(
        mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "o1", "saved_file_name": "custom.txt"}
    )
    assert mock_file_result.call_args[0][0] == "custom.txt"


def test_storage_bucket_object_download_streams_until_done(mocker):
    """
    Given: An object that requires several chunks to download.
    When: storage_bucket_object_download is called.
    Then: next_chunk is called until it reports done, streaming into an in-memory buffer.
    """
    from GCP import storage_bucket_object_download

    mock_storage = mocker.Mock()
    mock_storage.objects.return_value.get_media.return_value = mocker.Mock()

    mock_downloader = mocker.Mock()
    mock_downloader.next_chunk.side_effect = [(None, False), (None, False), (None, True)]
    mock_media = mocker.patch("GCP.MediaIoBaseDownload", return_value=mock_downloader)
    mocker.patch("GCP.fileResult", return_value={"File": "o1"})

    storage_bucket_object_download(mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "o1"})

    assert mock_downloader.next_chunk.call_count == 3
    # The downloader streams into an in-memory BytesIO buffer, not a file on disk.
    assert isinstance(mock_media.call_args[0][0], io.BytesIO)


def test_storage_bucket_object_download_api_error(mocker):
    """
    Given: A storage client whose chunk download raises an exception.
    When: storage_bucket_object_download is called.
    Then: The exception propagates to the caller.
    """
    from GCP import storage_bucket_object_download

    mock_storage = mocker.Mock()
    mock_storage.objects.return_value.get_media.return_value = mocker.Mock()

    mock_downloader = mocker.Mock()
    mock_downloader.next_chunk.side_effect = Exception("API Error")
    mocker.patch("GCP.MediaIoBaseDownload", return_value=mock_downloader)

    with pytest.raises(Exception, match="API Error"):
        storage_bucket_object_download(mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "o1"})


@pytest.mark.parametrize(
    "saved_file_name, expected",
    [
        ("../../etc/passwd", "passwd"),
        ("..\\..\\windows\\system32\\evil.dll", "evil.dll"),
        ("/absolute/path/file.txt", "file.txt"),
        ("nested/dir/report.csv", "report.csv"),
    ],
)
def test_storage_bucket_object_download_sanitizes_saved_file_name(mocker, saved_file_name, expected):
    """
    Given: A saved_file_name containing path separators or traversal segments.
    When: storage_bucket_object_download is called.
    Then: Only the base name is used for the war room file entry, so a traversal path
          cannot influence the created file name.
    """
    from GCP import storage_bucket_object_download

    mock_storage = mocker.Mock()
    mock_storage.objects.return_value.get_media.return_value = mocker.Mock()

    mock_downloader = mocker.Mock()
    mock_downloader.next_chunk.return_value = (None, True)
    mocker.patch("GCP.MediaIoBaseDownload", return_value=mock_downloader)
    mock_file_result = mocker.patch("GCP.fileResult", return_value={"File": expected})

    storage_bucket_object_download(
        mock_storage,
        {"project_id": "p1", "bucket_name": "b1", "object_name": "o1", "saved_file_name": saved_file_name},
    )

    assert mock_file_result.call_args[0][0] == expected


def test_storage_bucket_object_download_stops_at_max_chunks(mocker):
    """
    Given: A downloader that never reports done.
    When: storage_bucket_object_download is called.
    Then: The loop stops at MAX_DOWNLOAD_CHUNKS and an error is raised instead of
          looping forever until the command times out.
    """
    from GCP import MAX_DOWNLOAD_CHUNKS, DemistoException, storage_bucket_object_download

    mock_storage = mocker.Mock()
    mock_storage.objects.return_value.get_media.return_value = mocker.Mock()

    mock_downloader = mocker.Mock()
    mock_downloader.next_chunk.return_value = (None, False)
    mocker.patch("GCP.MediaIoBaseDownload", return_value=mock_downloader)
    mock_file_result = mocker.patch("GCP.fileResult")

    with pytest.raises(DemistoException, match="maximum chunk limit"):
        storage_bucket_object_download(mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "o1"})

    assert mock_downloader.next_chunk.call_count == MAX_DOWNLOAD_CHUNKS
    mock_file_result.assert_not_called()


# ---------------------------------------------------------------------------
# gcp-storage-bucket-object-copy
# ---------------------------------------------------------------------------
def test_storage_bucket_object_copy_success(mocker):
    """
    Given: Source and destination bucket/object names.
    When: storage_bucket_object_copy is called.
    Then: It calls objects().copy with the correct parameters and returns outputs.
    """
    from GCP import storage_bucket_object_copy

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.copy.return_value.execute.return_value = {"name": "o2", "bucket": "dst"}

    args = {
        "project_id": "p1",
        "source_bucket_name": "src",
        "source_object_name": "o1",
        "destination_bucket_name": "dst",
        "destination_object_name": "o2",
    }
    result = storage_bucket_object_copy(mock_storage, args)

    call_kwargs = mock_objects.copy.call_args[1]
    assert call_kwargs["sourceBucket"] == "src"
    assert call_kwargs["sourceObject"] == "o1"
    assert call_kwargs["destinationBucket"] == "dst"
    assert call_kwargs["destinationObject"] == "o2"
    assert result.outputs == {
        "GCP.Storage.Buckets(val.name && val.name == obj.name)": {
            "name": "dst",
            "Objects": [{"name": "o2", "bucket": "dst"}],
        }
    }


def test_storage_bucket_object_copy_default_destination_name(mocker):
    """
    Given: No destination_object_name.
    When: storage_bucket_object_copy is called.
    Then: The destination object name defaults to the source object name.
    """
    from GCP import storage_bucket_object_copy

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.copy.return_value.execute.return_value = {"name": "o1", "bucket": "dst"}

    args = {
        "project_id": "p1",
        "source_bucket_name": "src",
        "source_object_name": "o1",
        "destination_bucket_name": "dst",
    }
    storage_bucket_object_copy(mock_storage, args)

    call_kwargs = mock_objects.copy.call_args[1]
    assert call_kwargs["destinationObject"] == "o1"


def test_storage_bucket_object_copy_api_error(mocker):
    """
    Given: A storage client whose copy raises an exception.
    When: storage_bucket_object_copy is called.
    Then: The exception propagates to the caller.
    """
    from GCP import storage_bucket_object_copy

    mock_storage = mocker.Mock()
    mock_storage.objects.return_value.copy.return_value.execute.side_effect = Exception("API Error")

    args = {
        "project_id": "p1",
        "source_bucket_name": "src",
        "source_object_name": "o1",
        "destination_bucket_name": "dst",
    }
    with pytest.raises(Exception, match="API Error"):
        storage_bucket_object_copy(mock_storage, args)


# ---------------------------------------------------------------------------
# gcp-storage-bucket-object-delete
# ---------------------------------------------------------------------------
def test_storage_bucket_object_delete_success(mocker):
    """
    Given: A bucket and object name.
    When: storage_bucket_object_delete is called.
    Then: It calls objects().delete with the bucket/object and returns a confirmation.
    """
    from GCP import storage_bucket_object_delete

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.delete.return_value.execute.return_value = ""

    result = storage_bucket_object_delete(mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "o1"})

    call_kwargs = mock_objects.delete.call_args[1]
    assert call_kwargs["bucket"] == "b1"
    assert call_kwargs["object"] == "o1"
    assert "generation" not in call_kwargs
    assert "o1 was successfully deleted" in result.readable_output


def test_storage_bucket_object_delete_with_generation(mocker):
    """
    Given: A bucket, object name, and generation.
    When: storage_bucket_object_delete is called.
    Then: The generation is forwarded to objects().delete.
    """
    from GCP import storage_bucket_object_delete

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.delete.return_value.execute.return_value = ""

    storage_bucket_object_delete(
        mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "o1", "generation": "12345"}
    )

    call_kwargs = mock_objects.delete.call_args[1]
    assert call_kwargs["generation"] == 12345


def test_storage_bucket_object_delete_api_error(mocker):
    """
    Given: A storage client whose delete raises an exception.
    When: storage_bucket_object_delete is called.
    Then: The exception propagates to the caller.
    """
    from GCP import storage_bucket_object_delete

    mock_storage = mocker.Mock()
    mock_storage.objects.return_value.delete.return_value.execute.side_effect = Exception("API Error")

    with pytest.raises(Exception, match="API Error"):
        storage_bucket_object_delete(mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "o1"})


# ---------------------------------------------------------------------------
# _delete_all_bucket_objects helper
# ---------------------------------------------------------------------------
def test_delete_all_bucket_objects_paginates(mocker):
    """
    Given: A bucket whose object listing spans two pages.
    When: _delete_all_bucket_objects is called.
    Then: It follows nextPageToken and deletes every object on every page.
    """
    from GCP import _delete_all_bucket_objects

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.list.return_value.execute.side_effect = [
        {"items": [{"name": "o1", "generation": "1"}], "nextPageToken": "tok"},
        {"items": [{"name": "o2", "generation": "2"}]},
    ]

    deleted = _delete_all_bucket_objects(mock_storage, "b1")

    assert deleted == 2
    assert mock_objects.list.call_count == 2
    # The first page request has no page token, the second one carries it.
    assert "pageToken" not in mock_objects.list.call_args_list[0][1]
    assert mock_objects.list.call_args_list[1][1]["pageToken"] == "tok"
    # All generations are requested so versioned objects are removed too.
    assert mock_objects.list.call_args_list[0][1]["versions"] is True


def test_delete_all_bucket_objects_empty_bucket(mocker):
    """
    Given: A bucket with no objects.
    When: _delete_all_bucket_objects is called.
    Then: Nothing is deleted and zero is returned.
    """
    from GCP import _delete_all_bucket_objects

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.list.return_value.execute.return_value = {}

    assert _delete_all_bucket_objects(mock_storage, "b1") == 0
    mock_objects.delete.assert_not_called()


def test_delete_all_bucket_objects_stops_at_max_pages(mocker):
    """
    Given: A listing API that always returns another nextPageToken.
    When: _delete_all_bucket_objects is called.
    Then: It stops after MAX_OBJECT_LIST_PAGES pages and raises an informative error because
          the bucket still contains objects and therefore cannot be deleted.
    """
    from GCP import MAX_OBJECT_LIST_PAGES, DemistoException, _delete_all_bucket_objects

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.list.return_value.execute.return_value = {
        "items": [{"name": "o1", "generation": "1"}],
        "nextPageToken": "always-more",
    }

    with pytest.raises(DemistoException, match="Reached the maximum page limit"):
        _delete_all_bucket_objects(mock_storage, "b1")

    assert mock_objects.list.call_count == MAX_OBJECT_LIST_PAGES


def test_delete_all_bucket_objects_raises_on_object_delete_failure(mocker):
    """
    Given: A bucket with two objects where deleting the first object fails.
    When: _delete_all_bucket_objects is called.
    Then: A DemistoException is raised summarizing the failed object name and how many objects
          were successfully deleted, since the bucket cannot be deleted while it holds objects.
    """
    from GCP import DemistoException, _delete_all_bucket_objects

    mock_storage = mocker.Mock()
    mock_objects = mocker.Mock()
    mock_storage.objects.return_value = mock_objects
    mock_objects.list.return_value.execute.return_value = {
        "items": [{"name": "o1", "generation": "1"}, {"name": "o2", "generation": "2"}]
    }
    mock_objects.delete.return_value.execute.side_effect = [Exception("retention hold"), None]

    with pytest.raises(DemistoException, match="Failed to delete 1 object.*o1.*1 object.*successfully deleted"):
        _delete_all_bucket_objects(mock_storage, "b1")


# ---------------------------------------------------------------------------
# gcp-storage-bucket-object-policy-delete
# ---------------------------------------------------------------------------
def test_storage_bucket_object_policy_delete_success(mocker):
    """
    Given: A bucket, object, and entity.
    When: storage_bucket_object_policy_delete is called.
    Then: It calls objectAccessControls().delete and returns a confirmation.
    """
    from GCP import storage_bucket_object_policy_delete

    mock_storage = mocker.Mock()
    mock_oac = mocker.Mock()
    mock_storage.objectAccessControls.return_value = mock_oac
    mock_oac.delete.return_value.execute.return_value = ""
    mocker.patch("GCP._is_ubla_enabled", return_value=False)

    result = storage_bucket_object_policy_delete(
        mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "o1", "entity": "allUsers"}
    )

    call_kwargs = mock_oac.delete.call_args[1]
    assert call_kwargs["bucket"] == "b1"
    assert call_kwargs["object"] == "o1"
    assert call_kwargs["entity"] == "allUsers"
    assert "generation" not in call_kwargs
    assert "Removed entity allUsers" in result.readable_output


def test_storage_bucket_object_policy_delete_with_generation(mocker):
    """
    Given: A bucket, object, entity, and generation.
    When: storage_bucket_object_policy_delete is called.
    Then: The generation is forwarded to objectAccessControls().delete.
    """
    from GCP import storage_bucket_object_policy_delete

    mock_storage = mocker.Mock()
    mock_oac = mocker.Mock()
    mock_storage.objectAccessControls.return_value = mock_oac
    mock_oac.delete.return_value.execute.return_value = ""
    mocker.patch("GCP._is_ubla_enabled", return_value=False)

    storage_bucket_object_policy_delete(
        mock_storage,
        {"project_id": "p1", "bucket_name": "b1", "object_name": "o1", "entity": "allUsers", "generation": "999"},
    )

    call_kwargs = mock_oac.delete.call_args[1]
    assert call_kwargs["generation"] == 999


def test_storage_bucket_object_policy_delete_ubla_enabled(mocker):
    """
    Given: A bucket with Uniform Bucket-Level Access enabled.
    When: storage_bucket_object_policy_delete is called.
    Then: It short-circuits with guidance and never calls the object ACL API.
    """
    from GCP import storage_bucket_object_policy_delete

    mock_storage = mocker.Mock()
    mock_oac = mocker.Mock()
    mock_storage.objectAccessControls.return_value = mock_oac
    mocker.patch("GCP._is_ubla_enabled", return_value=True)

    result = storage_bucket_object_policy_delete(
        mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "o1", "entity": "allUsers"}
    )

    mock_oac.delete.assert_not_called()
    assert "Uniform Bucket-Level Access (UBLA) is enabled" in result.readable_output
    assert "gcp-storage-bucket-policy-delete" in result.readable_output


def test_storage_bucket_object_policy_delete_ubla_error_response(mocker):
    """
    Given: A bucket whose ACL delete fails with a UBLA-related error.
    When: storage_bucket_object_policy_delete is called.
    Then: The UBLA guidance is returned instead of raising.
    """
    from googleapiclient.errors import HttpError

    from GCP import storage_bucket_object_policy_delete

    mock_storage = mocker.Mock()
    ubla_error = HttpError(resp=MagicMock(status=400), content=b"uniform bucket-level access")
    mock_storage.objectAccessControls.return_value.delete.return_value.execute.side_effect = ubla_error
    mocker.patch("GCP._is_ubla_enabled", return_value=False)
    mocker.patch("GCP._is_ubla_error", return_value=True)

    result = storage_bucket_object_policy_delete(
        mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "o1", "entity": "allUsers"}
    )

    assert "Uniform Bucket-Level Access (UBLA) is enabled" in result.readable_output


def test_storage_bucket_object_policy_delete_api_error(mocker):
    """
    Given: A storage client whose delete raises a non-UBLA exception.
    When: storage_bucket_object_policy_delete is called.
    Then: The exception propagates to the caller.
    """
    from GCP import storage_bucket_object_policy_delete

    mock_storage = mocker.Mock()
    mock_storage.objectAccessControls.return_value.delete.return_value.execute.side_effect = Exception("API Error")
    mocker.patch("GCP._is_ubla_enabled", return_value=False)

    with pytest.raises(Exception, match="API Error"):
        storage_bucket_object_policy_delete(
            mock_storage, {"project_id": "p1", "bucket_name": "b1", "object_name": "o1", "entity": "allUsers"}
        )


# ---------------------------------------------------------------------------
# Cloud KMS - migrated from the legacy Google Key Management Service pack.
# ---------------------------------------------------------------------------


def _mock_kms_client(mocker):
    """Builds a mocked Cloud KMS client, to be passed to the KMS command handlers as their ``client``.

    Returns:
        tuple: (kms_client_mock, crypto_keys_mock, crypto_key_versions_mock, key_rings_mock)
    """
    kms_client = mocker.MagicMock()
    key_rings = kms_client.projects.return_value.locations.return_value.keyRings.return_value
    crypto_keys = key_rings.cryptoKeys.return_value
    crypto_key_versions = crypto_keys.cryptoKeyVersions.return_value
    return kms_client, crypto_keys, crypto_key_versions, key_rings


@pytest.mark.parametrize(
    "command_name, handler_name, permissions",
    [
        ("gcp-kms-key-rings-list", "kms_key_rings_list", ["cloudkms.keyRings.list"]),
        ("gcp-kms-keys-list", "kms_keys_list", ["cloudkms.cryptoKeys.list"]),
        ("gcp-kms-keys-list-all", "kms_keys_list_all", ["cloudkms.keyRings.list", "cloudkms.cryptoKeys.list"]),
        ("gcp-kms-key-get", "kms_key_get", ["cloudkms.cryptoKeys.get"]),
        ("gcp-kms-key-create", "kms_key_create", ["cloudkms.cryptoKeys.create"]),
        ("gcp-kms-key-update", "kms_key_update", ["cloudkms.cryptoKeys.update"]),
        (
            "gcp-kms-key-version-enable",
            "kms_key_version_enable",
            ["cloudkms.cryptoKeyVersions.update", "cloudkms.cryptoKeys.get"],
        ),
        (
            "gcp-kms-key-version-disable",
            "kms_key_version_disable",
            ["cloudkms.cryptoKeyVersions.update", "cloudkms.cryptoKeys.get"],
        ),
        (
            "gcp-kms-key-version-destroy",
            "kms_key_version_destroy",
            ["cloudkms.cryptoKeyVersions.destroy", "cloudkms.cryptoKeys.get"],
        ),
        (
            "gcp-kms-key-version-restore",
            "kms_key_version_restore",
            ["cloudkms.cryptoKeyVersions.restore", "cloudkms.cryptoKeys.get"],
        ),
        ("gcp-kms-public-key-get", "kms_public_key_get", ["cloudkms.cryptoKeyVersions.viewPublicKey"]),
        ("gcp-kms-symmetric-encrypt", "kms_symmetric_encrypt", ["cloudkms.cryptoKeyVersions.useToEncrypt"]),
        ("gcp-kms-symmetric-decrypt", "kms_symmetric_decrypt", ["cloudkms.cryptoKeyVersions.useToDecrypt"]),
        ("gcp-kms-asymmetric-encrypt", "kms_asymmetric_encrypt", ["cloudkms.cryptoKeyVersions.viewPublicKey"]),
        ("gcp-kms-asymmetric-decrypt", "kms_asymmetric_decrypt", ["cloudkms.cryptoKeyVersions.useToDecrypt"]),
    ],
)
def test_kms_commands_are_registered(command_name, handler_name, permissions):
    """
    Given: A Cloud KMS command that was migrated to the new architecture.
    When: Looking it up in the GCPIntegration registry, in COMMANDS_MAPPING and in COMMAND_REQUIREMENTS.
    Then: It is registered as a non-polling handler, is no longer in COMMANDS_MAPPING, resolves to the KMS service,
          and keeps exactly the permissions it declared before the migration.
    """
    import GCP
    from GCP import COMMAND_REQUIREMENTS, COMMANDS_MAPPING, GCPIntegration, GCPServices

    assert GCPIntegration._registry[command_name] == (getattr(GCP, handler_name), False)
    assert command_name not in COMMANDS_MAPPING
    assert GCPIntegration._resolve_service(command_name) == GCPServices.KMS
    assert COMMAND_REQUIREMENTS[command_name] == (GCPServices.KMS, permissions)


def test_kms_key_rings_list_success(mocker):
    """
    Given: A project whose global location holds a single key ring.
    When: kms_key_rings_list is called.
    Then: The key rings are listed for the requested location and returned under GCP.KMS.KeyRings,
          with the API response enriched by the identifying fields.
    """
    from GCP import kms_key_rings_list

    kms_client, _, _, key_rings = _mock_kms_client(mocker)
    key_rings.list.return_value.execute.return_value = {
        "keyRings": [
            {
                "name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring",
                "createTime": "2024-01-01T00:00:00Z",
            }
        ]
    }

    result = kms_key_rings_list(kms_client, {"project_id": "mock_project_id", "location": "global"})

    key_rings.list.assert_called_once_with(parent="projects/mock_project_id/locations/global", pageSize=50)
    entry = result.outputs["GCP.KMS.KeyRings(val.ResourceName && val.ResourceName == obj.ResourceName)"][0]
    assert entry == {
        "name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring",
        "createTime": "2024-01-01T00:00:00Z",
        "Name": "mock_key_ring",
        "ResourceName": "projects/mock_project_id/locations/global/keyRings/mock_key_ring",
        "Project": "mock_project_id",
        "Location": "global",
    }


def test_kms_key_rings_list_forwards_page_token_and_returns_next_token(mocker):
    """
    Given: A single-location request that supplies a page token and whose response is paginated.
    When: kms_key_rings_list is called.
    Then: The token is forwarded to the API and the next page token is returned in the context.
    """
    from GCP import kms_key_rings_list

    kms_client, _, _, key_rings = _mock_kms_client(mocker)
    key_rings.list.return_value.execute.return_value = {
        "keyRings": [{"name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring"}],
        "nextPageToken": "next_token",
    }

    result = kms_key_rings_list(kms_client, {"project_id": "mock_project_id", "page_token": "prev_token", "limit": "10"})

    key_rings.list.assert_called_once_with(
        parent="projects/mock_project_id/locations/global", pageSize=10, pageToken="prev_token"
    )
    assert result.outputs["GCP.KMS(true)"] == {"KeyRingsNextToken": "next_token"}


def test_kms_key_rings_list_all_locations_ignores_page_token(mocker):
    """
    Given: The all_locations flag is enabled together with a page token.
    When: kms_key_rings_list is called.
    Then: The token is not forwarded, because a page token is only valid for the location that issued it.
    """
    from GCP import kms_key_rings_list

    kms_client, _, _, key_rings = _mock_kms_client(mocker)
    key_rings.list.return_value.execute.return_value = {
        "keyRings": [{"name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring"}],
        "nextPageToken": "next_token",
    }

    result = kms_key_rings_list(
        kms_client, {"project_id": "mock_project_id", "all_locations": "true", "page_token": "prev_token"}
    )

    assert all("pageToken" not in call.kwargs for call in key_rings.list.call_args_list)
    assert "GCP.KMS(true)" not in result.outputs


def test_kms_key_rings_list_all_locations_reports_truncation(mocker):
    """
    Given: An all-locations sweep where a location returns more key rings than the limit.
    When: kms_key_rings_list is called.
    Then: The omission is surfaced in the output, since the page token cannot be forwarded.
    """
    from GCP import kms_key_rings_list

    kms_client, _, _, key_rings = _mock_kms_client(mocker)
    key_rings.list.return_value.execute.return_value = {
        "keyRings": [{"name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring"}],
        "nextPageToken": "next_token",
    }

    result = kms_key_rings_list(kms_client, {"project_id": "mock_project_id", "all_locations": "true", "limit": "1"})

    assert "Some results were omitted" in result.readable_output


def test_kms_key_rings_list_all_locations_no_truncation_notice_when_complete(mocker):
    """
    Given: An all-locations sweep where no location returns a next page token.
    When: kms_key_rings_list is called.
    Then: No truncation notice is shown.
    """
    from GCP import kms_key_rings_list

    kms_client, _, _, key_rings = _mock_kms_client(mocker)
    key_rings.list.return_value.execute.return_value = {
        "keyRings": [{"name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring"}],
    }

    result = kms_key_rings_list(kms_client, {"project_id": "mock_project_id", "all_locations": "true"})

    assert "Some results were omitted" not in result.readable_output


def test_kms_key_rings_list_all_locations_sweeps_every_location(mocker):
    """
    Given: The all_locations flag is enabled.
    When: kms_key_rings_list is called.
    Then: Every supported KMS location is queried instead of only the requested one.
    """
    from GCP import KMS_ALL_LOCATIONS, kms_key_rings_list

    kms_client, _, _, key_rings = _mock_kms_client(mocker)
    key_rings.list.return_value.execute.return_value = {"keyRings": []}

    result = kms_key_rings_list(kms_client, {"project_id": "mock_project_id", "all_locations": "true"})

    assert key_rings.list.call_count == len(KMS_ALL_LOCATIONS)
    assert result.readable_output == "No KMS key rings found."


def test_kms_key_rings_list_no_results(mocker):
    """
    Given: A location that holds no key rings.
    When: kms_key_rings_list is called.
    Then: A no-results message is returned instead of an empty table.
    """
    from GCP import kms_key_rings_list

    kms_client, _, _, key_rings = _mock_kms_client(mocker)
    key_rings.list.return_value.execute.return_value = {}

    result = kms_key_rings_list(kms_client, {"project_id": "mock_project_id"})

    assert result.readable_output == "No KMS key rings found."


def test_kms_keys_list_success_with_filter_and_paging(mocker):
    """
    Given: A key ring holding one enabled crypto key and a next page token.
    When: kms_keys_list is called with a key_state filter and a page token.
    Then: The filter and token reach the API and the next page token is exposed in the outputs.
    """
    from GCP import kms_keys_list

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.list.return_value.execute.return_value = {
        "cryptoKeys": [
            {
                "name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key",
                "purpose": "ENCRYPT_DECRYPT",
                "createTime": "2024-01-01T00:00:00Z",
            }
        ],
        "nextPageToken": "mock_next_page_token",
    }

    args = {
        "project_id": "mock_project_id",
        "location": "global",
        "key_ring": "mock_key_ring",
        "key_state": "ENABLED",
        "page_token": "mock_page_token",
    }
    result = kms_keys_list(kms_client, args)

    crypto_keys.list.assert_called_once_with(
        parent="projects/mock_project_id/locations/global/keyRings/mock_key_ring",
        pageSize=50,
        filter="primary.state=ENABLED",
        pageToken="mock_page_token",
    )
    keys = result.outputs["GCP.KMS.CryptoKeys(val.ResourceName && val.ResourceName == obj.ResourceName)"]
    assert keys[0]["Name"] == "mock_crypto_key"
    assert keys[0]["KeyRing"] == "mock_key_ring"
    assert result.outputs["GCP.KMS(true)"]["CryptoKeysNextToken"] == "mock_next_page_token"


def test_kms_keys_list_no_results(mocker):
    """
    Given: A key ring that holds no crypto keys.
    When: kms_keys_list is called.
    Then: A no-results message is returned.
    """
    from GCP import kms_keys_list

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.list.return_value.execute.return_value = {}

    result = kms_keys_list(kms_client, {"project_id": "mock_project_id", "key_ring": "mock_key_ring"})

    assert result.readable_output == "No KMS crypto keys found."


def test_kms_keys_list_invalid_limit_raises(mocker):
    """
    Given: A limit above the accepted range.
    When: kms_keys_list is called.
    Then: A DemistoException is raised by the shared limit validation.
    """
    from CommonServerPython import DemistoException
    from GCP import kms_keys_list

    kms_client, _, _, _ = _mock_kms_client(mocker)

    with pytest.raises(DemistoException, match="acceptable values of the argument limit"):
        kms_keys_list(kms_client, {"project_id": "mock_project_id", "key_ring": "mock_key_ring", "limit": "501"})


def test_kms_keys_list_all_walks_key_rings(mocker):
    """
    Given: A location holding one key ring with one crypto key.
    When: kms_keys_list_all is called.
    Then: The key ring is enumerated and its crypto keys are attributed to that key ring.
    """
    from GCP import kms_keys_list_all

    kms_client, crypto_keys, _, key_rings = _mock_kms_client(mocker)
    key_rings.list.return_value.execute.return_value = {
        "keyRings": [{"name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring"}]
    }
    crypto_keys.list.return_value.execute.return_value = {
        "cryptoKeys": [
            {
                "name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key",
                "purpose": "ENCRYPT_DECRYPT",
            }
        ]
    }

    result = kms_keys_list_all(kms_client, {"project_id": "mock_project_id", "location": "global"})

    assert result.outputs_prefix == "GCP.KMS.CryptoKeys"
    assert result.outputs[0]["KeyRing"] == "mock_key_ring"
    assert result.outputs[0]["Name"] == "mock_crypto_key"


def test_kms_keys_list_all_reports_truncation(mocker):
    """
    Given: A key ring whose crypto key listing is paginated, so results are incomplete.
    When: kms_keys_list_all is called.
    Then: The readable output warns that results were omitted, because this aggregated
          command cannot expose a single usable page token.
    """
    from GCP import kms_keys_list_all

    kms_client, crypto_keys, _, key_rings = _mock_kms_client(mocker)
    key_rings.list.return_value.execute.return_value = {
        "keyRings": [{"name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring"}]
    }
    crypto_keys.list.return_value.execute.return_value = {
        "cryptoKeys": [{"name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key"}],
        "nextPageToken": "omitted_page",
    }

    result = kms_keys_list_all(kms_client, {"project_id": "mock_project_id", "location": "global"})

    assert "Some results were omitted" in result.readable_output
    assert "gcp-kms-keys-list" in result.readable_output


def test_kms_keys_list_all_no_truncation_notice_when_complete(mocker):
    """
    Given: A key ring whose crypto key listing fits in a single page.
    When: kms_keys_list_all is called.
    Then: No truncation notice is shown.
    """
    from GCP import kms_keys_list_all

    kms_client, crypto_keys, _, key_rings = _mock_kms_client(mocker)
    key_rings.list.return_value.execute.return_value = {
        "keyRings": [{"name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring"}]
    }
    crypto_keys.list.return_value.execute.return_value = {
        "cryptoKeys": [{"name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key"}]
    }

    result = kms_keys_list_all(kms_client, {"project_id": "mock_project_id", "location": "global"})

    assert "Some results were omitted" not in result.readable_output


def test_kms_keys_list_all_no_results(mocker):
    """
    Given: A location that holds no key rings at all.
    When: kms_keys_list_all is called.
    Then: A no-results message is returned.
    """
    from GCP import kms_keys_list_all

    kms_client, _, _, key_rings = _mock_kms_client(mocker)
    key_rings.list.return_value.execute.return_value = {}

    result = kms_keys_list_all(kms_client, {"project_id": "mock_project_id"})

    assert result.readable_output == "No KMS crypto keys found."


def test_kms_key_get_success(mocker):
    """
    Given: A crypto key that has a primary crypto key version.
    When: kms_key_get is called.
    Then: The key is fetched by its full resource name and normalized into the KMS context.
    """
    from GCP import kms_key_get

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    key_name = "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key"
    crypto_keys.get.return_value.execute.return_value = {
        "name": key_name,
        "purpose": "ENCRYPT_DECRYPT",
        "createTime": "2024-01-01T00:00:00Z",
        "versionTemplate": {"protectionLevel": "SOFTWARE", "algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"},
        "primary": {"name": f"{key_name}/cryptoKeyVersions/1", "state": "ENABLED"},
    }

    args = {
        "project_id": "mock_project_id",
        "location": "global",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_crypto_key",
    }
    result = kms_key_get(kms_client, args)

    crypto_keys.get.assert_called_once_with(name=key_name)
    assert result.outputs_prefix == "GCP.KMS.CryptoKeys"
    assert result.outputs["Name"] == "mock_crypto_key"
    assert result.outputs["ResourceName"] == key_name
    assert result.outputs["primary"]["state"] == "ENABLED"
    assert result.outputs["versionTemplate"]["algorithm"] == "GOOGLE_SYMMETRIC_ENCRYPTION"


def test_kms_key_get_asymmetric_key_without_primary_version(mocker):
    """
    Given: An asymmetric crypto key, which the API returns without a primary version.
    When: kms_key_get is called.
    Then: The context omits the primary version instead of emitting an empty object.
    """
    from GCP import kms_key_get

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.get.return_value.execute.return_value = {
        "name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_asym_key",
        "purpose": "ASYMMETRIC_DECRYPT",
    }

    args = {"project_id": "mock_project_id", "key_ring": "mock_key_ring", "crypto_key": "mock_asym_key"}
    result = kms_key_get(kms_client, args)

    assert "primary" not in result.outputs


def test_kms_key_get_permission_error_is_handled(mocker):
    """
    Given: The API rejects the request with a 403 permission error.
    When: The raised HttpError is routed through handle_permission_error, as main() does.
    Then: The missing permission is reported through the structured permission error flow.
    """
    import GCP
    from googleapiclient.errors import HttpError

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    resp = mocker.MagicMock()
    resp.status = 403
    resp.get.return_value = "application/json"
    content = json.dumps({"error": {"message": "Permission 'cloudkms.cryptoKeys.get' denied on resource."}}).encode()
    crypto_keys.get.return_value.execute.side_effect = HttpError(resp=resp, content=content)
    mock_report = mocker.patch("GCPCOOCApiModule.return_multiple_permissions_error")

    args = {"project_id": "mock_project_id", "key_ring": "mock_key_ring", "crypto_key": "mock_crypto_key"}

    with pytest.raises(HttpError) as raised:
        GCP.kms_key_get(kms_client, args)

    GCP.GCPIntegration.handle_permission_error(raised.value, "mock_project_id", "gcp-kms-key-get")

    reported = mock_report.call_args[0][0]
    assert reported[0]["name"] == "cloudkms.cryptoKeys.get"
    assert reported[0]["account_id"] == "mock_project_id"


def test_kms_key_create_builds_request(mocker):
    """
    Given: Arguments describing a new symmetric crypto key.
    When: kms_key_create is called.
    Then: The create request carries the parent, key ID and a body without empty fields.
    """
    from GCP import kms_key_create

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.create.return_value.execute.return_value = {
        "name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_new_key",
        "purpose": "ENCRYPT_DECRYPT",
    }

    args = {
        "project_id": "mock_project_id",
        "location": "global",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_new_key",
        "purpose": "ENCRYPT_DECRYPT",
        "rotation_period": "7776000s",
        "next_rotation_time": "2030-01-01T00:00:00Z",
        "algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION",
        "protection_level": "SOFTWARE",
    }
    result = kms_key_create(kms_client, args)

    call_kwargs = crypto_keys.create.call_args[1]
    assert call_kwargs["parent"] == "projects/mock_project_id/locations/global/keyRings/mock_key_ring"
    assert call_kwargs["cryptoKeyId"] == "mock_new_key"
    assert call_kwargs["skipInitialVersionCreation"] is False
    assert call_kwargs["body"]["purpose"] == "ENCRYPT_DECRYPT"
    assert call_kwargs["body"]["rotationPeriod"] == "7776000s"
    assert call_kwargs["body"]["versionTemplate"]["algorithm"] == "GOOGLE_SYMMETRIC_ENCRYPTION"
    assert result.outputs_prefix == "GCP.KMS.CryptoKeys"
    assert "created successfully" in result.readable_output


def test_kms_key_create_skip_initial_version(mocker):
    """
    Given: skip_initial_version_creation is enabled.
    When: kms_key_create is called.
    Then: The flag is forwarded to the API as a boolean.
    """
    from GCP import kms_key_create

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.create.return_value.execute.return_value = {"name": "mock_name", "purpose": "ASYMMETRIC_DECRYPT"}

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_new_key",
        "purpose": "ASYMMETRIC_DECRYPT",
        "skip_initial_version_creation": "true",
    }
    kms_key_create(kms_client, args)

    assert crypto_keys.create.call_args[1]["skipInitialVersionCreation"] is True


def test_kms_key_create_purpose_algorithm_mismatch_raises(mocker):
    """
    Given: A purpose and a versionTemplate algorithm that are incompatible (an encrypt/decrypt
        purpose paired with a signing algorithm).
    When: kms_key_create is called and the API rejects the combination with a 400 error.
    Then: The HttpError propagates so main() can route it, and the algorithm was sent to the API.
    """
    from googleapiclient.errors import HttpError

    from GCP import kms_key_create

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    resp = mocker.MagicMock()
    resp.status = 400
    resp.get.return_value = "application/json"
    content = json.dumps(
        {"error": {"message": "Algorithm RSA_SIGN_PSS_2048_SHA256 is not valid for purpose ENCRYPT_DECRYPT."}}
    ).encode()
    crypto_keys.create.return_value.execute.side_effect = HttpError(resp=resp, content=content)

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_new_key",
        "purpose": "ENCRYPT_DECRYPT",
        "algorithm": "RSA_SIGN_PSS_2048_SHA256",
    }

    with pytest.raises(HttpError):
        kms_key_create(kms_client, args)

    sent_body = crypto_keys.create.call_args[1]["body"]
    assert sent_body["purpose"] == "ENCRYPT_DECRYPT"
    assert sent_body["versionTemplate"]["algorithm"] == "RSA_SIGN_PSS_2048_SHA256"


@pytest.mark.parametrize(
    "supplied, expected",
    [
        ("2024-10-02T15:01:23Z", "2024-10-02T15:01:23Z"),
        # A non-UTC offset must be normalized to UTC before being sent.
        ("2024-10-02T17:01:23+02:00", "2024-10-02T15:01:23Z"),
    ],
)
def test_kms_parse_rotation_time_normalizes_to_rfc3339_utc(supplied, expected):
    """
    Given: An absolute rotation timestamp, with or without a UTC offset.
    When: _kms_parse_rotation_time is called.
    Then: The value is returned as an RFC 3339 UTC timestamp.
    """
    from GCP import _kms_parse_rotation_time

    assert _kms_parse_rotation_time(supplied) == expected


def test_kms_parse_rotation_time_accepts_relative_expression():
    """
    Given: A relative rotation time such as "in 30 days".
    When: _kms_parse_rotation_time is called.
    Then: It is resolved into an absolute RFC 3339 UTC timestamp.
    """
    from GCP import _kms_parse_rotation_time

    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", _kms_parse_rotation_time("in 30 days") or "")


def test_kms_parse_rotation_time_without_value_returns_none():
    """
    Given: No rotation time.
    When: _kms_parse_rotation_time is called.
    Then: None is returned so the field is omitted from the request.
    """
    from GCP import _kms_parse_rotation_time

    assert _kms_parse_rotation_time(None) is None


def test_kms_parse_rotation_time_invalid_value_raises():
    """
    Given: A value that cannot be parsed as a date.
    When: _kms_parse_rotation_time is called.
    Then: A ValueError is raised instead of forwarding the bad value to the API.
    """
    from GCP import _kms_parse_rotation_time

    with pytest.raises(ValueError):
        _kms_parse_rotation_time("not a date")


def test_kms_key_create_parses_relative_rotation_time(mocker):
    """
    Given: A relative next_rotation_time.
    When: kms_key_create is called.
    Then: An absolute RFC 3339 timestamp is sent to the API rather than the raw expression.
    """
    from GCP import kms_key_create

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.create.return_value.execute.return_value = {"name": "mock_name"}

    kms_key_create(
        kms_client,
        {
            "project_id": "mock_project_id",
            "key_ring": "mock_key_ring",
            "crypto_key": "mock_new_key",
            "next_rotation_time": "in 30 days",
        },
    )

    sent = crypto_keys.create.call_args[1]["body"]["nextRotationTime"]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", sent)


def test_kms_key_update_parses_relative_rotation_time(mocker):
    """
    Given: A relative next_rotation_time.
    When: kms_key_update is called.
    Then: An absolute RFC 3339 timestamp is sent and the update mask includes the field.
    """
    from GCP import kms_key_update

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.patch.return_value.execute.return_value = {"name": "mock_name"}

    kms_key_update(
        kms_client,
        {
            "project_id": "mock_project_id",
            "key_ring": "mock_key_ring",
            "crypto_key": "mock_crypto_key",
            "next_rotation_time": "in 30 days",
        },
    )

    call_kwargs = crypto_keys.patch.call_args[1]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", call_kwargs["body"]["nextRotationTime"])
    assert "nextRotationTime" in call_kwargs["updateMask"]


def test_kms_key_update_builds_update_mask(mocker):
    """
    Given: A subset of the mutable crypto key fields.
    When: kms_key_update is called.
    Then: Only the supplied fields are sent and the update mask lists exactly those fields.
    """
    from GCP import kms_key_update

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.patch.return_value.execute.return_value = {
        "name": "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key",
        "purpose": "ENCRYPT_DECRYPT",
    }

    args = {
        "project_id": "mock_project_id",
        "location": "global",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_crypto_key",
        "labels": "key=env,value=test",
        "rotation_period": "7776000s",
    }
    result = kms_key_update(kms_client, args)

    call_kwargs = crypto_keys.patch.call_args[1]
    assert call_kwargs["updateMask"] == "labels,rotationPeriod"
    assert call_kwargs["body"]["labels"] == {"env": "test"}
    assert call_kwargs["body"]["rotationPeriod"] == "7776000s"
    assert "nextRotationTime" not in call_kwargs["body"]
    assert result.outputs_prefix == "GCP.KMS.CryptoKeys"


def test_kms_key_update_without_updatable_field_raises(mocker):
    """
    Given: No updatable field is supplied.
    When: kms_key_update is called.
    Then: A DemistoException is raised before any API call is made.
    """
    from CommonServerPython import DemistoException
    from GCP import kms_key_update

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    args = {"project_id": "mock_project_id", "key_ring": "mock_key_ring", "crypto_key": "mock_crypto_key"}

    with pytest.raises(DemistoException, match="No updatable field was provided"):
        kms_key_update(kms_client, args)

    crypto_keys.patch.assert_not_called()


def test_kms_key_version_disable_explicit_version(mocker):
    """
    Given: An explicit crypto key version.
    When: kms_key_version_disable is called.
    Then: The version is patched to DISABLED without resolving the primary version first.
    """
    from GCP import kms_key_version_disable

    kms_client, crypto_keys, crypto_key_versions, _ = _mock_kms_client(mocker)
    version_name = (
        "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key/cryptoKeyVersions/2"
    )
    crypto_key_versions.patch.return_value.execute.return_value = {"name": version_name, "state": "DISABLED"}

    args = {
        "project_id": "mock_project_id",
        "location": "global",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_crypto_key",
        "crypto_key_version": "2",
    }
    result = kms_key_version_disable(kms_client, args)

    crypto_keys.get.assert_not_called()
    crypto_key_versions.patch.assert_called_once_with(name=version_name, updateMask="state", body={"state": "DISABLED"})
    assert result.outputs_prefix == "GCP.KMS.CryptoKeyVersions"
    assert "has been set to DISABLED" in result.readable_output


def test_kms_key_version_enable_defaults_to_primary_version(mocker):
    """
    Given: The crypto key version is left as the default keyword.
    When: kms_key_version_enable is called.
    Then: The key's primary crypto key version is resolved and patched to ENABLED.
    """
    from GCP import kms_key_version_enable

    kms_client, crypto_keys, crypto_key_versions, _ = _mock_kms_client(mocker)
    primary_name = (
        "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key/cryptoKeyVersions/1"
    )
    crypto_keys.get.return_value.execute.return_value = {"primary": {"name": primary_name}}
    crypto_key_versions.patch.return_value.execute.return_value = {"name": primary_name, "state": "ENABLED"}

    args = {"project_id": "mock_project_id", "key_ring": "mock_key_ring", "crypto_key": "mock_crypto_key"}
    result = kms_key_version_enable(kms_client, args)

    crypto_key_versions.patch.assert_called_once_with(name=primary_name, updateMask="state", body={"state": "ENABLED"})
    assert "has been set to ENABLED" in result.readable_output


def test_kms_key_version_enable_without_primary_version_raises(mocker):
    """
    Given: A crypto key that exposes no primary crypto key version.
    When: kms_key_version_enable is called without an explicit version.
    Then: A DemistoException asks for an explicit crypto_key_version.
    """
    from CommonServerPython import DemistoException
    from GCP import kms_key_version_enable

    kms_client, crypto_keys, crypto_key_versions, _ = _mock_kms_client(mocker)
    crypto_keys.get.return_value.execute.return_value = {}

    args = {"project_id": "mock_project_id", "key_ring": "mock_key_ring", "crypto_key": "mock_asym_key"}

    with pytest.raises(DemistoException, match="has no primary CryptoKeyVersion"):
        kms_key_version_enable(kms_client, args)

    crypto_key_versions.patch.assert_not_called()


def test_kms_key_version_destroy_success(mocker):
    """
    Given: An explicit crypto key version to destroy.
    When: kms_key_version_destroy is called.
    Then: The destroy endpoint is called and the 24h warning is surfaced to the user.
    """
    from GCP import kms_key_version_destroy

    kms_client, _, crypto_key_versions, _ = _mock_kms_client(mocker)
    version_name = (
        "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key/cryptoKeyVersions/1"
    )
    crypto_key_versions.destroy.return_value.execute.return_value = {
        "name": version_name,
        "state": "DESTROY_SCHEDULED",
    }

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_crypto_key",
        "crypto_key_version": "1",
    }
    result = kms_key_version_destroy(kms_client, args)

    crypto_key_versions.destroy.assert_called_once_with(name=version_name, body={})
    assert "DESTROY_SCHEDULED" in result.readable_output
    assert "destroyed in 24h" in result.readable_output


def test_kms_key_version_restore_success(mocker):
    """
    Given: A crypto key version that is scheduled for destruction.
    When: kms_key_version_restore is called.
    Then: The restore endpoint is called and the key returns to the DISABLED state.
    """
    from GCP import kms_key_version_restore

    kms_client, _, crypto_key_versions, _ = _mock_kms_client(mocker)
    version_name = (
        "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key/cryptoKeyVersions/1"
    )
    crypto_key_versions.restore.return_value.execute.return_value = {"name": version_name, "state": "DISABLED"}

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_crypto_key",
        "crypto_key_version": "1",
    }
    result = kms_key_version_restore(kms_client, args)

    crypto_key_versions.restore.assert_called_once_with(name=version_name, body={})
    assert "has been set to DISABLED" in result.readable_output


def test_kms_public_key_get_success(mocker):
    """
    Given: An asymmetric crypto key version that exposes a public key.
    When: kms_public_key_get is called.
    Then: The PEM and algorithm are returned under GCP.KMS.PublicKey.
    """
    from GCP import kms_public_key_get

    kms_client, _, crypto_key_versions, _ = _mock_kms_client(mocker)
    version_name = "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_asym_key/cryptoKeyVersions/1"
    crypto_key_versions.getPublicKey.return_value.execute.return_value = {
        "pem": "-----BEGIN PUBLIC KEY-----\nmock\n-----END PUBLIC KEY-----\n",
        "algorithm": "RSA_DECRYPT_OAEP_2048_SHA256",
    }

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_asym_key",
        "crypto_key_version": "1",
    }
    result = kms_public_key_get(kms_client, args)

    crypto_key_versions.getPublicKey.assert_called_once_with(name=version_name)
    assert result.outputs_prefix == "GCP.KMS.PublicKey"
    assert result.outputs["algorithm"] == "RSA_DECRYPT_OAEP_2048_SHA256"
    assert result.outputs["pem"] == "-----BEGIN PUBLIC KEY-----\nmock\n-----END PUBLIC KEY-----\n"
    assert result.outputs["CryptoKey"] == "mock_asym_key"
    assert result.outputs["CryptoKeyVersion"] == version_name


def test_kms_public_key_get_empty_response(mocker):
    """
    Given: The API returns an empty public key response.
    When: kms_public_key_get is called.
    Then: Only the command-derived fields are returned, since the API response carries no key material.
    """
    from GCP import kms_public_key_get

    kms_client, _, crypto_key_versions, _ = _mock_kms_client(mocker)
    crypto_key_versions.getPublicKey.return_value.execute.return_value = {}

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_asym_key",
        "crypto_key_version": "1",
    }
    result = kms_public_key_get(kms_client, args)

    assert result.outputs_prefix == "GCP.KMS.PublicKey"
    assert "pem" not in result.outputs
    assert "algorithm" not in result.outputs
    assert result.outputs["CryptoKey"] == "mock_asym_key"


def test_kms_symmetric_encrypt_plaintext(mocker):
    """
    Given: A raw plain text and additional authenticated data.
    When: kms_symmetric_encrypt is called.
    Then: The plain text is base64-encoded for the API and the cipher text is returned.
    """
    import base64

    from GCP import kms_symmetric_encrypt

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.encrypt.return_value.execute.return_value = {"ciphertext": "bW9ja19jaXBoZXI="}

    args = {
        "project_id": "mock_project_id",
        "location": "global",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_crypto_key",
        "plaintext": "mock secret",
        "additional_authenticated_data": "bW9ja19hYWQ=",
    }
    result = kms_symmetric_encrypt(kms_client, args)

    call_kwargs = crypto_keys.encrypt.call_args[1]
    assert call_kwargs["name"] == "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key"
    assert call_kwargs["body"]["plaintext"] == base64.b64encode(b"mock secret").decode()
    assert call_kwargs["body"]["additionalAuthenticatedData"] == "bW9ja19hYWQ="
    assert result.outputs_prefix == "GCP.KMS.SymmetricEncrypt"
    assert result.outputs["ciphertext"] == "bW9ja19jaXBoZXI="
    assert result.outputs["CryptoKey"] == "mock_crypto_key"
    assert result.outputs["ResourceName"] == (
        "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_crypto_key"
    )


def test_kms_symmetric_encrypt_base64_plaintext_is_decoded_first(mocker):
    """
    Given: A base64-encoded plain text.
    When: kms_symmetric_encrypt is called.
    Then: The value is decoded and re-encoded so the API receives the original bytes.
    """
    from GCP import kms_symmetric_encrypt

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.encrypt.return_value.execute.return_value = {"ciphertext": "bW9ja19jaXBoZXI="}

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_crypto_key",
        "base64_plaintext": "bW9jayBzZWNyZXQ=",
    }
    kms_symmetric_encrypt(kms_client, args)

    assert crypto_keys.encrypt.call_args[1]["body"]["plaintext"] == "bW9jayBzZWNyZXQ="


def test_kms_symmetric_encrypt_without_input_raises(mocker):
    """
    Given: No plaintext, base64_plaintext or entry_id argument.
    When: kms_symmetric_encrypt is called.
    Then: A ValueError is raised before any API call is made.
    """
    from GCP import kms_symmetric_encrypt

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    args = {"project_id": "mock_project_id", "key_ring": "mock_key_ring", "crypto_key": "mock_crypto_key"}

    with pytest.raises(ValueError, match="No object to encrypt"):
        kms_symmetric_encrypt(kms_client, args)

    crypto_keys.encrypt.assert_not_called()


def test_kms_resolve_plaintext_rejects_multiple_inputs():
    """
    Given: More than one of plaintext, base64_plaintext or entry_id.
    When: _kms_resolve_plaintext is called.
    Then: A DemistoException is raised naming the mutually exclusive inputs.
    """
    from CommonServerPython import DemistoException
    from GCP import _kms_resolve_plaintext

    with pytest.raises(DemistoException, match="Provide exactly one of 'plaintext', 'base64_plaintext' or 'entry_id'."):
        _kms_resolve_plaintext("hello", "aGVsbG8=", None)


def test_kms_read_entry_file_success(mocker, tmp_path):
    """
    Given: An entry ID that resolves to a readable file holding binary content.
    When: _kms_read_entry_file is called.
    Then: The raw bytes are returned unchanged, without any decoding.
    """
    from GCP import _kms_read_entry_file

    file_path = tmp_path / "payload.bin"
    file_path.write_bytes(b"\x00\x01\x02binary\xff")
    mocker.patch("GCP.demisto.getFilePath", return_value={"path": str(file_path), "name": "payload.bin"})

    assert _kms_read_entry_file("entry-1") == b"\x00\x01\x02binary\xff"


@pytest.mark.parametrize("resolved", [None, {}, {"name": "no_path.bin"}])
def test_kms_read_entry_file_unresolvable_entry_raises(mocker, resolved):
    """
    Given: An entry ID that resolves to nothing, or to a record without a path.
    When: _kms_read_entry_file is called.
    Then: A ValueError with a meaningful message naming the entry ID is raised.
    """
    from GCP import _kms_read_entry_file

    mocker.patch("GCP.demisto.getFilePath", return_value=resolved)

    with pytest.raises(ValueError, match="Failed to read the file of entry ID 'entry-404'"):
        _kms_read_entry_file("entry-404")


def test_kms_read_entry_file_wraps_unexpected_failure(mocker):
    """
    Given: An entry ID whose resolution raises an unexpected error.
    When: _kms_read_entry_file is called.
    Then: The failure is wrapped in a ValueError that names the entry ID and keeps the cause.
    """
    from GCP import _kms_read_entry_file

    mocker.patch("GCP.demisto.getFilePath", side_effect=RuntimeError("entry store is unavailable"))

    with pytest.raises(ValueError, match="Failed to read the file of entry ID 'entry-boom': entry store is unavailable"):
        _kms_read_entry_file("entry-boom")


def test_kms_symmetric_encrypt_entry_id_reads_raw_bytes(mocker, tmp_path):
    """
    Given: An entry ID pointing at a binary file.
    When: kms_symmetric_encrypt is called.
    Then: The file bytes are base64-encoded for the API without being decoded first.
    """
    from GCP import kms_symmetric_encrypt

    file_path = tmp_path / "payload.bin"
    file_path.write_bytes(b"\x00\x01\x02binary\xff")
    mocker.patch("GCP.demisto.getFilePath", return_value={"path": str(file_path), "name": "payload.bin"})

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.encrypt.return_value.execute.return_value = {"ciphertext": "Y2lwaGVy"}

    kms_symmetric_encrypt(
        kms_client,
        {
            "project_id": "mock_project_id",
            "key_ring": "mock_key_ring",
            "crypto_key": "mock_crypto_key",
            "entry_id": "entry-1",
        },
    )

    sent_plaintext = crypto_keys.encrypt.call_args[1]["body"]["plaintext"]
    assert base64.b64decode(sent_plaintext) == b"\x00\x01\x02binary\xff"


def test_kms_symmetric_decrypt_success(mocker):
    """
    Given: A base64-encoded cipher text.
    When: kms_symmetric_decrypt is called.
    Then: The API response is base64-decoded back into readable plain text.
    """
    from GCP import kms_symmetric_decrypt

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.decrypt.return_value.execute.return_value = {"plaintext": "bW9jayBzZWNyZXQ="}

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_crypto_key",
        "ciphertext": "bW9ja19jaXBoZXI=",
    }
    result = kms_symmetric_decrypt(kms_client, args)

    assert crypto_keys.decrypt.call_args[1]["body"]["ciphertext"] == "bW9ja19jaXBoZXI="
    assert result.outputs_prefix == "GCP.KMS.SymmetricDecrypt"
    assert result.outputs["Plaintext"] == "mock secret"


def test_kms_symmetric_decrypt_forwards_additional_authenticated_data(mocker):
    """
    Given: A cipher text and additional authenticated data.
    When: kms_symmetric_decrypt is called.
    Then: The AAD round-trips to the API as additionalAuthenticatedData alongside the cipher text.
    """
    from GCP import kms_symmetric_decrypt

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.decrypt.return_value.execute.return_value = {"plaintext": "bW9jayBzZWNyZXQ="}

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_crypto_key",
        "ciphertext": "bW9ja19jaXBoZXI=",
        "additional_authenticated_data": "context-info",
    }
    result = kms_symmetric_decrypt(kms_client, args)

    sent_body = crypto_keys.decrypt.call_args[1]["body"]
    assert sent_body["ciphertext"] == "bW9ja19jaXBoZXI="
    assert sent_body["additionalAuthenticatedData"] == "context-info"
    assert result.outputs["Plaintext"] == "mock secret"


def test_kms_symmetric_decrypt_binary_payload_returned_as_file(mocker):
    """
    Given: A cipher text whose decrypted payload is binary rather than UTF-8 text.
    When: kms_symmetric_decrypt is called.
    Then: The bytes are returned verbatim as a file entry instead of being lossily decoded.
    """
    from GCP import kms_symmetric_decrypt

    # 0x80 is not a valid UTF-8 start byte, so a lossy decode would replace it with U+FFFD.
    binary_payload = b"\x89PNG\r\n\x1a\n\x80\x81\x82"

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    crypto_keys.decrypt.return_value.execute.return_value = {"plaintext": base64.b64encode(binary_payload).decode()}

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_crypto_key",
        "ciphertext": "bW9ja19jaXBoZXI=",
    }
    results = kms_symmetric_decrypt(kms_client, args)

    assert isinstance(results, list)
    command_results, file_entry = results
    assert command_results.outputs_prefix == "GCP.KMS.SymmetricDecrypt"
    # The corrupted placeholder must never reach the context.
    assert "Plaintext" not in command_results.outputs
    assert file_entry["File"] == "mock_crypto_key_decrypted.bin"


def test_kms_symmetric_decrypt_without_input_raises(mocker):
    """
    Given: No ciphertext or entry_id argument.
    When: kms_symmetric_decrypt is called.
    Then: A ValueError is raised before any API call is made.
    """
    from GCP import kms_symmetric_decrypt

    kms_client, crypto_keys, _, _ = _mock_kms_client(mocker)
    args = {"project_id": "mock_project_id", "key_ring": "mock_key_ring", "crypto_key": "mock_crypto_key"}

    with pytest.raises(ValueError, match="No object to decrypt"):
        kms_symmetric_decrypt(kms_client, args)

    crypto_keys.decrypt.assert_not_called()


def test_kms_asymmetric_decrypt_binary_payload_returned_as_file(mocker):
    """
    Given: A cipher text whose decrypted payload is binary rather than UTF-8 text.
    When: kms_asymmetric_decrypt is called.
    Then: The bytes are returned verbatim as a file entry instead of being lossily decoded.
    """
    from GCP import kms_asymmetric_decrypt

    binary_payload = b"\x00\x01\x02\xff\xfe"

    kms_client, _, crypto_key_versions, _ = _mock_kms_client(mocker)
    crypto_key_versions.asymmetricDecrypt.return_value.execute.return_value = {
        "plaintext": base64.b64encode(binary_payload).decode()
    }

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_crypto_key",
        "ciphertext": "bW9ja19jaXBoZXI=",
    }
    results = kms_asymmetric_decrypt(kms_client, args)

    assert isinstance(results, list)
    command_results, file_entry = results
    assert command_results.outputs_prefix == "GCP.KMS.AsymmetricDecrypt"
    assert "Plaintext" not in command_results.outputs
    assert file_entry["File"] == "mock_crypto_key_decrypted.bin"


def test_kms_resolve_ciphertext_entry_id_is_not_base64_decoded(mocker, tmp_path):
    """
    Given: An entry ID pointing to a file holding raw (non-base64) encrypted bytes.
    When: _kms_resolve_ciphertext is called.
    Then: The raw bytes are returned unchanged rather than being base64-decoded.
    """
    from GCP import _kms_resolve_ciphertext

    raw_ciphertext = b"\x9d\x1f\xa3rawciphertext\x00\xff"
    path = tmp_path / "cipher.bin"
    path.write_bytes(raw_ciphertext)
    mocker.patch("GCP.demisto.getFilePath", return_value={"path": str(path), "name": "cipher.bin"})

    assert _kms_resolve_ciphertext(None, "42@abc") == raw_ciphertext


def test_kms_resolve_ciphertext_rejects_multiple_inputs():
    """
    Given: Both ciphertext and entry_id.
    When: _kms_resolve_ciphertext is called.
    Then: A DemistoException is raised naming the mutually exclusive inputs.
    """
    from CommonServerPython import DemistoException
    from GCP import _kms_resolve_ciphertext

    with pytest.raises(DemistoException, match="Provide exactly one of 'ciphertext' or 'entry_id'."):
        _kms_resolve_ciphertext("Y2lwaGVy", "42@abc")


def test_kms_asymmetric_encrypt_uses_public_key(mocker):
    """
    Given: An asymmetric decrypt key whose public key is returned by the API.
    When: kms_asymmetric_encrypt is called.
    Then: The plain text is encrypted locally with RSA-OAEP and returned as base64.
    """
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from GCP import kms_asymmetric_encrypt

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )

    kms_client, _, crypto_key_versions, _ = _mock_kms_client(mocker)
    crypto_key_versions.getPublicKey.return_value.execute.return_value = {
        "pem": pem,
        "algorithm": "RSA_DECRYPT_OAEP_2048_SHA256",
    }

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_asym_key",
        "crypto_key_version": "1",
        "plaintext": "mock secret",
    }
    result = kms_asymmetric_encrypt(kms_client, args)

    assert result.outputs_prefix == "GCP.KMS.AsymmetricEncrypt"
    # The cipher text must round-trip back to the original plain text through the private key.
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    decrypted = private_key.decrypt(
        base64.b64decode(result.outputs["Ciphertext"]),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    assert decrypted == b"mock secret"


def test_kms_asymmetric_encrypt_rejects_non_decrypt_algorithm(mocker):
    """
    Given: A crypto key version whose algorithm is a signing algorithm.
    When: kms_asymmetric_encrypt is called.
    Then: A ValueError explains the key cannot be used for asymmetric encryption.
    """
    from GCP import kms_asymmetric_encrypt

    kms_client, _, crypto_key_versions, _ = _mock_kms_client(mocker)
    crypto_key_versions.getPublicKey.return_value.execute.return_value = {
        "pem": "-----BEGIN PUBLIC KEY-----\nmock\n-----END PUBLIC KEY-----\n",
        "algorithm": "RSA_SIGN_PSS_2048_SHA256",
    }

    args = {
        "project_id": "mock_project_id",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_sign_key",
        "plaintext": "mock secret",
    }

    with pytest.raises(ValueError, match="not a valid asymmetric encryption CryptoKeyVersion"):
        kms_asymmetric_encrypt(kms_client, args)


def test_kms_asymmetric_decrypt_success(mocker):
    """
    Given: A base64-encoded cipher text and an asymmetric crypto key version.
    When: kms_asymmetric_decrypt is called.
    Then: The asymmetricDecrypt endpoint is called and the plain text is decoded.
    """
    from GCP import kms_asymmetric_decrypt

    kms_client, _, crypto_key_versions, _ = _mock_kms_client(mocker)
    crypto_key_versions.asymmetricDecrypt.return_value.execute.return_value = {"plaintext": "bW9jayBzZWNyZXQ="}

    args = {
        "project_id": "mock_project_id",
        "location": "global",
        "key_ring": "mock_key_ring",
        "crypto_key": "mock_asym_key",
        "crypto_key_version": "1",
        "ciphertext": "bW9ja19jaXBoZXI=",
    }
    result = kms_asymmetric_decrypt(kms_client, args)

    call_kwargs = crypto_key_versions.asymmetricDecrypt.call_args[1]
    assert call_kwargs["name"] == (
        "projects/mock_project_id/locations/global/keyRings/mock_key_ring/cryptoKeys/mock_asym_key/cryptoKeyVersions/1"
    )
    assert call_kwargs["body"]["ciphertext"] == "bW9ja19jaXBoZXI="
    assert result.outputs_prefix == "GCP.KMS.AsymmetricDecrypt"
    assert result.outputs["Plaintext"] == "mock secret"


def test_kms_asymmetric_decrypt_without_input_raises(mocker):
    """
    Given: No ciphertext or entry_id argument.
    When: kms_asymmetric_decrypt is called.
    Then: A ValueError is raised before any API call is made.
    """
    from GCP import kms_asymmetric_decrypt

    kms_client, _, crypto_key_versions, _ = _mock_kms_client(mocker)
    args = {"project_id": "mock_project_id", "key_ring": "mock_key_ring", "crypto_key": "mock_asym_key"}

    with pytest.raises(ValueError, match="No object to decrypt"):
        kms_asymmetric_decrypt(kms_client, args)

    crypto_key_versions.asymmetricDecrypt.assert_not_called()


def test_kms_test_connectivity_uses_locations_list():
    """
    Given: The KMS service and a built API client.
    When: GCPIntegration._test_service_connectivity is called.
    Then: A project-scoped locations list is used as the connectivity probe.
    """
    from GCPCOOCApiModule import GCPIntegration, GCPServices

    mock_client = MagicMock()

    GCPIntegration._test_service_connectivity(mock_client, GCPServices.KMS, "mock_project_id")

    mock_client.projects.return_value.locations.return_value.list.assert_called_once_with(
        name="projects/mock_project_id", pageSize=1
    )


# ---------------------------------------------------------------------------
# gcp-compute-instance-insert
# ---------------------------------------------------------------------------
def test_compute_instance_insert_success(mocker):
    """
    Given: A mocked GCP compute client returning a zone Operation.
    When: compute_instance_insert is called with the required and several optional arguments.
    Then: It returns CommandResults with the GCP.Compute.Operations prefix and builds the
          instance body with the correct zone-qualified machine type and nested fields.
    """
    from GCP import compute_instance_insert

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "name": "My-Instance",
        "machine_type": "n1-standard-1",
        "tags": "web-server,database",
        "tags_fingerprint": "tags-fp-123",
        "network": "global/networks/default",
        "external_internet_access": "true",
        "metadata_items": "key=foo,value=bar",
        "labels": "key=env,value=prod",
        "deletion_protection": "true",
    }
    mock_response = {"id": "op-1", "name": "operation-insert", "status": "RUNNING", "operationType": "insert"}

    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.insert.return_value.execute.return_value = mock_response
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    result = compute_instance_insert(mocker.Mock(spec=Credentials), args)

    assert result.outputs_prefix == "GCP.Compute.Operations"
    assert result.outputs == mock_response
    call_kwargs = mock_instances.insert.call_args[1]
    assert call_kwargs["project"] == "test-project"
    assert call_kwargs["zone"] == "us-central1-a"
    body = call_kwargs["body"]
    assert body["name"] == "my-instance"
    assert body["machineType"] == "zones/us-central1-a/machineTypes/n1-standard-1"
    assert body["tags"] == {"items": ["web-server", "database"], "fingerprint": "tags-fp-123"}
    assert body["networkInterfaces"][0]["network"] == "global/networks/default"
    assert body["networkInterfaces"][0]["accessConfigs"][0]["type"] == "ONE_TO_ONE_NAT"
    assert body["metadata"]["items"] == [{"key": "foo", "value": "bar"}]
    assert body["labels"] == {"env": "prod"}
    assert body["deletionProtection"] is True


def test_compute_instance_insert_minimal_body(mocker):
    """
    Given: A mocked GCP compute client and only the required arguments.
    When: compute_instance_insert is called.
    Then: The built body contains only name and machineType and no optional nested keys.
    """
    from GCP import compute_instance_insert

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "name": "instance-1",
        "machine_type": "e2-medium",
    }
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.insert.return_value.execute.return_value = {"id": "op-2", "status": "PENDING"}
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    compute_instance_insert(mocker.Mock(spec=Credentials), args)

    body = mock_instances.insert.call_args[1]["body"]
    assert body == {"name": "instance-1", "machineType": "zones/us-central1-a/machineTypes/e2-medium"}


@pytest.mark.parametrize(
    "machine_type, expected",
    [
        pytest.param("e2-medium", "zones/us-central1-a/machineTypes/e2-medium", id="bare_name"),
        pytest.param(
            "zones/us-central1-a/machineTypes/e2-medium",
            "zones/us-central1-a/machineTypes/e2-medium",
            id="partial_url",
        ),
        pytest.param(
            "https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-a/machineTypes/e2-medium",
            "https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-a/machineTypes/e2-medium",
            id="full_url",
        ),
    ],
)
def test_compute_instance_insert_machine_type_formats(mocker, machine_type, expected):
    """
    Given: A machine_type given as a bare name, a partial URL, or a full URL.
    When: compute_instance_insert is called.
    Then: The bare name is zone-qualified and URLs are passed through unchanged,
          consistent with compute_instance_machine_type_set.
    """
    from GCP import compute_instance_insert

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "name": "instance-1",
        "machine_type": machine_type,
    }
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.insert.return_value.execute.return_value = {"id": "op-4", "status": "PENDING"}
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    compute_instance_insert(mocker.Mock(spec=Credentials), args)

    assert mock_instances.insert.call_args[1]["body"]["machineType"] == expected


def test_compute_instance_insert_invalid_metadata(mocker):
    """
    Given: metadata_items in an invalid format.
    When: compute_instance_insert is called.
    Then: It raises a ValueError from parse_metadata_items.
    """
    from GCP import compute_instance_insert

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "name": "instance-1",
        "machine_type": "e2-medium",
        "metadata_items": "not-a-valid-format",
    }
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mocker.Mock())

    with pytest.raises(ValueError, match="Could not parse field"):
        compute_instance_insert(mocker.Mock(spec=Credentials), args)


@pytest.mark.parametrize(
    "service_account_args",
    [
        pytest.param({"service_account_email": "sa@test-project.iam.gserviceaccount.com"}, id="email_only"),
        pytest.param({"service_account_scopes": "https://www.googleapis.com/auth/compute"}, id="scopes_only"),
    ],
)
def test_compute_instance_insert_partial_service_account(mocker, service_account_args):
    """
    Given: Only one of service_account_email and service_account_scopes.
    When: compute_instance_insert is called.
    Then: It raises a DemistoException instead of silently omitting the service account.
    """
    from GCP import compute_instance_insert, DemistoException

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "name": "instance-1",
        "machine_type": "e2-medium",
        **service_account_args,
    }
    mock_compute = mocker.Mock()
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    with pytest.raises(DemistoException, match="must be provided together"):
        compute_instance_insert(mocker.Mock(spec=Credentials), args)

    mock_compute.instances.return_value.insert.assert_not_called()


def test_compute_instance_insert_with_service_account(mocker):
    """
    Given: Both service_account_email and service_account_scopes.
    When: compute_instance_insert is called.
    Then: The serviceAccounts entry is built with the email and the parsed scopes list.
    """
    from GCP import compute_instance_insert

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "name": "instance-1",
        "machine_type": "e2-medium",
        "service_account_email": "sa@test-project.iam.gserviceaccount.com",
        "service_account_scopes": "https://www.googleapis.com/auth/compute,https://www.googleapis.com/auth/logging.write",
    }
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.insert.return_value.execute.return_value = {"id": "op-3", "status": "PENDING"}
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    compute_instance_insert(mocker.Mock(spec=Credentials), args)

    body = mock_instances.insert.call_args[1]["body"]
    assert body["serviceAccounts"] == [
        {
            "email": "sa@test-project.iam.gserviceaccount.com",
            "scopes": ["https://www.googleapis.com/auth/compute", "https://www.googleapis.com/auth/logging.write"],
        }
    ]


# ---------------------------------------------------------------------------
# gcp-compute-instance-delete
# ---------------------------------------------------------------------------
def test_compute_instance_delete_success(mocker):
    """
    Given: A mocked GCP compute client returning a zone Operation.
    When: compute_instance_delete is called.
    Then: It calls instances().delete with the correct params and returns the Operations output.
    """
    from GCP import compute_instance_delete

    args = {"project_id": "test-project", "zone": "us-central1-a", "resource_name": "instance-1"}
    mock_response = {"id": "op-del", "name": "operation-delete", "status": "RUNNING", "operationType": "delete"}

    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.delete.return_value.execute.return_value = mock_response
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    result = compute_instance_delete(mocker.Mock(spec=Credentials), args)

    assert result.outputs_prefix == "GCP.Compute.Operations"
    assert result.outputs == mock_response
    mock_instances.delete.assert_called_once_with(project="test-project", zone="us-central1-a", instance="instance-1")
    assert "VM instance instance-1 is being deleted in project test-project" in result.readable_output


def test_compute_instance_delete_extracts_zone_from_url(mocker):
    """
    Given: A zone provided as a full URL.
    When: compute_instance_delete is called.
    Then: The zone is reduced to the short zone name before calling the API.
    """
    from GCP import compute_instance_delete

    args = {
        "project_id": "test-project",
        "zone": "https://www.googleapis.com/compute/v1/projects/test-project/zones/us-central1-a",
        "resource_name": "instance-1",
    }
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.delete.return_value.execute.return_value = {"id": "op-del"}
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    compute_instance_delete(mocker.Mock(spec=Credentials), args)

    assert mock_instances.delete.call_args[1]["zone"] == "us-central1-a"


def test_compute_instance_delete_permission_error(mocker):
    """
    Given: The compute delete API raising an HttpError (permission denied).
    When: compute_instance_delete is called.
    Then: The HttpError propagates (to be handled by main()'s handle_permission_error).
    """
    from GCP import compute_instance_delete
    from googleapiclient.errors import HttpError

    args = {"project_id": "test-project", "zone": "us-central1-a", "resource_name": "instance-1"}
    http_error = HttpError(resp=MagicMock(status=403), content=b'{"error": {"message": "permission denied"}}')

    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.delete.return_value.execute.side_effect = http_error
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    with pytest.raises(HttpError):
        compute_instance_delete(mocker.Mock(spec=Credentials), args)


# ---------------------------------------------------------------------------
# gcp-compute-instance-reset
# ---------------------------------------------------------------------------
def test_compute_instance_reset_success(mocker):
    """
    Given: A mocked GCP compute client returning a zone Operation.
    When: compute_instance_reset is called.
    Then: It calls instances().reset with the correct params and returns the Operations output.
    """
    from GCP import compute_instance_reset

    args = {"project_id": "test-project", "zone": "us-central1-a", "resource_name": "instance-1"}
    mock_response = {"id": "op-reset", "name": "operation-reset", "status": "RUNNING", "operationType": "reset"}

    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.reset.return_value.execute.return_value = mock_response
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    result = compute_instance_reset(mocker.Mock(spec=Credentials), args)

    assert result.outputs_prefix == "GCP.Compute.Operations"
    assert result.outputs == mock_response
    mock_instances.reset.assert_called_once_with(project="test-project", zone="us-central1-a", instance="instance-1")
    assert "VM instance instance-1 is being reset in project test-project" in result.readable_output


def test_compute_instance_reset_permission_error(mocker):
    """
    Given: The compute reset API raising an HttpError.
    When: compute_instance_reset is called.
    Then: The HttpError propagates to be handled by main().
    """
    from GCP import compute_instance_reset
    from googleapiclient.errors import HttpError

    args = {"project_id": "test-project", "zone": "us-central1-a", "resource_name": "instance-1"}
    http_error = HttpError(resp=MagicMock(status=403), content=b'{"error": {"message": "permission denied"}}')

    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.reset.return_value.execute.side_effect = http_error
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    with pytest.raises(HttpError):
        compute_instance_reset(mocker.Mock(spec=Credentials), args)


# ---------------------------------------------------------------------------
# gcp-compute-instance-metadata-set
# ---------------------------------------------------------------------------
def test_compute_instance_metadata_set_success(mocker):
    """
    Given: A mocked GCP compute client and metadata items plus a fingerprint.
    When: compute_instance_metadata_set is called.
    Then: The body contains the parsed items and the fingerprint, and it returns Operations output.
    """
    from GCP import compute_instance_metadata_set

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "resource_name": "instance-1",
        "metadata_fingerprint": "abc123",
        "metadata_items": "key=foo,value=bar;key=baz,value=qux",
    }
    mock_response = {"id": "op-meta", "status": "RUNNING", "operationType": "setMetadata"}

    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.setMetadata.return_value.execute.return_value = mock_response
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    result = compute_instance_metadata_set(mocker.Mock(spec=Credentials), args)

    assert result.outputs_prefix == "GCP.Compute.Operations"
    body = mock_instances.setMetadata.call_args[1]["body"]
    assert body["fingerprint"] == "abc123"
    assert body["items"] == [{"key": "foo", "value": "bar"}, {"key": "baz", "value": "qux"}]


def test_compute_instance_metadata_set_auto_fetch_fingerprint(mocker):
    """
    Given: metadata_items but no metadata_fingerprint.
    When: compute_instance_metadata_set is called.
    Then: The current fingerprint is fetched via instances().get() and included in the body.
    """
    from GCP import compute_instance_metadata_set

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "resource_name": "instance-1",
        "metadata_items": "key=foo,value=bar",
    }
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.get.return_value.execute.return_value = {"metadata": {"fingerprint": "fetched-fp"}}
    mock_instances.setMetadata.return_value.execute.return_value = {"id": "op-meta"}
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    compute_instance_metadata_set(mocker.Mock(spec=Credentials), args)

    mock_instances.get.assert_called_once_with(project="test-project", zone="us-central1-a", instance="instance-1")
    body = mock_instances.setMetadata.call_args[1]["body"]
    assert body["fingerprint"] == "fetched-fp"
    assert body["items"] == [{"key": "foo", "value": "bar"}]


def test_compute_instance_metadata_set_missing_items_is_rejected(mocker):
    """
    Given: No metadata_items argument at all.
    When: compute_instance_metadata_set is called.
    Then: A DemistoException is raised before any API call, since setMetadata replaces metadata
          in full and would otherwise silently delete all existing keys.
    """
    from GCP import compute_instance_metadata_set, DemistoException

    args = {"project_id": "test-project", "zone": "us-central1-a", "resource_name": "instance-1"}
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    with pytest.raises(DemistoException, match="The 'metadata_items' argument is required"):
        compute_instance_metadata_set(mocker.Mock(spec=Credentials), args)

    mock_instances.setMetadata.assert_not_called()
    mock_instances.get.assert_not_called()


def test_compute_instance_metadata_set_explicit_empty_clears_metadata(mocker):
    """
    Given: An explicitly empty metadata_items value and an instance with no metadata fingerprint.
    When: compute_instance_metadata_set is called.
    Then: An empty body is sent, deliberately clearing all instance metadata.
    """
    from GCP import compute_instance_metadata_set

    args = {"project_id": "test-project", "zone": "us-central1-a", "resource_name": "instance-1", "metadata_items": ""}
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.get.return_value.execute.return_value = {"metadata": {}}
    mock_instances.setMetadata.return_value.execute.return_value = {"id": "op-meta"}
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    compute_instance_metadata_set(mocker.Mock(spec=Credentials), args)

    assert mock_instances.setMetadata.call_args[1]["body"] == {}


def test_compute_instance_insert_false_booleans_are_preserved(mocker):
    """
    Given: Boolean arguments explicitly set to false.
    When: compute_instance_insert is called.
    Then: The false values survive remove_empty_elements and reach the API body, rather than
          being stripped as empty or dropped as None.
    """
    from GCP import compute_instance_insert

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "name": "instance-1",
        "machine_type": "e2-medium",
        "can_ip_forward": "false",
        "disk_boot": "false",
        "disk_auto_delete": "false",
        "deletion_protection": "false",
        "disk_source": "disks/disk-1",
    }
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.insert.return_value.execute.return_value = {"id": "op-bool"}
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    compute_instance_insert(mocker.Mock(spec=Credentials), args)

    body = mock_instances.insert.call_args[1]["body"]
    assert body["canIpForward"] is False
    assert body["deletionProtection"] is False
    assert body["disks"][0]["boot"] is False
    assert body["disks"][0]["autoDelete"] is False


def test_compute_instance_insert_invalid_boolean_is_rejected(mocker):
    """
    Given: A boolean argument with a non-boolean value.
    When: compute_instance_insert is called.
    Then: arg_to_bool_or_none raises rather than silently coercing the value.
    """
    from GCP import compute_instance_insert

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "name": "instance-1",
        "machine_type": "e2-medium",
        "deletion_protection": "not-a-bool",
    }
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mocker.Mock())

    with pytest.raises(ValueError):
        compute_instance_insert(mocker.Mock(spec=Credentials), args)


def test_compute_instance_metadata_set_invalid_items(mocker):
    """
    Given: metadata_items in an invalid format.
    When: compute_instance_metadata_set is called.
    Then: It raises a ValueError from parse_metadata_items.
    """
    from GCP import compute_instance_metadata_set

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "resource_name": "instance-1",
        "metadata_items": "bad-format",
    }
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mocker.Mock())

    with pytest.raises(ValueError, match="Could not parse field"):
        compute_instance_metadata_set(mocker.Mock(spec=Credentials), args)


# ---------------------------------------------------------------------------
# gcp-compute-instance-machine-type-set
# ---------------------------------------------------------------------------
def test_compute_instance_machine_type_set_success(mocker):
    """
    Given: A mocked GCP compute client and a target machine type.
    When: compute_instance_machine_type_set is called.
    Then: The body contains the machineType and it returns Operations output.
    """
    from GCP import compute_instance_machine_type_set

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "resource_name": "instance-1",
        "machine_type": "zones/us-central1-a/machineTypes/n1-standard-2",
    }
    mock_response = {"id": "op-mt", "status": "RUNNING", "operationType": "setMachineType"}

    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.setMachineType.return_value.execute.return_value = mock_response
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    result = compute_instance_machine_type_set(mocker.Mock(spec=Credentials), args)

    assert result.outputs_prefix == "GCP.Compute.Operations"
    call_kwargs = mock_instances.setMachineType.call_args[1]
    assert call_kwargs["body"] == {"machineType": "zones/us-central1-a/machineTypes/n1-standard-2"}
    assert call_kwargs["instance"] == "instance-1"


def test_compute_instance_machine_type_set_bare_name_builds_url(mocker):
    """
    Given: A bare machine type name (no slash) instead of a full URL.
    When: compute_instance_machine_type_set is called.
    Then: The zone-qualified machineType URL is built automatically, consistent with insert.
    """
    from GCP import compute_instance_machine_type_set

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "resource_name": "instance-1",
        "machine_type": "e2-small",
    }
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.setMachineType.return_value.execute.return_value = {"id": "op-mt", "status": "RUNNING"}
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    compute_instance_machine_type_set(mocker.Mock(spec=Credentials), args)

    body = mock_instances.setMachineType.call_args[1]["body"]
    assert body == {"machineType": "zones/us-central1-a/machineTypes/e2-small"}


def test_compute_instance_machine_type_set_permission_error(mocker):
    """
    Given: The setMachineType API raising an HttpError.
    When: compute_instance_machine_type_set is called.
    Then: The HttpError propagates to be handled by main().
    """
    from GCP import compute_instance_machine_type_set
    from googleapiclient.errors import HttpError

    args = {
        "project_id": "test-project",
        "zone": "us-central1-a",
        "resource_name": "instance-1",
        "machine_type": "zones/us-central1-a/machineTypes/n1-standard-2",
    }
    http_error = HttpError(resp=MagicMock(status=403), content=b'{"error": {"message": "permission denied"}}')

    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.setMachineType.return_value.execute.side_effect = http_error
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    with pytest.raises(HttpError):
        compute_instance_machine_type_set(mocker.Mock(spec=Credentials), args)


# ---------------------------------------------------------------------------
# gcp-compute-instances-aggregated-list
# ---------------------------------------------------------------------------
def test_compute_instances_aggregated_list_success(mocker):
    """
    Given: A mocked aggregatedList response spanning multiple zones with a warning scope.
    When: compute_instances_aggregated_list is called.
    Then: Only real instances are collected (warning scopes skipped) and outputs are populated.
    """
    from GCP import compute_instances_aggregated_list

    args = {"project_id": "test-project"}
    mock_response = {
        "items": {
            "zones/us-central1-a": {
                "instances": [
                    {"id": "1", "name": "inst-a", "status": "RUNNING", "zone": "zones/us-central1-a"},
                ]
            },
            "zones/us-east1-b": {
                "instances": [
                    {"id": "2", "name": "inst-b", "status": "TERMINATED", "zone": "zones/us-east1-b"},
                ]
            },
            "zones/us-west1-a": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
        },
        "nextPageToken": "token-xyz",
    }

    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.aggregatedList.return_value.execute.return_value = mock_response
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    result = compute_instances_aggregated_list(mocker.Mock(spec=Credentials), args)

    instances = result.outputs["GCP.Compute.Instances(val.id && val.id == obj.id)"]
    assert len(instances) == 2
    assert {i["id"] for i in instances} == {"1", "2"}
    assert result.outputs["GCP.Compute(true)"]["AggregatedInstancesNextToken"] == "token-xyz"
    # The declared YAML default of 50 is applied when the caller omits limit.
    mock_instances.aggregatedList.assert_called_once_with(project="test-project", maxResults=50)
    assert "inst-a" in result.readable_output
    assert "next_token=token-xyz" in result.readable_output


def test_compute_instances_aggregated_list_with_filter_and_pagination(mocker):
    """
    Given: filter, order_by, limit and next_token arguments.
    When: compute_instances_aggregated_list is called.
    Then: All request params are forwarded and null params are omitted.
    """
    from GCP import compute_instances_aggregated_list

    args = {
        "project_id": "test-project",
        "filter": "status=RUNNING",
        "order_by": "creationTimestamp desc",
        "limit": "10",
        "next_token": "page-1",
    }
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.aggregatedList.return_value.execute.return_value = {"items": {}}
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    compute_instances_aggregated_list(mocker.Mock(spec=Credentials), args)

    mock_instances.aggregatedList.assert_called_once_with(
        project="test-project",
        filter="status=RUNNING",
        maxResults=10,
        orderBy="creationTimestamp desc",
        pageToken="page-1",
    )


def test_compute_instances_aggregated_list_empty(mocker):
    """
    Given: An aggregatedList response with no instances.
    When: compute_instances_aggregated_list is called.
    Then: It returns an empty instances list, a null next token that clears any stale
          context value, and a "no results" readable output.
    """
    from GCP import compute_instances_aggregated_list

    args = {"project_id": "test-project"}
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.aggregatedList.return_value.execute.return_value = {"items": {}}
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    result = compute_instances_aggregated_list(mocker.Mock(spec=Credentials), args)

    assert result.outputs["GCP.Compute.Instances(val.id && val.id == obj.id)"] == []
    assert result.outputs["GCP.Compute(true)"]["AggregatedInstancesNextToken"] is None
    assert result.readable_output == "No instances were found."


def test_compute_instances_aggregated_list_last_page_clears_token(mocker):
    """
    Given: An aggregatedList response for the last page, which carries no nextPageToken.
    When: compute_instances_aggregated_list is called.
    Then: AggregatedInstancesNextToken is emitted as None so a token left in the context by a
          previous page is overwritten rather than re-used.
    """
    from GCP import compute_instances_aggregated_list

    args = {"project_id": "test-project", "next_token": "page-2"}
    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.aggregatedList.return_value.execute.return_value = {
        "items": {"zones/us-central1-a": {"instances": [{"id": "9", "name": "inst-last"}]}}
    }
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    result = compute_instances_aggregated_list(mocker.Mock(spec=Credentials), args)

    assert result.outputs["GCP.Compute(true)"]["AggregatedInstancesNextToken"] is None
    assert "Run the following command" not in result.readable_output


def test_compute_instances_aggregated_list_limit_above_max(mocker):
    """
    Given: A limit above the accepted 1-500 range.
    When: compute_instances_aggregated_list is called.
    Then: A DemistoException is raised before any API call is made.
    """
    from GCP import compute_instances_aggregated_list, DemistoException

    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 500"):
        compute_instances_aggregated_list(mocker.Mock(spec=Credentials), {"project_id": "test-project", "limit": "501"})

    mock_instances.aggregatedList.assert_not_called()


def test_compute_instances_aggregated_list_zero_limit_falls_back_to_default(mocker):
    """
    Given: An explicit limit of 0, which would otherwise request zero results.
    When: compute_instances_aggregated_list is called.
    Then: The limit falls back to the default of 50 rather than being sent as 0.
    """
    from GCP import compute_instances_aggregated_list

    mock_compute = mocker.Mock()
    mock_instances = mocker.Mock()
    mock_compute.instances.return_value = mock_instances
    mock_instances.aggregatedList.return_value.execute.return_value = {"items": {}}
    mocker.patch("GCP.GCPServices.COMPUTE.build", return_value=mock_compute)

    compute_instances_aggregated_list(mocker.Mock(spec=Credentials), {"project_id": "test-project", "limit": "0"})

    mock_instances.aggregatedList.assert_called_once_with(project="test-project", maxResults=50)


# gcp_compute_image_get_from_family
def test_gcp_compute_image_get_from_family_success(mocker):
    """
    Given: A mocked GCP compute client returning the latest image of a family.
    When: gcp_compute_image_get_from_family is called with project_id and family.
    Then: It returns CommandResults with the GCP.Compute.Images prefix and calls getFromFamily.
    """
    from GCP import gcp_compute_image_get_from_family, GCPServices

    args = {"project_id": "test-project", "family": "ubuntu-2004-lts"}
    mock_response = {
        "id": "111",
        "name": "ubuntu-2004-focal-v20230724",
        "family": "ubuntu-2004-lts",
        "status": "READY",
    }
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.getFromFamily.return_value.execute.return_value = mock_response
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    result = gcp_compute_image_get_from_family(mocker.Mock(spec=Credentials), args)

    mock_images.getFromFamily.assert_called_once_with(project="test-project", family="ubuntu-2004-lts")
    assert result.outputs_prefix == "GCP.Compute.Images"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response


def test_gcp_compute_image_get_from_family_minimal_response(mocker):
    """
    Given: A mocked GCP compute client returning a response with only an id.
    When: gcp_compute_image_get_from_family is called.
    Then: It returns CommandResults without raising on missing optional fields.
    """
    from GCP import gcp_compute_image_get_from_family, GCPServices

    args = {"project_id": "test-project", "family": "custom-family"}
    mock_compute = mocker.Mock()
    mock_compute.images.return_value.getFromFamily.return_value.execute.return_value = {"id": "222"}
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    result = gcp_compute_image_get_from_family(mocker.Mock(spec=Credentials), args)

    assert result.outputs == {"id": "222"}


def test_gcp_compute_image_get_from_family_permission_error_propagates(mocker):
    """
    Given: A mocked GCP compute client that raises HttpError on getFromFamily.
    When: gcp_compute_image_get_from_family is called.
    Then: The HttpError propagates to be handled by main().
    """
    from GCP import gcp_compute_image_get_from_family, GCPServices
    from googleapiclient.errors import HttpError

    args = {"project_id": "test-project", "family": "no-perm"}
    resp = MagicMock()
    resp.status = 403
    http_error = HttpError(resp=resp, content=b'{"error": {"message": "forbidden"}}')
    mock_compute = mocker.Mock()
    mock_compute.images.return_value.getFromFamily.return_value.execute.side_effect = http_error
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    with pytest.raises(HttpError):
        gcp_compute_image_get_from_family(mocker.Mock(spec=Credentials), args)


# gcp_compute_images_list
def test_gcp_compute_images_list_with_pagination(mocker):
    """
    Given: Pagination, filter, and order_by arguments and a response with a next page token.
    When: gcp_compute_images_list is called.
    Then: The next token is emitted under GCP.Compute.ImagesNextToken and the API is called with the params.
    """
    from GCP import gcp_compute_images_list, GCPServices

    args = {
        "project_id": "p1",
        "limit": "2",
        "next_token": "t0",
        "filter": "name eq image-*",
        "order_by": "creationTimestamp desc",
    }
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.list.return_value.execute.return_value = {
        "items": [{"name": "image-1", "id": "1"}],
        "nextPageToken": "t1",
    }
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    result = gcp_compute_images_list(mocker.Mock(spec=Credentials), args)

    call_kwargs = mock_images.list.call_args[1]
    assert call_kwargs["project"] == "p1"
    assert call_kwargs["maxResults"] == 2
    assert call_kwargs["pageToken"] == "t0"
    assert call_kwargs["filter"] == "name eq image-*"
    assert call_kwargs["orderBy"] == "creationTimestamp desc"
    assert result.outputs["GCP.Compute.Images(val.id && val.id == obj.id)"] == [{"name": "image-1", "id": "1"}]
    assert result.outputs["GCP.Compute(true)"] == {"ImagesNextToken": "t1"}


def test_gcp_compute_images_list_empty(mocker):
    """
    Given: A response with no items and no next page token, and no limit argument provided.
    When: gcp_compute_images_list is called.
    Then: The default limit of 50 is applied and the outputs contain an empty list and no next token.
    """
    from GCP import gcp_compute_images_list, GCPServices

    args = {"project_id": "p1"}
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.list.return_value.execute.return_value = {}
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    result = gcp_compute_images_list(mocker.Mock(spec=Credentials), args)

    assert mock_images.list.call_args[1]["maxResults"] == 50
    assert result.outputs["GCP.Compute.Images(val.id && val.id == obj.id)"] == []
    assert result.outputs["GCP.Compute(true)"] == {"ImagesNextToken": None}


def test_gcp_compute_images_list_invalid_limit(mocker):
    """
    Given: A limit outside the accepted range.
    When: gcp_compute_images_list is called.
    Then: validate_limit raises a DemistoException.
    """
    from GCP import gcp_compute_images_list, GCPServices
    from CommonServerPython import DemistoException

    args = {"project_id": "p1", "limit": "9999"}
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mocker.Mock())

    with pytest.raises(DemistoException):
        gcp_compute_images_list(mocker.Mock(spec=Credentials), args)


# gcp_compute_image_delete
def test_gcp_compute_image_delete_success(mocker):
    """
    Given: A mocked GCP compute client returning an operation.
    When: gcp_compute_image_delete is called with project_id and image.
    Then: It calls delete and returns a readable status without any context outputs.
    """
    from GCP import gcp_compute_image_delete, GCPServices

    args = {"project_id": "p1", "image": "img-1"}
    mock_response = {"id": "op-1", "name": "operation-del", "operationType": "delete", "status": "PENDING"}
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.delete.return_value.execute.return_value = mock_response
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    result = gcp_compute_image_delete(mocker.Mock(spec=Credentials), args)

    mock_images.delete.assert_called_once_with(project="p1", image="img-1")
    assert "Delete Operation Started Successfully" in result.readable_output
    assert result.outputs is None
    assert result.outputs_prefix is None
    assert result.raw_response == mock_response


def test_gcp_compute_image_delete_no_context(mocker):
    """
    Given: A mocked GCP compute client returning a partial operation.
    When: gcp_compute_image_delete is called.
    Then: No context outputs are set (delete returns status only), and the raw response is preserved.
    """
    from GCP import gcp_compute_image_delete, GCPServices

    args = {"project_id": "p1", "image": "img-2"}
    mock_compute = mocker.Mock()
    mock_compute.images.return_value.delete.return_value.execute.return_value = {"id": "op-2"}
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    result = gcp_compute_image_delete(mocker.Mock(spec=Credentials), args)

    assert result.outputs is None
    assert result.raw_response == {"id": "op-2"}


def test_gcp_compute_image_delete_error_propagates(mocker):
    """
    Given: A mocked GCP compute client that raises HttpError on delete.
    When: gcp_compute_image_delete is called.
    Then: The HttpError propagates to be handled by main().
    """
    from GCP import gcp_compute_image_delete, GCPServices
    from googleapiclient.errors import HttpError

    args = {"project_id": "p1", "image": "img-3"}
    resp = MagicMock()
    resp.status = 404
    http_error = HttpError(resp=resp, content=b'{"error": {"message": "not found"}}')
    mock_compute = mocker.Mock()
    mock_compute.images.return_value.delete.return_value.execute.side_effect = http_error
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    with pytest.raises(HttpError):
        gcp_compute_image_delete(mocker.Mock(spec=Credentials), args)


# gcp_compute_image_labels_set
def test_gcp_compute_image_labels_set_success(mocker):
    """
    Given: A mocked GCP compute client and a labels string plus a fingerprint.
    When: gcp_compute_image_labels_set is called.
    Then: The setLabels body carries the parsed labels and fingerprint, and outputs use Operations.
    """
    from GCP import gcp_compute_image_labels_set, GCPServices

    args = {
        "project_id": "p1",
        "image": "img-1",
        "labels": "key=env,value=prod;key=team,value=cloud",
        "label_fingerprint": "abc123==",
    }
    mock_response = {"id": "op-1", "operationType": "setLabels", "status": "PENDING"}
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.setLabels.return_value.execute.return_value = mock_response
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    result = gcp_compute_image_labels_set(mocker.Mock(spec=Credentials), args)

    call_kwargs = mock_images.setLabels.call_args[1]
    assert call_kwargs["project"] == "p1"
    assert call_kwargs["resource"] == "img-1"
    assert call_kwargs["body"] == {"labels": {"env": "prod", "team": "cloud"}, "labelFingerprint": "abc123=="}
    assert result.outputs_prefix == "GCP.Compute.Operations"


def test_gcp_compute_image_labels_set_invalid_labels(mocker):
    """
    Given: A malformed labels string.
    When: gcp_compute_image_labels_set is called.
    Then: parse_labels raises a ValueError before any API call.
    """
    from GCP import gcp_compute_image_labels_set, GCPServices

    args = {"project_id": "p1", "image": "img-1", "labels": "not-valid", "label_fingerprint": "abc"}
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mocker.Mock())

    with pytest.raises(ValueError):
        gcp_compute_image_labels_set(mocker.Mock(spec=Credentials), args)


def test_gcp_compute_image_labels_set_error_propagates(mocker):
    """
    Given: A mocked GCP compute client that raises HttpError on setLabels.
    When: gcp_compute_image_labels_set is called.
    Then: The HttpError propagates to be handled by main().
    """
    from GCP import gcp_compute_image_labels_set, GCPServices
    from googleapiclient.errors import HttpError

    args = {"project_id": "p1", "image": "img-1", "labels": "key=a,value=b", "label_fingerprint": "fp"}
    resp = MagicMock()
    resp.status = 412
    http_error = HttpError(resp=resp, content=b'{"error": {"message": "conditionNotMet"}}')
    mock_compute = mocker.Mock()
    mock_compute.images.return_value.setLabels.return_value.execute.side_effect = http_error
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    with pytest.raises(HttpError):
        gcp_compute_image_labels_set(mocker.Mock(spec=Credentials), args)


# gcp_compute_image_insert
def test_gcp_compute_image_insert_minimal(mocker):
    """
    Given: Minimal args (name only) for creating an image.
    When: gcp_compute_image_insert is called.
    Then: The body contains only the lowercased name and forceCreate defaults to False.
    """
    from GCP import gcp_compute_image_insert, GCPServices

    args = {"project_id": "p1", "name": "MyImage"}
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.insert.return_value.execute.return_value = {"id": "op-1", "status": "PENDING"}
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    result = gcp_compute_image_insert(mocker.Mock(spec=Credentials), args)

    call_kwargs = mock_images.insert.call_args[1]
    assert call_kwargs["project"] == "p1"
    assert call_kwargs["forceCreate"] is False
    assert call_kwargs["body"] == {"name": "myimage"}
    assert result.outputs_prefix == "GCP.Compute.Operations"


def test_gcp_compute_image_insert_full_body(mocker):
    """
    Given: A rich set of args including nested encryption, raw disk, deprecated, and list fields.
    When: gcp_compute_image_insert is called.
    Then: The request body reflects all conversions, parsing, and nested object construction.
    """
    from GCP import gcp_compute_image_insert, GCPServices

    args = {
        "project_id": "p1",
        "name": "Full-Image",
        "force_create": "true",
        "description": "desc",
        "source_disk": "zones/z/disks/d",
        "family": "my-family",
        "archive_size_bytes": "1024",
        "disk_size_gb": "20",
        "licenses": "lic-a,lic-b",
        "license_codes": "111,222",
        "labels": "key=env,value=prod",
        "label_fingerprint": "fp==",
        "guest_os_features": "UEFI_COMPATIBLE,VIRTIO_SCSI_MULTIQUEUE",
        "raw_disk_source": "gs://bucket/image.tar.gz",
        "raw_disk_sha1_checksum": "sha1val",
        "raw_disk_container_type": "TAR",
        "deprecated_state": "DEPRECATED",
        "deprecated_replacement": "projects/p/global/images/new",
        "image_encryption_key_kms_key_name": "kms-key",
        "source_disk_encryption_key_raw_key": "raw-key",
    }
    mock_compute = mocker.Mock()
    mock_images = mocker.Mock()
    mock_compute.images.return_value = mock_images
    mock_images.insert.return_value.execute.return_value = {"id": "op-1", "status": "PENDING"}
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    gcp_compute_image_insert(mocker.Mock(spec=Credentials), args)

    call_kwargs = mock_images.insert.call_args[1]
    assert call_kwargs["forceCreate"] is True
    body = call_kwargs["body"]
    assert body["name"] == "full-image"
    assert body["description"] == "desc"
    assert body["sourceDisk"] == "zones/z/disks/d"
    assert body["family"] == "my-family"
    assert body["archiveSizeBytes"] == 1024
    assert body["diskSizeGb"] == 20
    assert body["licenses"] == ["lic-a", "lic-b"]
    assert body["licenseCodes"] == ["111", "222"]
    assert body["labels"] == {"env": "prod"}
    assert body["labelFingerprint"] == "fp=="
    assert body["guestOsFeatures"] == [{"type": "UEFI_COMPATIBLE"}, {"type": "VIRTIO_SCSI_MULTIQUEUE"}]
    assert body["rawDisk"] == {"source": "gs://bucket/image.tar.gz", "sha1Checksum": "sha1val", "containerType": "TAR"}
    assert body["deprecated"] == {"state": "DEPRECATED", "replacement": "projects/p/global/images/new"}
    assert body["imageEncryptionKey"] == {"kmsKeyName": "kms-key"}
    assert body["sourceDiskEncryptionKey"] == {"rawKey": "raw-key"}


def test_gcp_compute_image_insert_error_propagates(mocker):
    """
    Given: A mocked GCP compute client that raises HttpError on insert.
    When: gcp_compute_image_insert is called.
    Then: The HttpError propagates to be handled by main().
    """
    from GCP import gcp_compute_image_insert, GCPServices
    from googleapiclient.errors import HttpError

    args = {"project_id": "p1", "name": "img"}
    resp = MagicMock()
    resp.status = 409
    http_error = HttpError(resp=resp, content=b'{"error": {"message": "already exists"}}')
    mock_compute = mocker.Mock()
    mock_compute.images.return_value.insert.return_value.execute.side_effect = http_error
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    with pytest.raises(HttpError):
        gcp_compute_image_insert(mocker.Mock(spec=Credentials), args)


class TestGCPComputeNetworkPeeringAdd:
    def test_gcp_compute_network_peering_add_minimal_args(self, mocker):
        """
        Given: A mocked GCP Compute service with the minimal required arguments.
        When: gcp_compute_network_peering_add is called with network, name, and peer_network only.
        Then: The addPeering API is called with the nested networkPeering object and operation details are returned.
        """
        from GCP import GCPServices, gcp_compute_network_peering_add

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_add_peering = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.addPeering.return_value = mock_add_peering
        mock_add_peering.execute.return_value = {
            "status": "PENDING",
            "kind": "compute#operation",
            "name": "operation-1",
            "id": "111",
            "operationType": "addPeering",
        }

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {
            "project_id": "test-project",
            "network": "my-network",
            "name": "my-peering",
            "peer_network": "projects/other/global/networks/peer",
        }

        result = gcp_compute_network_peering_add(mock_creds, args)

        mock_networks.addPeering.assert_called_once_with(
            project="test-project",
            network="my-network",
            body={"networkPeering": {"name": "my-peering", "network": "projects/other/global/networks/peer"}},
        )
        assert result.outputs_prefix == "GCP.Compute.Operations"
        assert result.outputs_key_field == "id"

    def test_gcp_compute_network_peering_add_all_args(self, mocker):
        """
        Given: A mocked GCP Compute service with the full peering configuration.
        When: gcp_compute_network_peering_add is called with all the networkPeering fields.
        Then: The addPeering API body is built with the nested networkPeering object and converted booleans.
        """
        from GCP import GCPServices, gcp_compute_network_peering_add

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_add_peering = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.addPeering.return_value = mock_add_peering
        mock_add_peering.execute.return_value = {"id": "222", "name": "operation-2", "status": "DONE"}

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {
            "project_id": "test-project",
            "network": "my-network",
            "name": "peering-1",
            "peer_network": "projects/other/global/networks/peer",
            "exchange_subnet_routes": "true",
        }

        gcp_compute_network_peering_add(mock_creds, args)

        expected_body = {
            "networkPeering": {
                "name": "peering-1",
                "network": "projects/other/global/networks/peer",
                "exchangeSubnetRoutes": True,
            }
        }
        mock_networks.addPeering.assert_called_once_with(project="test-project", network="my-network", body=expected_body)

    def test_gcp_compute_network_peering_add_permission_error(self, mocker):
        """
        Given: A mocked GCP Compute service whose addPeering raises an HttpError.
        When: gcp_compute_network_peering_add is called.
        Then: The HttpError propagates so main() can convert it into a structured permission error.
        """
        from GCP import GCPServices, gcp_compute_network_peering_add
        from googleapiclient.errors import HttpError

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_add_peering = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.addPeering.return_value = mock_add_peering
        mock_resp = mocker.Mock()
        mock_resp.status = 403
        mock_add_peering.execute.side_effect = HttpError(mock_resp, b'{"error": {"message": "Permission denied"}}')

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": "test-project", "network": "my-network", "name": "peering-1"}

        with pytest.raises(HttpError):
            gcp_compute_network_peering_add(mock_creds, args)


class TestGCPComputeDeleteNetwork:
    def test_gcp_compute_network_delete_success(self, mocker):
        """
        Given: A mocked GCP Compute service returning an operation.
        When: gcp_compute_network_delete is called with a project_id and network.
        Then: The delete API is called and operation details are returned under GCP.Compute.Operations.
        """
        from GCP import GCPServices, gcp_compute_network_delete

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_delete = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.delete.return_value = mock_delete
        mock_delete.execute.return_value = {
            "status": "PENDING",
            "kind": "compute#operation",
            "name": "operation-del",
            "id": "333",
            "operationType": "delete",
        }

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": "test-project", "network": "my-network"}

        result = gcp_compute_network_delete(mock_creds, args)

        mock_networks.delete.assert_called_once_with(project="test-project", network="my-network")
        assert result.outputs_prefix == "GCP.Compute.Operations"
        assert result.outputs_key_field == "id"
        assert result.outputs["id"] == "333"

    def test_gcp_compute_network_delete_minimal_response(self, mocker):
        """
        Given: A mocked GCP Compute service returning an operation with few fields.
        When: gcp_compute_network_delete is called.
        Then: The command still returns CommandResults referencing the operation id.
        """
        from GCP import GCPServices, gcp_compute_network_delete

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_delete = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.delete.return_value = mock_delete
        mock_delete.execute.return_value = {"id": "444", "name": "op-min"}

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        result = gcp_compute_network_delete(mock_creds, {"project_id": "test-project", "network": "n"})

        assert result.outputs["id"] == "444"
        assert result.outputs_prefix == "GCP.Compute.Operations"

    def test_gcp_compute_network_delete_permission_error(self, mocker):
        """
        Given: A mocked GCP Compute service whose delete raises an HttpError.
        When: gcp_compute_network_delete is called.
        Then: The HttpError propagates so main() can convert it into a structured permission error.
        """
        from GCP import GCPServices, gcp_compute_network_delete
        from googleapiclient.errors import HttpError

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_delete = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.delete.return_value = mock_delete
        mock_resp = mocker.Mock()
        mock_resp.status = 403
        mock_delete.execute.side_effect = HttpError(mock_resp, b'{"error": {"message": "Permission denied"}}')

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        with pytest.raises(HttpError):
            gcp_compute_network_delete(mock_creds, {"project_id": "test-project", "network": "n"})


class TestGCPComputeNetworkPeeringRemove:
    def test_gcp_compute_network_peering_remove_success(self, mocker):
        """
        Given: A mocked GCP Compute service returning an operation.
        When: gcp_compute_network_peering_remove is called with network and name.
        Then: The removePeering API is called with the name in the body and operation details are returned.
        """
        from GCP import GCPServices, gcp_compute_network_peering_remove

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_remove_peering = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.removePeering.return_value = mock_remove_peering
        mock_remove_peering.execute.return_value = {
            "status": "PENDING",
            "kind": "compute#operation",
            "name": "operation-rp",
            "id": "555",
            "operationType": "removePeering",
        }

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": "test-project", "network": "my-network", "name": "peering-1"}

        result = gcp_compute_network_peering_remove(mock_creds, args)

        mock_networks.removePeering.assert_called_once_with(
            project="test-project", network="my-network", body={"name": "peering-1"}
        )
        assert result.outputs_prefix == "GCP.Compute.Operations"
        assert result.outputs_key_field == "id"
        assert result.outputs["id"] == "555"

    def test_gcp_compute_network_peering_remove_permission_error(self, mocker):
        """
        Given: A mocked GCP Compute service whose removePeering raises an HttpError.
        When: gcp_compute_network_peering_remove is called.
        Then: The HttpError propagates so main() can convert it into a structured permission error.
        """
        from GCP import GCPServices, gcp_compute_network_peering_remove
        from googleapiclient.errors import HttpError

        mock_creds = mocker.Mock()
        mock_compute = mocker.Mock()
        mock_networks = mocker.Mock()
        mock_remove_peering = mocker.Mock()

        mock_compute.networks.return_value = mock_networks
        mock_networks.removePeering.return_value = mock_remove_peering
        mock_resp = mocker.Mock()
        mock_resp.status = 403
        mock_remove_peering.execute.side_effect = HttpError(mock_resp, b'{"error": {"message": "Permission denied"}}')

        mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

        args = {"project_id": "test-project", "network": "my-network", "name": "peering-1"}

        with pytest.raises(HttpError):
            gcp_compute_network_peering_remove(mock_creds, args)


# ---------------------------------------------------------------------------
# Compute Addresses commands
# ---------------------------------------------------------------------------


def test_compute_address_get_success(mocker):
    """
    Given: A regional address name, region, and project.
    When: compute_address_get is called.
    Then: It returns CommandResults with the GCP.Compute.Addresses prefix and calls the API correctly.
    """
    from GCP import compute_address_get

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.get.return_value.execute.return_value = {"name": "addr-1", "id": "1", "address": "1.2.3.4"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_address_get(mock_creds, {"project_id": "p1", "region": "us-central1", "address": "addr-1"})

    called_kwargs = mock_addresses.get.call_args[1]
    assert called_kwargs["project"] == "p1"
    assert called_kwargs["region"] == "us-central1"
    assert called_kwargs["address"] == "addr-1"
    assert res.outputs_prefix == "GCP.Compute.Addresses"
    assert res.outputs["id"] == "1"


def test_compute_address_list_with_pagination_and_filter(mocker):
    """
    Given: Pagination and filter arguments for a regional address list.
    When: compute_address_list is called.
    Then: The API is called with the mapped kwargs and the next token is returned in outputs.
    """
    from GCP import compute_address_list

    args = {
        "project_id": "p1",
        "region": "us-central1",
        "limit": "2",
        "next_token": "t0",
        "filter": "name eq addr-*",
        "order_by": "creationTimestamp desc",
    }

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.list.return_value.execute.return_value = {
        "items": [{"name": "addr-1", "id": "1", "address": "1.2.3.4"}],
        "nextPageToken": "t1",
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_address_list(mock_creds, args)

    called_kwargs = mock_addresses.list.call_args[1]
    assert called_kwargs["project"] == "p1"
    assert called_kwargs["region"] == "us-central1"
    assert called_kwargs["maxResults"] == 2
    assert called_kwargs["pageToken"] == "t0"
    assert called_kwargs["filter"] == "name eq addr-*"
    assert called_kwargs["orderBy"] == "creationTimestamp desc"
    assert res.outputs["GCP.Compute(true)"]["AddressesNextToken"] == "t1"


def test_compute_address_list_empty_response(mocker):
    """
    Given: A regional address list that returns no items and no next token.
    When: compute_address_list is called.
    Then: It returns a "No addresses found." message and writes nothing to the context.
    """
    from GCP import compute_address_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.list.return_value.execute.return_value = {}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_address_list(mock_creds, {"project_id": "p1", "region": "us-central1"})

    assert res.readable_output == "No addresses found."
    assert not res.outputs


def test_compute_address_list_logs_response_warning(mocker):
    """
    Given: A regional address list response containing a top-level 'warning' block.
    When: compute_address_list is called.
    Then: The warning is written to the debug log and the returned items are unaffected.
    """
    from GCP import compute_address_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.list.return_value.execute.return_value = {
        "items": [{"name": "addr-1", "id": "1"}],
        "warning": {"code": "NO_RESULTS_ON_PAGE", "message": "There are no results for scope."},
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    debug_mock = mocker.patch("GCP.demisto.debug")

    res = compute_address_list(mock_creds, {"project_id": "p1", "region": "us-central1"})

    assert res.outputs["GCP.Compute.Addresses(val.id && val.id == obj.id)"] == [{"name": "addr-1", "id": "1"}]
    assert any("NO_RESULTS_ON_PAGE" in str(call) for call in debug_mock.call_args_list)


def test_compute_global_address_list_logs_response_warning(mocker):
    """
    Given: A global address list response containing a top-level 'warning' block.
    When: compute_global_address_list is called.
    Then: The warning is written to the debug log and the returned items are unaffected.
    """
    from GCP import compute_global_address_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_global_addresses = mocker.Mock()
    mock_compute.globalAddresses.return_value = mock_global_addresses
    mock_global_addresses.list.return_value.execute.return_value = {
        "items": [{"name": "global-addr-1", "id": "1"}],
        "warning": {"code": "NO_RESULTS_ON_PAGE", "message": "There are no results for scope."},
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    debug_mock = mocker.patch("GCP.demisto.debug")

    res = compute_global_address_list(mock_creds, {"project_id": "p1"})

    assert res.outputs["GCP.Compute.Addresses(val.id && val.id == obj.id)"] == [{"name": "global-addr-1", "id": "1"}]
    assert any("NO_RESULTS_ON_PAGE" in str(call) for call in debug_mock.call_args_list)


def test_compute_address_aggregated_list_logs_scope_warning(mocker):
    """
    Given: An aggregated address response where one scope holds a warning and another holds addresses.
    When: compute_address_aggregated_list is called.
    Then: The warning scope is logged and skipped, and only the real addresses are returned.
    """
    from GCP import compute_address_aggregated_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.aggregatedList.return_value.execute.return_value = {
        "items": {
            "regions/us-central1": {"addresses": [{"name": "addr-1", "id": "1"}]},
            "regions/us-east1": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
        }
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)
    debug_mock = mocker.patch("GCP.demisto.debug")

    res = compute_address_aggregated_list(mock_creds, {"project_id": "p1"})

    assert res.outputs["GCP.Compute.Addresses(val.id && val.id == obj.id)"] == [{"name": "addr-1", "id": "1"}]
    assert any("regions/us-east1" in str(call) for call in debug_mock.call_args_list)


def test_compute_address_list_invalid_limit(mocker):
    """
    Given: A limit above the allowed maximum.
    When: compute_address_list is called.
    Then: It raises a DemistoException from validate_limit.
    """
    from GCP import compute_address_list
    from CommonServerPython import DemistoException

    mocker.patch("GCPCOOCApiModule.build", return_value=mocker.Mock())

    with pytest.raises(DemistoException, match="acceptable values of the argument limit"):
        compute_address_list(mocker.Mock(spec=Credentials), {"project_id": "p1", "region": "us-central1", "limit": "999"})


def test_compute_address_aggregated_list_success(mocker):
    """
    Given: An aggregated address response spanning multiple regions.
    When: compute_address_aggregated_list is called.
    Then: The addresses from all scopes are flattened into the outputs.
    """
    from GCP import compute_address_aggregated_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.aggregatedList.return_value.execute.return_value = {
        "items": {
            "regions/us-central1": {"addresses": [{"name": "addr-1", "id": "1"}]},
            "regions/us-east1": {"addresses": [{"name": "addr-2", "id": "2"}]},
            "regions/empty": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
        },
        "nextPageToken": "t1",
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_address_aggregated_list(mock_creds, {"project_id": "p1"})

    addresses = res.outputs["GCP.Compute.Addresses(val.id && val.id == obj.id)"]
    assert {a["id"] for a in addresses} == {"1", "2"}
    assert res.outputs["GCP.Compute(true)"]["AggregatedAddressesNextToken"] == "t1"


def test_compute_address_insert_full_body(mocker):
    """
    Given: All supported args for creating a regional address.
    When: compute_address_insert is called.
    Then: The request body reflects all conversions and the name is lowercased.
    """
    from GCP import compute_address_insert

    args = {
        "project_id": "p1",
        "region": "us-central1",
        "name": "Addr-1",
        "description": "desc",
        "address": "10.0.0.5",
        "prefix_length": "24",
        "network_tier": "PREMIUM",
        "address_type": "INTERNAL",
        "purpose": "GCE_ENDPOINT",
        "subnetwork": "sub-1",
        "network": "net-1",
    }

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.insert.return_value.execute.return_value = {"id": "op-1", "status": "PENDING"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_address_insert(mock_creds, args)

    body = mock_addresses.insert.call_args[1]["body"]
    assert body["name"] == "addr-1"
    assert body["prefixLength"] == 24
    assert body["networkTier"] == "PREMIUM"
    assert body["addressType"] == "INTERNAL"
    assert body["subnetwork"] == "sub-1"
    assert mock_addresses.insert.call_args[1]["region"] == "us-central1"
    assert res.outputs_prefix == "GCP.Compute.Operations"


def test_compute_address_insert_minimal_body(mocker):
    """
    Given: Minimal args for creating a regional address.
    When: compute_address_insert is called.
    Then: Only the name is included in the request body and optional fields are omitted.
    """
    from GCP import compute_address_insert

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.insert.return_value.execute.return_value = {"id": "op-1", "status": "PENDING"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    compute_address_insert(mock_creds, {"project_id": "p1", "region": "us-central1", "name": "addr-1"})

    body = mock_addresses.insert.call_args[1]["body"]
    assert body == {"name": "addr-1"}


def test_compute_address_delete_success(mocker):
    """
    Given: A regional address name, region, and project.
    When: compute_address_delete is called.
    Then: The delete API is called and an Operations result is returned.
    """
    from GCP import compute_address_delete

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.delete.return_value.execute.return_value = {"id": "op-1", "status": "PENDING", "operationType": "delete"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_address_delete(mock_creds, {"project_id": "p1", "region": "us-central1", "address": "addr-1"})

    called_kwargs = mock_addresses.delete.call_args[1]
    assert called_kwargs["project"] == "p1"
    assert called_kwargs["region"] == "us-central1"
    assert called_kwargs["address"] == "addr-1"
    assert res.outputs_prefix == "GCP.Compute.Operations"


# ---------------------------------------------------------------------------
# Compute Global Addresses commands
# ---------------------------------------------------------------------------


def test_compute_global_address_get_success(mocker):
    """
    Given: A global address name and project.
    When: compute_global_address_get is called.
    Then: It returns CommandResults with the GCP.Compute.Addresses prefix and calls the global API.
    """
    from GCP import compute_global_address_get

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_global = mocker.Mock()
    mock_compute.globalAddresses.return_value = mock_global
    mock_global.get.return_value.execute.return_value = {"name": "gaddr-1", "id": "1", "address": "1.2.3.4"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_global_address_get(mock_creds, {"project_id": "p1", "address": "gaddr-1"})

    called_kwargs = mock_global.get.call_args[1]
    assert called_kwargs["project"] == "p1"
    assert called_kwargs["address"] == "gaddr-1"
    assert res.outputs_prefix == "GCP.Compute.Addresses"


def test_compute_global_address_list_with_pagination(mocker):
    """
    Given: Pagination arguments for a global address list.
    When: compute_global_address_list is called.
    Then: The API is called with mapped kwargs and the next token is returned in outputs.
    """
    from GCP import compute_global_address_list

    args = {"project_id": "p1", "limit": "5", "next_token": "a", "filter": "name eq gaddr-*"}

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_global = mocker.Mock()
    mock_compute.globalAddresses.return_value = mock_global
    mock_global.list.return_value.execute.return_value = {
        "items": [{"name": "gaddr-1", "id": "1"}],
        "nextPageToken": "b",
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_global_address_list(mock_creds, args)

    called_kwargs = mock_global.list.call_args[1]
    assert "region" not in called_kwargs
    assert called_kwargs["maxResults"] == 5
    assert called_kwargs["pageToken"] == "a"
    assert called_kwargs["filter"] == "name eq gaddr-*"
    assert res.outputs["GCP.Compute(true)"]["GlobalAddressesNextToken"] == "b"


def test_compute_global_address_insert_full_body(mocker):
    """
    Given: All supported args for creating a global address, including ip_version.
    When: compute_global_address_insert is called.
    Then: The request body reflects the conversions, includes ipVersion, and is sent without a region.
    """
    from GCP import compute_global_address_insert

    args = {
        "project_id": "p1",
        "name": "GAddr-1",
        "description": "desc",
        "address": "10.0.0.5",
        "prefix_length": "24",
        "network_tier": "PREMIUM",
        "ip_version": "IPV6",
        "address_type": "EXTERNAL",
        "purpose": "VPC_PEERING",
        "subnetwork": "sub-1",
        "network": "net-1",
    }

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_global = mocker.Mock()
    mock_compute.globalAddresses.return_value = mock_global
    mock_global.insert.return_value.execute.return_value = {"id": "op-1", "status": "PENDING"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_global_address_insert(mock_creds, args)

    body = mock_global.insert.call_args[1]["body"]
    assert body["name"] == "gaddr-1"
    assert body["prefixLength"] == 24
    assert body["ipVersion"] == "IPV6"
    assert body["addressType"] == "EXTERNAL"
    assert "region" not in mock_global.insert.call_args[1]
    assert res.outputs_prefix == "GCP.Compute.Operations"


def test_compute_global_address_delete_success(mocker):
    """
    Given: A global address name and project.
    When: compute_global_address_delete is called.
    Then: The delete API is called and an Operations result is returned.
    """
    from GCP import compute_global_address_delete

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_global = mocker.Mock()
    mock_compute.globalAddresses.return_value = mock_global
    mock_global.delete.return_value.execute.return_value = {"id": "op-1", "status": "PENDING", "operationType": "delete"}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_global_address_delete(mock_creds, {"project_id": "p1", "address": "gaddr-1"})

    called_kwargs = mock_global.delete.call_args[1]
    assert called_kwargs["project"] == "p1"
    assert called_kwargs["address"] == "gaddr-1"
    assert "region" not in called_kwargs
    assert res.outputs_prefix == "GCP.Compute.Operations"


def test_compute_address_aggregated_list_empty_response(mocker):
    """
    Given: An aggregated address response where every scope holds no addresses.
    When: compute_address_aggregated_list is called.
    Then: It returns a "No addresses found." message and writes nothing to the context.
    """
    from GCP import compute_address_aggregated_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.aggregatedList.return_value.execute.return_value = {
        "items": {"regions/us-central1": {"warning": {"code": "NO_RESULTS_ON_PAGE"}}}
    }

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_address_aggregated_list(mock_creds, {"project_id": "p1"})

    assert res.readable_output == "No addresses found."
    assert not res.outputs


def test_compute_global_address_list_empty_response(mocker):
    """
    Given: A global address list that returns no items.
    When: compute_global_address_list is called.
    Then: It returns a "No global addresses found." message and writes nothing to the context.
    """
    from GCP import compute_global_address_list

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_global = mocker.Mock()
    mock_compute.globalAddresses.return_value = mock_global
    mock_global.list.return_value.execute.return_value = {}

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_global_address_list(mock_creds, {"project_id": "p1"})

    assert res.readable_output == "No global addresses found."
    assert not res.outputs


def test_compute_global_address_list_invalid_limit(mocker):
    """
    Given: A limit above the allowed maximum.
    When: compute_global_address_list is called.
    Then: It raises a DemistoException from validate_limit.
    """
    from GCP import compute_global_address_list
    from CommonServerPython import DemistoException

    mocker.patch("GCPCOOCApiModule.build", return_value=mocker.Mock())

    with pytest.raises(DemistoException, match="acceptable values of the argument limit"):
        compute_global_address_list(mocker.Mock(spec=Credentials), {"project_id": "p1", "limit": "999"})


def test_compute_address_list_http_error_propagates(mocker):
    """
    Given: The Compute API raises an HttpError for the address list request.
    When: compute_address_list is called.
    Then: The error propagates so main can route it to handle_permission_error.
    """
    from GCP import compute_address_list
    from googleapiclient.errors import HttpError

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.list.return_value.execute.side_effect = _make_http_error(403, "permission denied")

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    with pytest.raises(HttpError):
        compute_address_list(mock_creds, {"project_id": "p1", "region": "us-central1"})


def test_compute_address_insert_http_error_propagates(mocker):
    """
    Given: The Compute API raises an HttpError for the address insert request.
    When: compute_address_insert is called.
    Then: The error propagates instead of being swallowed by the command function.
    """
    from GCP import compute_address_insert
    from googleapiclient.errors import HttpError

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_addresses = mocker.Mock()
    mock_compute.addresses.return_value = mock_addresses
    mock_addresses.insert.return_value.execute.side_effect = _make_http_error(403, "permission denied")

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    with pytest.raises(HttpError):
        compute_address_insert(mock_creds, {"project_id": "p1", "region": "us-central1", "name": "addr-1"})


def test_compute_global_address_delete_http_error_propagates(mocker):
    """
    Given: The Compute API raises an HttpError for the global address delete request.
    When: compute_global_address_delete is called.
    Then: The error propagates instead of being swallowed by the command function.
    """
    from GCP import compute_global_address_delete
    from googleapiclient.errors import HttpError

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_global = mocker.Mock()
    mock_compute.globalAddresses.return_value = mock_global
    mock_global.delete.return_value.execute.side_effect = _make_http_error(404, "not found")

    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    with pytest.raises(HttpError):
        compute_global_address_delete(mock_creds, {"project_id": "p1", "address": "gaddr-1"})


@pytest.mark.parametrize(
    "command_name, permission",
    [
        ("gcp-compute-address-list", "compute.addresses.list"),
        ("gcp-compute-address-insert", "compute.addresses.create"),
        ("gcp-compute-address-delete", "compute.addresses.delete"),
        ("gcp-compute-global-address-get", "compute.globalAddresses.get"),
        ("gcp-compute-global-address-insert", "compute.globalAddresses.create"),
    ],
)
def test_handle_permission_error_for_address_commands(mocker, command_name, permission):
    """
    Given: A 403 HttpError naming a permission required by an address command.
    When: handle_permission_error is called for that command.
    Then: The missing permission is reported through return_multiple_permissions_error.
    """
    from GCP import GCPIntegration
    from googleapiclient.errors import HttpError

    mock_resp = mocker.MagicMock()
    mock_resp.status = 403
    mock_resp.get.return_value = "application/json"

    error_content = {
        "error": {
            "errors": [{"reason": "forbidden"}],
            "message": f"Required '{permission}' permission for 'projects/test-project'",
        }
    }
    http_error = HttpError(mock_resp, json.dumps(error_content).encode())

    mocker.patch("GCP.demisto.debug")
    mock_return_error = mocker.patch("GCPCOOCApiModule.return_multiple_permissions_error")

    GCPIntegration.handle_permission_error(http_error, "test-project", command_name)

    mock_return_error.assert_called_once()
    error_entries = mock_return_error.call_args[0][0]
    assert len(error_entries) == 1
    assert error_entries[0]["account_id"] == "test-project"
    assert error_entries[0]["name"] == permission


# ---------------------------------------------------------------------------
# Compute Operations commands (get / list / delete for global / zone / region)
# ---------------------------------------------------------------------------


def test_compute_global_operation_get_success(mocker):
    """
    Given: A mocked GCP compute client returning a global operation resource.
    When: compute_global_operation_get is called with project_id and operation.
    Then: It returns CommandResults with the GCP.Compute.Operations prefix and the correct request kwargs.
    """
    from GCP import compute_global_operation_get

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_global = mocker.Mock()
    mock_compute.globalOperations.return_value = mock_global
    mock_global.get.return_value.execute.return_value = {"id": "op-1", "name": "operation-1", "status": "DONE"}
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_global_operation_get(mock_creds, {"project_id": "p1", "operation": "operation-1"})

    called_kwargs = mock_global.get.call_args[1]
    assert called_kwargs["project"] == "p1"
    assert called_kwargs["operation"] == "operation-1"
    assert res.outputs_prefix == "GCP.Compute.Operations"
    assert res.outputs["id"] == "op-1"


def test_compute_zone_operation_get_success(mocker):
    """
    Given: A mocked GCP compute client returning a zone operation resource.
    When: compute_zone_operation_get is called with project_id, zone, and operation.
    Then: It returns CommandResults with the GCP.Compute.Operations prefix and passes the zone in the request.
    """
    from GCP import compute_zone_operation_get

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_zone = mocker.Mock()
    mock_compute.zoneOperations.return_value = mock_zone
    mock_zone.get.return_value.execute.return_value = {"id": "op-2", "name": "operation-2", "zone": "us-central1-a"}
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_zone_operation_get(mock_creds, {"project_id": "p1", "zone": "us-central1-a", "operation": "operation-2"})

    called_kwargs = mock_zone.get.call_args[1]
    assert called_kwargs["zone"] == "us-central1-a"
    assert called_kwargs["operation"] == "operation-2"
    assert res.outputs_prefix == "GCP.Compute.Operations"
    assert res.outputs["id"] == "op-2"


def test_compute_zone_operation_get_normalizes_zone_url(mocker):
    """
    Given: A mocked GCP compute client and a zone provided as a full GCP zone URL.
    When: compute_zone_operation_get is called.
    Then: The zone is normalized to its bare name via extract_zone_name before the API call.
    """
    from GCP import compute_zone_operation_get

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_zone = mocker.Mock()
    mock_compute.zoneOperations.return_value = mock_zone
    mock_zone.get.return_value.execute.return_value = {"id": "op-2", "name": "operation-2"}
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    zone_url = "https://www.googleapis.com/compute/v1/projects/p1/zones/us-central1-a"
    compute_zone_operation_get(mock_creds, {"project_id": "p1", "zone": zone_url, "operation": "operation-2"})

    assert mock_zone.get.call_args[1]["zone"] == "us-central1-a"


def test_compute_region_operation_get_success(mocker):
    """
    Given: A mocked GCP compute client returning a region operation resource.
    When: compute_region_operation_get is called with project_id, region, and operation.
    Then: It returns CommandResults with the GCP.Compute.Operations prefix and passes the region in the request.
    """
    from GCP import compute_region_operation_get

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_region = mocker.Mock()
    mock_compute.regionOperations.return_value = mock_region
    mock_region.get.return_value.execute.return_value = {"id": "op-3", "name": "operation-3", "region": "us-central1"}
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_region_operation_get(mock_creds, {"project_id": "p1", "region": "us-central1", "operation": "operation-3"})

    called_kwargs = mock_region.get.call_args[1]
    assert called_kwargs["region"] == "us-central1"
    assert called_kwargs["operation"] == "operation-3"
    assert res.outputs_prefix == "GCP.Compute.Operations"
    assert res.outputs["id"] == "op-3"


def test_compute_global_operation_list_with_pagination_and_filter(mocker):
    """
    Given: Pagination, filter, and order_by arguments for global operations.
    When: compute_global_operation_list is called.
    Then: The next token is returned under GCP.Compute.GlobalOperationsNextToken and the request kwargs are correct.
    """
    from GCP import compute_global_operation_list

    args = {"project_id": "p1", "limit": "2", "next_token": "t0", "filter": "status = DONE", "order_by": "creationTimestamp desc"}

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_global = mocker.Mock()
    mock_compute.globalOperations.return_value = mock_global
    mock_global.list.return_value.execute.return_value = {
        "items": [{"name": "op-1", "id": "1"}],
        "nextPageToken": "t1",
    }
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_global_operation_list(mock_creds, args)

    called_kwargs = mock_global.list.call_args[1]
    assert called_kwargs["project"] == "p1"
    assert called_kwargs["maxResults"] == 2
    assert called_kwargs["pageToken"] == "t0"
    assert called_kwargs["filter"] == "status = DONE"
    assert called_kwargs["orderBy"] == "creationTimestamp desc"
    assert res.outputs["GCP.Compute(true)"]["GlobalOperationsNextToken"] == "t1"


def test_compute_zone_operation_list_empty(mocker):
    """
    Given: A zone operations list response with no items and no next token.
    When: compute_zone_operation_list is called.
    Then: It returns a "no results" readable output and no context outputs.
    """
    from GCP import compute_zone_operation_list

    args = {"project_id": "p1", "zone": "us-central1-a", "limit": "10"}

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_zone = mocker.Mock()
    mock_compute.zoneOperations.return_value = mock_zone
    mock_zone.list.return_value.execute.return_value = {}
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_zone_operation_list(mock_creds, args)

    called_kwargs = mock_zone.list.call_args[1]
    assert called_kwargs["zone"] == "us-central1-a"
    assert res.readable_output == "No zone operations were found."
    assert not res.outputs


def test_compute_region_operation_list_success(mocker):
    """
    Given: A region operations list response with items.
    When: compute_region_operation_list is called.
    Then: It returns the operations under GCP.Compute.Operations and passes the region in the request.
    """
    from GCP import compute_region_operation_list

    args = {"project_id": "p1", "region": "us-central1"}

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_region = mocker.Mock()
    mock_compute.regionOperations.return_value = mock_region
    mock_region.list.return_value.execute.return_value = {"items": [{"name": "op-r", "id": "5"}]}
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_region_operation_list(mock_creds, args)

    called_kwargs = mock_region.list.call_args[1]
    assert called_kwargs["region"] == "us-central1"
    assert res.outputs["GCP.Compute.Operations(val.id && val.id == obj.id)"][0]["id"] == "5"


def test_compute_operation_list_invalid_limit(mocker):
    """
    Given: A limit argument outside the acceptable range (1-500).
    When: compute_global_operation_list is called.
    Then: A DemistoException is raised by validate_limit.
    """
    from GCP import compute_global_operation_list, DemistoException

    mock_creds = mocker.Mock(spec=Credentials)
    mocker.patch("GCPCOOCApiModule.build", return_value=mocker.Mock())

    with pytest.raises(DemistoException, match="acceptable values of the argument limit"):
        compute_global_operation_list(mock_creds, {"project_id": "p1", "limit": "1000"})


def test_compute_global_operation_delete_success(mocker):
    """
    Given: A global operation name.
    When: compute_global_operation_delete is called.
    Then: The delete request is issued and a success readable output is returned.
    """
    from GCP import compute_global_operation_delete

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_global = mocker.Mock()
    mock_compute.globalOperations.return_value = mock_global
    mock_global.delete.return_value.execute.return_value = {}
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_global_operation_delete(mock_creds, {"project_id": "p1", "operation": "op-1"})

    called_kwargs = mock_global.delete.call_args[1]
    assert called_kwargs["project"] == "p1"
    assert called_kwargs["operation"] == "op-1"
    assert "successfully deleted" in res.readable_output
    assert "op-1" in res.readable_output


def test_compute_zone_operation_delete_success(mocker):
    """
    Given: A zone operation name and zone.
    When: compute_zone_operation_delete is called.
    Then: The delete request is issued with the zone and a success readable output is returned.
    """
    from GCP import compute_zone_operation_delete

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_zone = mocker.Mock()
    mock_compute.zoneOperations.return_value = mock_zone
    mock_zone.delete.return_value.execute.return_value = {}
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_zone_operation_delete(mock_creds, {"project_id": "p1", "zone": "us-central1-a", "operation": "op-2"})

    called_kwargs = mock_zone.delete.call_args[1]
    assert called_kwargs["zone"] == "us-central1-a"
    assert called_kwargs["operation"] == "op-2"
    assert "successfully deleted" in res.readable_output


def test_compute_region_operation_delete_success(mocker):
    """
    Given: A region operation name and region.
    When: compute_region_operation_delete is called.
    Then: The delete request is issued with the region and a success readable output is returned.
    """
    from GCP import compute_region_operation_delete

    mock_creds = mocker.Mock(spec=Credentials)
    mock_compute = mocker.Mock()
    mock_region = mocker.Mock()
    mock_compute.regionOperations.return_value = mock_region
    mock_region.delete.return_value.execute.return_value = {}
    mocker.patch("GCPCOOCApiModule.build", return_value=mock_compute)

    res = compute_region_operation_delete(mock_creds, {"project_id": "p1", "region": "us-central1", "operation": "op-3"})

    called_kwargs = mock_region.delete.call_args[1]
    assert called_kwargs["region"] == "us-central1"
    assert called_kwargs["operation"] == "op-3"
    assert "successfully deleted" in res.readable_output


# ---------------------------------------------------------------------------
# Instance group commands
# ---------------------------------------------------------------------------


def _mock_instance_groups_resource(mocker, method_name: str, response):
    """
    Builds a mocked Compute client whose instanceGroups().<method_name>().execute() returns response.

    Args:
        mocker: The pytest-mock fixture.
        method_name (str): The instanceGroups method to mock, e.g. "list" or "addInstances".
        response: The value returned by execute(), or an Exception instance to raise.

    Returns:
        tuple: The mocked instanceGroups resource and the mocked credentials.
    """
    from GCP import GCPServices

    mock_creds = mocker.Mock()
    mock_compute = mocker.Mock()
    mock_instance_groups = mocker.Mock()
    mock_request = mocker.Mock()

    if isinstance(response, Exception):
        mock_request.execute.side_effect = response
    else:
        mock_request.execute.return_value = response

    getattr(mock_instance_groups, method_name).return_value = mock_request
    mock_compute.instanceGroups.return_value = mock_instance_groups
    mocker.patch.object(GCPServices.COMPUTE, "build", return_value=mock_compute)

    return mock_instance_groups, mock_creds


class TestParseNamedPorts:
    def test_parse_named_ports_multiple_ports(self):
        """
        Given: A semicolon-separated named ports string with two entries.
        When: parse_named_ports is called.
        Then: It returns a list of dictionaries with lowercase names and numeric ports.
        """
        from GCP import parse_named_ports

        assert parse_named_ports("name=HTTP,port=80;name=https,port=443") == [
            {"name": "http", "port": 80},
            {"name": "https", "port": 443},
        ]

    def test_parse_named_ports_with_surrounding_whitespace(self):
        """
        Given: A named ports string with spaces around the semicolon separator.
        When: parse_named_ports is called.
        Then: Each entry is stripped before matching and parsed successfully.
        """
        from GCP import parse_named_ports

        assert parse_named_ports(" name=http,port=80 ; name=https,port=443 ") == [
            {"name": "http", "port": 80},
            {"name": "https", "port": 443},
        ]

    def test_parse_named_ports_invalid_format_raises(self):
        """
        Given: A named ports string that does not match the expected format.
        When: parse_named_ports is called.
        Then: It raises a ValueError explaining the expected format.
        """
        from GCP import parse_named_ports

        with pytest.raises(ValueError, match="Could not parse field"):
            parse_named_ports("http:80")


class TestGCPComputeInstanceGroupsList:
    def test_gcp_compute_instance_groups_list_success(self, mocker):
        """
        Given: A mocked Compute API returning two instance groups without a next page token.
        When: gcp_compute_instance_groups_list is called with project_id and zone.
        Then: It returns the instance groups in the context outputs and calls the API with the expected parameters.
        """
        from GCP import gcp_compute_instance_groups_list

        response = {
            "items": [
                {"id": "1", "name": "group-a", "zone": "us-central1-a", "size": 2},
                {"id": "2", "name": "group-b", "zone": "us-central1-a", "size": 0},
            ],
            "selfLink": "https://www.googleapis.com/compute/v1/projects/test-project/zones/us-central1-a/instanceGroups",
        }
        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "list", response)

        args = {"project_id": "test-project", "zone": "us-central1-a"}
        result = gcp_compute_instance_groups_list(mock_creds, args)

        assert result.outputs["GCP.Compute.InstanceGroups(val.id && val.id == obj.id)"] == response["items"]
        assert "group-a" in result.readable_output
        mock_instance_groups.list.assert_called_once_with(
            project="test-project",
            zone="us-central1-a",
            maxResults=50,
        )

    def test_gcp_compute_instance_groups_list_with_next_page_token(self, mocker):
        """
        Given: A mocked Compute API returning a nextPageToken.
        When: gcp_compute_instance_groups_list is called.
        Then: The next page token is returned in the outputs.
        """
        from GCP import gcp_compute_instance_groups_list

        response = {"items": [{"id": "1", "name": "group-a"}], "nextPageToken": "token-123"}
        _mock_instance_groups_resource(mocker, "list", response)
        mock_creds = mocker.Mock()

        args = {"project_id": "test-project", "zone": "us-central1-a"}
        result = gcp_compute_instance_groups_list(mock_creds, args)

        assert result.outputs["GCP.Compute(true)"]["InstanceGroupsNextToken"] == "token-123"

    def test_gcp_compute_instance_groups_list_empty_response(self, mocker):
        """
        Given: A mocked Compute API returning no instance groups.
        When: gcp_compute_instance_groups_list is called.
        Then: The instance groups entry is empty, no warning key is set and the readable output reports no results.
        """
        from GCP import gcp_compute_instance_groups_list

        _mock_instance_groups_resource(mocker, "list", {})
        mock_creds = mocker.Mock()

        args = {"project_id": "test-project", "zone": "us-central1-a"}
        result = gcp_compute_instance_groups_list(mock_creds, args)

        assert result.outputs["GCP.Compute.InstanceGroups(val.id && val.id == obj.id)"] == []
        assert "InstanceGroupsWarning" not in result.outputs["GCP.Compute(true)"]
        assert "**No entries.**" in result.readable_output

    def test_gcp_compute_instance_groups_list_response_warning(self, mocker):
        """
        Given: A mocked Compute API returning a top-level warning instead of instance groups.
        When: gcp_compute_instance_groups_list is called.
        Then: The warning is surfaced to the user under the InstanceGroupsWarning context key.
        """
        from GCP import gcp_compute_instance_groups_list

        warning = {"code": "NO_RESULTS_ON_PAGE", "message": "There are no results for scope 'us-central1-a' on this page."}
        _mock_instance_groups_resource(mocker, "list", {"warning": warning})
        mock_creds = mocker.Mock()

        args = {"project_id": "test-project", "zone": "us-central1-a"}
        result = gcp_compute_instance_groups_list(mock_creds, args)

        assert result.outputs["GCP.Compute(true)"]["InstanceGroupsWarning"] == warning

    def test_gcp_compute_instance_groups_list_invalid_limit_raises(self, mocker):
        """
        Given: A limit argument above the maximum allowed value.
        When: gcp_compute_instance_groups_list is called.
        Then: A DemistoException is raised before any API call is made.
        """
        from GCP import gcp_compute_instance_groups_list
        from CommonServerPython import DemistoException

        mock_creds = mocker.Mock()
        args = {"project_id": "test-project", "zone": "us-central1-a", "limit": "501"}

        with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 500"):
            gcp_compute_instance_groups_list(mock_creds, args)


class TestGCPComputeInstanceGroupsAggregatedList:
    def test_gcp_compute_instance_groups_aggregated_list_success(self, mocker):
        """
        Given: A mocked Compute API returning instance groups scoped by zone, including a scope that returned a warning.
        When: gcp_compute_instance_groups_aggregated_list is called.
        Then: The groups from every scope without a warning are flattened into a single list in the outputs.
        """
        from GCP import gcp_compute_instance_groups_aggregated_list

        response = {
            "items": {
                "zones/us-central1-a": {"instanceGroups": [{"id": "1", "name": "group-a"}]},
                "zones/us-east1-b": {"instanceGroups": [{"id": "2", "name": "group-b"}]},
                "zones/europe-west1-c": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
            }
        }
        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "aggregatedList", response)

        args = {"project_id": "test-project"}
        result = gcp_compute_instance_groups_aggregated_list(mock_creds, args)

        assert result.outputs["GCP.Compute.InstanceGroups(val.id && val.id == obj.id)"] == [
            {"id": "1", "name": "group-a"},
            {"id": "2", "name": "group-b"},
        ]
        mock_instance_groups.aggregatedList.assert_called_once_with(project="test-project", maxResults=50)

    def test_gcp_compute_instance_groups_aggregated_list_scope_warning_is_logged(self, mocker):
        """
        Given: A mocked Compute API returning a scope that holds both a warning and instance groups.
        When: gcp_compute_instance_groups_aggregated_list is called.
        Then: The scope is skipped and its warning is logged instead of being silently ignored.
        """
        from GCP import gcp_compute_instance_groups_aggregated_list

        response = {
            "items": {
                "zones/us-central1-a": {"instanceGroups": [{"id": "1", "name": "group-a"}]},
                "zones/us-east1-b": {"warning": {"code": "NO_RESULTS_ON_PAGE"}, "instanceGroups": []},
            },
            "warning": {"code": "NO_RESULTS_ON_PAGE"},
        }
        _mock_instance_groups_resource(mocker, "aggregatedList", response)
        debug_mock = mocker.patch("demistomock.debug")
        mock_creds = mocker.Mock()

        result = gcp_compute_instance_groups_aggregated_list(mock_creds, {"project_id": "test-project"})

        assert result.outputs["GCP.Compute(true)"]["AggregatedInstanceGroupsWarning"] == {"code": "NO_RESULTS_ON_PAGE"}
        assert result.outputs["GCP.Compute.InstanceGroups(val.id && val.id == obj.id)"] == [{"id": "1", "name": "group-a"}]
        assert any("returned a warning" in str(call) for call in debug_mock.call_args_list)

    def test_gcp_compute_instance_groups_aggregated_list_empty_response(self, mocker):
        """
        Given: A mocked Compute API returning no aggregated items.
        When: gcp_compute_instance_groups_aggregated_list is called.
        Then: The instance groups entry is empty, no warning key is set and the readable output reports no results.
        """
        from GCP import gcp_compute_instance_groups_aggregated_list

        _mock_instance_groups_resource(mocker, "aggregatedList", {})
        mock_creds = mocker.Mock()

        result = gcp_compute_instance_groups_aggregated_list(mock_creds, {"project_id": "test-project"})

        assert result.outputs["GCP.Compute.InstanceGroups(val.id && val.id == obj.id)"] == []
        assert "AggregatedInstanceGroupsWarning" not in result.outputs["GCP.Compute(true)"]
        assert "**No entries.**" in result.readable_output

    def test_gcp_compute_instance_groups_aggregated_list_api_error(self, mocker):
        """
        Given: A mocked Compute API that fails when listing the instance groups.
        When: gcp_compute_instance_groups_aggregated_list is called.
        Then: The exception propagates so main() can map it to a permission error.
        """
        from GCP import gcp_compute_instance_groups_aggregated_list

        _mock_instance_groups_resource(mocker, "aggregatedList", Exception("Permission denied"))
        mock_creds = mocker.Mock()

        with pytest.raises(Exception, match="Permission denied"):
            gcp_compute_instance_groups_aggregated_list(mock_creds, {"project_id": "test-project"})


class TestGCPComputeInstanceGroupInstancesList:
    def test_gcp_compute_instance_group_instances_list_success(self, mocker):
        """
        Given: A mocked Compute API returning the instances of an instance group and an instance_state filter.
        When: gcp_compute_instance_group_instances_list is called.
        Then: The instances are nested under the instance group in the outputs and the state filter is sent in the body.
        """
        from GCP import gcp_compute_instance_group_instances_list

        response = {
            "items": [
                {"instance": "https://compute/v1/projects/p/zones/z/instances/vm-1", "status": "RUNNING"},
                {"instance": "https://compute/v1/projects/p/zones/z/instances/vm-2", "status": "RUNNING"},
            ]
        }
        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "listInstances", response)
        mocker.patch("demistomock.context", return_value={})

        args = {
            "project_id": "test-project",
            "zone": "us-central1-a",
            "instance_group": "group-a",
            "instance_state": "RUNNING",
        }
        result = gcp_compute_instance_group_instances_list(mock_creds, args)

        outputs = result.outputs["GCP.Compute.InstanceGroups(val.id && val.id == obj.id)"]
        assert outputs["id"] == "group-a"
        assert outputs["Instances"] == response["items"]
        mock_instance_groups.listInstances.assert_called_once_with(
            project="test-project",
            zone="us-central1-a",
            instanceGroup="group-a",
            maxResults=50,
            body={"instanceState": "RUNNING"},
        )

    def test_gcp_compute_instance_group_instances_list_without_instance_state(self, mocker):
        """
        Given: A mocked Compute API and no instance_state argument.
        When: gcp_compute_instance_group_instances_list is called.
        Then: An empty body is sent so the API returns instances in every state.
        """
        from GCP import gcp_compute_instance_group_instances_list

        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "listInstances", {"items": []})
        mocker.patch("demistomock.context", return_value={})

        args = {"project_id": "test-project", "zone": "us-central1-a", "instance_group": "group-a"}
        gcp_compute_instance_group_instances_list(mock_creds, args)

        assert mock_instance_groups.listInstances.call_args.kwargs["body"] == {}

    def test_gcp_compute_instance_group_instances_list_with_next_page_token(self, mocker):
        """
        Given: A mocked Compute API returning a nextPageToken.
        When: gcp_compute_instance_group_instances_list is called.
        Then: The next page token is returned nested under the instance groups context path.
        """
        from GCP import gcp_compute_instance_group_instances_list

        response = {"items": [{"instance": "vm-1", "status": "RUNNING"}], "nextPageToken": "token-456"}
        _mock_instance_groups_resource(mocker, "listInstances", response)
        mocker.patch("demistomock.context", return_value={})
        mock_creds = mocker.Mock()

        args = {"project_id": "test-project", "zone": "us-central1-a", "instance_group": "group-a"}
        result = gcp_compute_instance_group_instances_list(mock_creds, args)

        assert result.outputs["GCP.Compute.InstanceGroups(true)"]["InstanceGroupsInstancesNextToken"] == "token-456"

    def test_gcp_compute_instance_group_instances_list_merges_context_instances(self, mocker):
        """
        Given: A context that already holds instances for the instance group from a previous paginated execution.
        When: gcp_compute_instance_group_instances_list is called with the next page of instances.
        Then: The instances from both executions are accumulated under the same instance group.
        """
        from GCP import gcp_compute_instance_group_instances_list

        response = {"items": [{"instance": "vm-2", "status": "RUNNING"}]}
        _mock_instance_groups_resource(mocker, "listInstances", response)
        mocker.patch(
            "demistomock.context",
            return_value={"GCP": {"Compute": {"InstanceGroups": [{"id": "group-a", "Instances": [{"instance": "vm-1"}]}]}}},
        )
        mock_creds = mocker.Mock()

        args = {"project_id": "test-project", "zone": "us-central1-a", "instance_group": "group-a"}
        result = gcp_compute_instance_group_instances_list(mock_creds, args)

        outputs = result.outputs["GCP.Compute.InstanceGroups(val.id && val.id == obj.id)"]
        assert outputs["Instances"] == [{"instance": "vm-1"}, {"instance": "vm-2", "status": "RUNNING"}]


class TestGCPComputeInstanceGroupInsert:
    def test_gcp_compute_instance_group_insert_success(self, mocker):
        """
        Given: A mocked Compute API and all optional instance group arguments.
        When: gcp_compute_instance_group_insert is called.
        Then: The operation is returned and the body contains the lowercase name, description, named ports and network.
        """
        from GCP import gcp_compute_instance_group_insert

        response = {"id": "op-1", "name": "operation-1", "status": "RUNNING", "operationType": "insert"}
        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "insert", response)

        args = {
            "project_id": "test-project",
            "zone": "us-central1-a",
            "name": "Group-A",
            "description": "test group",
            "named_ports": "name=http,port=80",
            "network": "global/networks/default",
        }
        result = gcp_compute_instance_group_insert(mock_creds, args)

        assert result.outputs_prefix == "GCP.Compute.Operations"
        assert result.outputs == response
        mock_instance_groups.insert.assert_called_once_with(
            project="test-project",
            zone="us-central1-a",
            body={
                "name": "group-a",
                "description": "test group",
                "namedPorts": [{"name": "http", "port": 80}],
                "network": "global/networks/default",
            },
        )

    def test_gcp_compute_instance_group_insert_minimal_args(self, mocker):
        """
        Given: A mocked Compute API and only the required name argument.
        When: gcp_compute_instance_group_insert is called.
        Then: The body contains only the name, with all empty optional fields removed.
        """
        from GCP import gcp_compute_instance_group_insert

        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "insert", {"id": "op-1"})

        args = {"project_id": "test-project", "zone": "us-central1-a", "name": "group-a"}
        gcp_compute_instance_group_insert(mock_creds, args)

        assert mock_instance_groups.insert.call_args.kwargs["body"] == {"name": "group-a"}


class TestGCPComputeInstanceGroupDelete:
    def test_gcp_compute_instance_group_delete_success(self, mocker):
        """
        Given: A mocked Compute API returning a delete operation.
        When: gcp_compute_instance_group_delete is called.
        Then: The operation is returned and the API is called with the expected parameters.
        """
        from GCP import gcp_compute_instance_group_delete

        response = {"id": "op-1", "name": "operation-1", "status": "RUNNING", "operationType": "delete"}
        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "delete", response)

        args = {"project_id": "test-project", "zone": "us-central1-a", "instance_group": "group-a"}
        result = gcp_compute_instance_group_delete(mock_creds, args)

        assert result.outputs_prefix == "GCP.Compute.Operations"
        assert result.outputs == response
        mock_instance_groups.delete.assert_called_once_with(project="test-project", zone="us-central1-a", instanceGroup="group-a")

    def test_gcp_compute_instance_group_delete_extracts_zone_from_url(self, mocker):
        """
        Given: A zone argument provided as a full GCP zone URL.
        When: gcp_compute_instance_group_delete is called.
        Then: Only the zone name is sent to the API.
        """
        from GCP import gcp_compute_instance_group_delete

        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "delete", {"id": "op-1"})

        args = {
            "project_id": "test-project",
            "zone": "https://www.googleapis.com/compute/v1/projects/test-project/zones/us-central1-a",
            "instance_group": "group-a",
        }
        gcp_compute_instance_group_delete(mock_creds, args)

        assert mock_instance_groups.delete.call_args.kwargs["zone"] == "us-central1-a"

    def test_gcp_compute_instance_group_delete_api_error(self, mocker):
        """
        Given: A mocked Compute API that fails when deleting the instance group.
        When: gcp_compute_instance_group_delete is called.
        Then: The exception propagates so main() can map it to a permission error.
        """
        from GCP import gcp_compute_instance_group_delete

        _mock_instance_groups_resource(mocker, "delete", Exception("Instance group not found"))
        mock_creds = mocker.Mock()

        args = {"project_id": "test-project", "zone": "us-central1-a", "instance_group": "missing-group"}

        with pytest.raises(Exception, match="Instance group not found"):
            gcp_compute_instance_group_delete(mock_creds, args)


class TestGCPComputeInstanceGroupInstancesAdd:
    def test_gcp_compute_instance_group_instances_add_success(self, mocker):
        """
        Given: A mocked Compute API and a comma-separated list of instance URLs.
        When: gcp_compute_instance_group_instances_add is called.
        Then: Each instance is wrapped in an instance object in the request body and the operation is returned.
        """
        from GCP import gcp_compute_instance_group_instances_add

        response = {"id": "op-1", "name": "operation-1", "status": "RUNNING", "operationType": "addInstances"}
        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "addInstances", response)

        args = {
            "project_id": "test-project",
            "zone": "us-central1-a",
            "instance_group": "group-a",
            "instances": "zones/us-central1-a/instances/vm-1,zones/us-central1-a/instances/vm-2",
        }
        result = gcp_compute_instance_group_instances_add(mock_creds, args)

        assert result.outputs_prefix == "GCP.Compute.Operations"
        mock_instance_groups.addInstances.assert_called_once_with(
            project="test-project",
            zone="us-central1-a",
            instanceGroup="group-a",
            body={
                "instances": [
                    {"instance": "zones/us-central1-a/instances/vm-1"},
                    {"instance": "zones/us-central1-a/instances/vm-2"},
                ]
            },
        )

    def test_gcp_compute_instance_group_instances_add_api_error(self, mocker):
        """
        Given: A mocked Compute API that fails when adding instances.
        When: gcp_compute_instance_group_instances_add is called.
        Then: The exception propagates so main() can map it to a permission error.
        """
        from GCP import gcp_compute_instance_group_instances_add

        _mock_instance_groups_resource(mocker, "addInstances", Exception("Permission denied"))
        mock_creds = mocker.Mock()

        args = {
            "project_id": "test-project",
            "zone": "us-central1-a",
            "instance_group": "group-a",
            "instances": "vm-1",
        }

        with pytest.raises(Exception, match="Permission denied"):
            gcp_compute_instance_group_instances_add(mock_creds, args)


class TestGCPComputeInstanceGroupInstancesRemove:
    def test_gcp_compute_instance_group_instances_remove_success(self, mocker):
        """
        Given: A mocked Compute API and a single instance URL.
        When: gcp_compute_instance_group_instances_remove is called.
        Then: The instance is wrapped in an instance object in the request body and the operation is returned.
        """
        from GCP import gcp_compute_instance_group_instances_remove

        response = {"id": "op-1", "name": "operation-1", "status": "RUNNING", "operationType": "removeInstances"}
        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "removeInstances", response)

        args = {
            "project_id": "test-project",
            "zone": "us-central1-a",
            "instance_group": "group-a",
            "instances": "zones/us-central1-a/instances/vm-1",
        }
        result = gcp_compute_instance_group_instances_remove(mock_creds, args)

        assert result.outputs == response
        mock_instance_groups.removeInstances.assert_called_once_with(
            project="test-project",
            zone="us-central1-a",
            instanceGroup="group-a",
            body={"instances": [{"instance": "zones/us-central1-a/instances/vm-1"}]},
        )

    def test_gcp_compute_instance_group_instances_remove_api_error(self, mocker):
        """
        Given: A mocked Compute API that fails when removing instances.
        When: gcp_compute_instance_group_instances_remove is called.
        Then: The exception propagates so main() can map it to a permission error.
        """
        from GCP import gcp_compute_instance_group_instances_remove

        _mock_instance_groups_resource(mocker, "removeInstances", Exception("Permission denied"))
        mock_creds = mocker.Mock()

        args = {
            "project_id": "test-project",
            "zone": "us-central1-a",
            "instance_group": "group-a",
            "instances": "vm-1",
        }

        with pytest.raises(Exception, match="Permission denied"):
            gcp_compute_instance_group_instances_remove(mock_creds, args)


class TestGCPComputeInstanceGroupNamedPortsSet:
    def test_gcp_compute_instance_group_named_ports_set_success(self, mocker):
        """
        Given: A mocked Compute API, a named ports string and a fingerprint.
        When: gcp_compute_instance_group_named_ports_set is called.
        Then: The parsed named ports and the fingerprint are sent in the request body and the operation is returned.
        """
        from GCP import gcp_compute_instance_group_named_ports_set

        response = {"id": "op-1", "name": "operation-1", "status": "RUNNING", "operationType": "setNamedPorts"}
        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "setNamedPorts", response)

        args = {
            "project_id": "test-project",
            "zone": "us-central1-a",
            "instance_group": "group-a",
            "named_ports": "name=http,port=80;name=https,port=443",
            "fingerprint": "abc123",
        }
        result = gcp_compute_instance_group_named_ports_set(mock_creds, args)

        assert result.outputs_prefix == "GCP.Compute.Operations"
        mock_instance_groups.setNamedPorts.assert_called_once_with(
            project="test-project",
            zone="us-central1-a",
            instanceGroup="group-a",
            body={
                "namedPorts": [{"name": "http", "port": 80}, {"name": "https", "port": 443}],
                "fingerprint": "abc123",
            },
        )

    def test_gcp_compute_instance_group_named_ports_set_without_fingerprint(self, mocker):
        """
        Given: A mocked Compute API and no fingerprint argument.
        When: gcp_compute_instance_group_named_ports_set is called.
        Then: The request body contains only the named ports.
        """
        from GCP import gcp_compute_instance_group_named_ports_set

        mock_instance_groups, mock_creds = _mock_instance_groups_resource(mocker, "setNamedPorts", {"id": "op-1"})

        args = {
            "project_id": "test-project",
            "zone": "us-central1-a",
            "instance_group": "group-a",
            "named_ports": "name=http,port=80",
        }
        gcp_compute_instance_group_named_ports_set(mock_creds, args)

        assert mock_instance_groups.setNamedPorts.call_args.kwargs["body"] == {"namedPorts": [{"name": "http", "port": 80}]}


# ---------------------------------------------------------------------------
# Migrated from the legacy GoogleCloudLogging integration
# (command: gcp-logging-log-entries-list -> logging_log_entries_list).
# ---------------------------------------------------------------------------


def test_logging_log_entries_list_success(mocker):
    """
    Given: Valid credentials and snake_case args scoping the request to a project.
    When: logging_log_entries_list is called.
    Then: It POSTs the expected request body to entries().list in a single call and returns
          CommandResults with the GCP.Logging.LogEntries context path and the LogEntriesNextToken.
    """
    from GCP import logging_log_entries_list

    mock_response = util_load_json("test_data/logging_log_entries_list_response.json")
    mock_logging = mocker.MagicMock()
    mock_logging.entries.return_value.list.return_value.execute.return_value = mock_response

    args = {
        "project_id": "mock_project_id",
        "filter": None,
        "order_by": None,
        "limit": 3,
    }
    result = logging_log_entries_list(mock_logging, args)

    # A single API call is made (no internal accumulation).
    mock_logging.entries.return_value.list.return_value.execute.assert_called_once()
    request_body = mock_logging.entries.return_value.list.call_args[1]["body"]
    assert request_body["resourceNames"] == ["projects/mock_project_id"]
    assert request_body["pageSize"] == 3
    assert result.outputs["GCP.Logging.LogEntries(val.insertId && val.insertId == obj.insertId)"] == mock_response.get("entries")
    assert result.outputs["GCP.Logging(true)"]["LogEntriesNextToken"] == "xxxxxx-xxxxxx"


def test_logging_log_entries_list_multiple_resources(mocker):
    """
    Given: Args providing project, organization, billing account, and folder resources.
    When: logging_log_entries_list is called.
    Then: The request body's resourceNames contains the correctly prefixed resource paths.
    """
    from GCP import logging_log_entries_list

    single_page = {"entries": [{"insertId": "a1"}]}
    mock_logging = mocker.MagicMock()
    mock_logging.entries.return_value.list.return_value.execute.return_value = single_page

    args = {
        "project_id": "mock_project_id",
        "organization_names": "mock_org",
        "billing_account_names": "mock_billing",
        "folder_names": "mock_folder",
        "limit": 5,
    }
    logging_log_entries_list(mock_logging, args)

    request_body = mock_logging.entries.return_value.list.call_args[1]["body"]
    assert request_body["resourceNames"] == [
        "projects/mock_project_id",
        "organizations/mock_org",
        "billingAccounts/mock_billing",
        "folders/mock_folder",
    ]


def test_logging_log_entries_list_next_token(mocker):
    """
    Given: Args providing a next_token and limit.
    When: logging_log_entries_list is called.
    Then: The request carries the supplied pageToken and uses limit as the pageSize.
    """
    from GCP import logging_log_entries_list

    single_page = {"entries": [{"insertId": "a1"}]}
    mock_logging = mocker.MagicMock()
    mock_logging.entries.return_value.list.return_value.execute.return_value = single_page

    args = {
        "project_id": "mock_project_id",
        "next_token": "mock_next_token",
        "limit": 3,
    }
    logging_log_entries_list(mock_logging, args)

    request_body = mock_logging.entries.return_value.list.call_args[1]["body"]
    assert request_body["pageToken"] == "mock_next_token"
    assert request_body["pageSize"] == 3


@pytest.mark.parametrize(
    "command_name, handler_name, service_name, permissions",
    [
        ("gcp-logging-log-entries-list", "logging_log_entries_list", "LOGGING", ["logging.logEntries.list"]),
        ("gcp-cloudrun-functions-list", "cloud_run_function_list", "CLOUD_FUNCTIONS", ["cloudfunctions.functions.list"]),
        ("gcp-cloudrun-locations-list", "cloud_run_location_list", "CLOUD_FUNCTIONS", ["cloudfunctions.locations.list"]),
        ("gcp-cloudrun-function-get", "cloud_run_function_get", "CLOUD_FUNCTIONS", ["cloudfunctions.functions.get"]),
        (
            "gcp-cloudfunctions-function-execute",
            "cloud_function_execute",
            "CLOUD_FUNCTIONS_V1",
            ["cloudfunctions.functions.call"],
        ),
    ],
)
def test_logging_and_cloud_functions_commands_are_registered(command_name, handler_name, service_name, permissions):
    """
    Given: A Logging, Cloud Run or Cloud Functions command that was migrated to the new architecture.
    When: Looking it up in the GCPIntegration registry, in COMMANDS_MAPPING and in COMMAND_REQUIREMENTS.
    Then: It is registered as a non-polling handler, is no longer in COMMANDS_MAPPING, resolves to the expected
          service (the execute command must resolve to the v1 Cloud Functions API), and keeps its permissions.
    """
    import GCP
    from GCP import COMMAND_REQUIREMENTS, COMMANDS_MAPPING, GCPIntegration, GCPServices

    assert GCPIntegration._registry[command_name] == (getattr(GCP, handler_name), False)
    assert command_name not in COMMANDS_MAPPING
    assert GCPIntegration._resolve_service(command_name) == GCPServices[service_name]
    assert COMMAND_REQUIREMENTS[command_name] == (GCPServices[service_name], permissions)


def test_logging_log_entries_list_no_resources(mocker):
    """
    Given: Args that provide none of the parent resource identifiers.
    When: logging_log_entries_list is called.
    Then: It raises a DemistoException instructing the caller to provide at least one resource.
    """
    from GCP import logging_log_entries_list
    from CommonServerPython import DemistoException

    mock_client = mocker.MagicMock()

    with pytest.raises(DemistoException) as e:
        logging_log_entries_list(mock_client, {})

    assert "At least one of the following resources must be provided" in str(e.value)


def test_logging_log_entries_list_empty_results(mocker):
    """
    Given: A mocked Logging client returning no entries and no nextPageToken.
    When: logging_log_entries_list is called.
    Then: It returns CommandResults with an empty entries list and a null LogEntriesNextToken.
    """
    from GCP import logging_log_entries_list

    mock_logging = mocker.MagicMock()
    mock_logging.entries.return_value.list.return_value.execute.return_value = {"entries": []}

    result = logging_log_entries_list(mock_logging, {"project_id": "mock_project_id"})

    assert result.outputs["GCP.Logging.LogEntries(val.insertId && val.insertId == obj.insertId)"] == []
    assert result.outputs["GCP.Logging(true)"]["LogEntriesNextToken"] is None


def test_logging_log_entries_list_api_error_propagates(mocker):
    """
    Given: A mocked Logging client whose entries().list raises a 403 HttpError.
    When: logging_log_entries_list is called.
    Then: The HttpError propagates out of the handler (to be handled by main()),
          rather than being swallowed or converted.
    """
    from GCP import logging_log_entries_list
    from googleapiclient.errors import HttpError

    mock_logging = mocker.MagicMock()
    http_error = _make_http_error(403, '{"error": {"code": 403, "message": "caller does not have permission"}}')
    mock_logging.entries.return_value.list.return_value.execute.side_effect = http_error

    with pytest.raises(HttpError) as e:
        logging_log_entries_list(mock_logging, {"project_id": "mock_project_id"})

    assert e.value.resp.status == 403


def test_validate_limit_none_is_allowed():
    """
    Given: No limit value (the argument was omitted, so arg_to_number returned None).
    When: validate_limit is called.
    Then: It returns without raising, letting the API apply its own default page size.
          Guards against the TypeError raised by comparing None to an int.
    """
    from GCP import validate_limit

    validate_limit(None)


def test_test_connectivity_cloud_functions_uses_testiampermissions():
    """
    Given:
        - The CLOUD_FUNCTIONS service and a built API client.
    When:
        - GCPIntegration._test_service_connectivity is called.
    Then:
        - The function-scoped testIamPermissions endpoint is invoked (rather than a functions list,
          which would fail for a project that has not enabled the Cloud Functions API), using the
          placeholder probe resource and a concrete location.
    """
    from GCPCOOCApiModule import CLOUD_FUNCTIONS_PROBE_FUNCTION, CLOUD_FUNCTIONS_PROBE_LOCATION, GCPIntegration, GCPServices

    mock_client = MagicMock()

    GCPIntegration._test_service_connectivity(mock_client, GCPServices.CLOUD_FUNCTIONS, "dummy-project-id")

    functions = mock_client.projects.return_value.locations.return_value.functions.return_value
    functions.testIamPermissions.assert_called_once_with(
        resource=(
            f"projects/dummy-project-id/locations/{CLOUD_FUNCTIONS_PROBE_LOCATION}" f"/functions/{CLOUD_FUNCTIONS_PROBE_FUNCTION}"
        ),
        body={"permissions": ["cloudfunctions.functions.get"]},
    )
    # The previous list-based probe must not be used: it 403s on projects with the API disabled.
    functions.list.assert_not_called()
    # The wildcard location is only valid for list methods, not for a resource-scoped call.
    assert CLOUD_FUNCTIONS_PROBE_LOCATION != "-"


# ---------------------------------------------------------------------------
# Cloud Functions (migrated from the legacy GoogleCloudFunctions integration)
# ---------------------------------------------------------------------------


def test_cloud_run_function_list_success(mocker):
    """
    Given: Valid credentials and a project_id/region plus pagination arguments.
    When: cloud_run_function_list is called.
    Then: It builds the correct parent, forwards limit/next_token as pageSize/pageToken,
          and returns the functions plus the continuation token in the outputs.
    """
    from GCP import cloud_run_function_list

    mock_service = mocker.Mock()
    mock_functions = mocker.Mock()
    mock_service.projects.return_value.locations.return_value.functions.return_value = mock_functions
    mock_functions.list.return_value.execute.return_value = {
        "functions": [{"name": "projects/mock_project_id/locations/us-central1/functions/fn-1", "state": "ACTIVE"}],
        "nextPageToken": "tok",
    }

    args = {"project_id": "mock_project_id", "region": "us-central1", "limit": "10", "next_token": "prev"}
    result = cloud_run_function_list(mock_service, args)

    called_kwargs = mock_functions.list.call_args[1]
    assert called_kwargs["parent"] == "projects/mock_project_id/locations/us-central1"
    assert called_kwargs["pageSize"] == 10
    assert called_kwargs["pageToken"] == "prev"
    functions = result.outputs["GCP.CloudRun.Functions(val.name && val.name == obj.name)"]
    assert functions[0]["state"] == "ACTIVE"
    assert result.outputs["GCP.CloudRun(true)"]["FunctionsNextToken"] == "tok"
    assert "fn-1" in result.readable_output


def test_cloud_run_function_list_defaults_to_all_regions(mocker):
    """
    Given: No region argument.
    When: cloud_run_function_list is called.
    Then: The parent uses the "-" wildcard so functions from every location are listed,
          and no pagination keys are sent when limit/next_token are omitted.
    """
    from GCP import cloud_run_function_list

    mock_service = mocker.Mock()
    mock_functions = mocker.Mock()
    mock_service.projects.return_value.locations.return_value.functions.return_value = mock_functions
    mock_functions.list.return_value.execute.return_value = {"functions": [{"name": "fn-1"}]}

    result = cloud_run_function_list(mock_service, {"project_id": "mock_project_id"})

    called_kwargs = mock_functions.list.call_args[1]
    assert called_kwargs["parent"] == "projects/mock_project_id/locations/-"
    assert "pageSize" not in called_kwargs
    assert "pageToken" not in called_kwargs
    assert result.outputs["GCP.CloudRun(true)"]["FunctionsNextToken"] is None


def test_cloud_run_function_list_invalid_limit_raises(mocker):
    """
    Given: A limit above the documented maximum.
    When: cloud_run_function_list is called.
    Then: A DemistoException is raised and no API call is made.
    """
    from GCP import cloud_run_function_list

    mock_service = mocker.Mock()

    with pytest.raises(DemistoException, match="acceptable values of the argument limit"):
        cloud_run_function_list(mock_service, {"project_id": "mock_project_id", "limit": "501"})

    mock_service.projects.return_value.locations.return_value.functions.return_value.list.assert_not_called()


def test_cloud_run_function_list_empty(mocker):
    """
    Given: A Cloud Run functions service returning no functions.
    When: cloud_run_function_list is called.
    Then: A human-readable "No functions found." message is returned.
    """
    from GCP import cloud_run_function_list

    mock_service = mocker.Mock()
    mock_service.projects.return_value.locations.return_value.functions.return_value.list.return_value.execute.return_value = {
        "functions": []
    }

    result = cloud_run_function_list(mock_service, {"project_id": "mock_project_id"})
    assert "No functions found." in result.readable_output


def test_cloud_run_location_list_success(mocker):
    """
    Given: Valid credentials and a project_id plus pagination arguments.
    When: cloud_run_location_list is called.
    Then: It builds the correct name, forwards limit/next_token as pageSize/pageToken,
          and returns the locations plus the continuation token in the outputs.
    """
    from GCP import cloud_run_location_list

    mock_service = mocker.Mock()
    mock_locations = mocker.Mock()
    mock_service.projects.return_value.locations.return_value = mock_locations
    mock_locations.list.return_value.execute.return_value = {
        "locations": [{"locationId": "us-central1", "name": "projects/mock_project_id/locations/us-central1"}],
        "nextPageToken": "tok",
    }

    result = cloud_run_location_list(mock_service, {"project_id": "mock_project_id", "limit": "5", "next_token": "prev"})

    called_kwargs = mock_locations.list.call_args[1]
    assert called_kwargs["name"] == "projects/mock_project_id"
    assert called_kwargs["pageSize"] == 5
    assert called_kwargs["pageToken"] == "prev"
    locations = result.outputs["GCP.CloudRun.Locations(val.locationId && val.locationId == obj.locationId)"]
    assert locations[0]["locationId"] == "us-central1"
    assert result.outputs["GCP.CloudRun(true)"]["LocationsNextToken"] == "tok"
    assert "us-central1" in result.readable_output


def test_cloud_run_location_list_empty(mocker):
    """
    Given: A Cloud Run functions service returning no locations.
    When: cloud_run_location_list is called.
    Then: A human-readable "No locations found." message is returned.
    """
    from GCP import cloud_run_location_list

    mock_service = mocker.Mock()
    mock_service.projects.return_value.locations.return_value.list.return_value.execute.return_value = {"locations": []}

    result = cloud_run_location_list(mock_service, {"project_id": "mock_project_id"})
    assert "No locations found." in result.readable_output


def test_cloud_run_function_get_success(mocker):
    """
    Given: An existing function name.
    When: cloud_run_function_get is called.
    Then: The fully-qualified resource name is passed to the API and the function
          details are returned under the GCP.CloudRun.Functions prefix.
    """
    from GCP import cloud_run_function_get

    mock_service = mocker.Mock()
    mock_functions = mocker.Mock()
    mock_service.projects.return_value.locations.return_value.functions.return_value = mock_functions

    mock_functions.get.return_value.execute.return_value = {
        "name": "projects/mock_project_id/locations/us-central1/functions/fn-1",
        "state": "ACTIVE",
    }
    res = cloud_run_function_get(
        mock_service, {"project_id": "mock_project_id", "region": "us-central1", "function_name": "fn-1"}
    )

    assert res.outputs_prefix == "GCP.CloudRun.Functions"
    assert res.outputs_key_field == "name"
    called_kwargs = mock_functions.get.call_args[1]
    assert called_kwargs["name"] == "projects/mock_project_id/locations/us-central1/functions/fn-1"


def test_cloud_run_function_get_not_found_propagates(mocker):
    """
    Given: A function that does not exist, so the API raises a 404 HttpError.
    When: cloud_run_function_get is called.
    Then: The HttpError propagates to main(), which routes it through
          handle_permission_error, rather than being swallowed by the command.
    """
    from GCP import cloud_run_function_get
    from googleapiclient.errors import HttpError

    mock_service = mocker.Mock()
    mock_functions = mocker.Mock()
    mock_service.projects.return_value.locations.return_value.functions.return_value = mock_functions

    resp = mocker.MagicMock()
    resp.status = 404
    mock_functions.get.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "The resource fn-2 was not found"}}'
    )

    with pytest.raises(HttpError):
        cloud_run_function_get(mock_service, {"project_id": "mock_project_id", "region": "us-central1", "function_name": "fn-2"})


def test_cloud_run_function_list_permission_error_propagates(mocker):
    """
    Given: A caller lacking cloudfunctions.functions.list, so the API raises a 403 HttpError.
    When: cloud_run_function_list is called.
    Then: The HttpError propagates out of the command so main() can route it through
          handle_permission_error, rather than being swallowed into a success result.
    """
    from GCP import cloud_run_function_list
    from googleapiclient.errors import HttpError

    mock_service = mocker.Mock()
    mock_functions = mocker.Mock()
    mock_service.projects.return_value.locations.return_value.functions.return_value = mock_functions

    resp = mocker.MagicMock()
    resp.status = 403
    mock_functions.list.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "Permission \'cloudfunctions.functions.list\' denied on resource"}}'
    )

    with pytest.raises(HttpError):
        cloud_run_function_list(mock_service, {"project_id": "mock_project_id"})


def test_cloud_run_location_list_permission_error_propagates(mocker):
    """
    Given: A caller lacking cloudfunctions.locations.list, so the API raises a 403 HttpError.
    When: cloud_run_location_list is called.
    Then: The HttpError propagates out of the command so main() can route it through
          handle_permission_error.
    """
    from GCP import cloud_run_location_list
    from googleapiclient.errors import HttpError

    mock_service = mocker.Mock()
    mock_locations = mocker.Mock()
    mock_service.projects.return_value.locations.return_value = mock_locations

    resp = mocker.MagicMock()
    resp.status = 403
    mock_locations.list.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "Permission \'cloudfunctions.locations.list\' denied on resource"}}'
    )

    with pytest.raises(HttpError):
        cloud_run_location_list(mock_service, {"project_id": "mock_project_id"})


def test_cloud_function_execute_success(mocker):
    """
    Given: An existing function name and input data.
    When: cloud_function_execute is called.
    Then: The fully-qualified resource name and the data body are passed to the v1
          functions().call API and the result is returned under GCP.CloudFunctions.Execution.
    """
    from GCP import GCPIntegration, GCPServices, cloud_function_execute

    mock_service = mocker.Mock()
    mock_functions = mocker.Mock()
    mock_service.projects.return_value.locations.return_value.functions.return_value = mock_functions

    mock_functions.call.return_value.execute.return_value = {
        "executionId": "exec-1",
        "result": '{"status": "ok"}',
    }
    res = cloud_function_execute(
        mock_service,
        {"project_id": "mock_project_id", "region": "us-central1", "function_name": "fn-1", "data": '{"key": "value"}'},
    )

    assert res.outputs_prefix == "GCP.CloudFunctions.Execution"
    assert res.outputs_key_field == "executionId"
    assert res.outputs["executionId"] == "exec-1"
    # The synchronous invocation must go through the v1 Cloud Functions API. The client is no longer built by the
    # handler: GCPIntegration.get_client builds it for the service the command name resolves to.
    resolved_service = GCPIntegration._resolve_service("gcp-cloudfunctions-function-execute")
    assert resolved_service == GCPServices.CLOUD_FUNCTIONS_V1
    assert resolved_service.version == "v1"
    called_kwargs = mock_functions.call.call_args[1]
    assert called_kwargs["name"] == "projects/mock_project_id/locations/us-central1/functions/fn-1"
    assert called_kwargs["body"] == {"data": '{"key": "value"}'}


def test_cloud_function_execute_defaults_empty_data(mocker):
    """
    Given: No data argument.
    When: cloud_function_execute is called.
    Then: An empty string is passed as the data body so the API receives a valid payload.
    """
    from GCP import cloud_function_execute

    mock_service = mocker.Mock()
    mock_functions = mocker.Mock()
    mock_service.projects.return_value.locations.return_value.functions.return_value = mock_functions

    mock_functions.call.return_value.execute.return_value = {"executionId": "exec-2", "result": "ok"}
    cloud_function_execute(mock_service, {"project_id": "mock_project_id", "region": "us-central1", "function_name": "fn-2"})

    called_kwargs = mock_functions.call.call_args[1]
    assert called_kwargs["body"] == {"data": ""}


def test_cloud_function_execute_permission_error_propagates(mocker):
    """
    Given: A caller lacking cloudfunctions.functions.call, so the API raises a 403 HttpError.
    When: cloud_function_execute is called.
    Then: The HttpError propagates out of the command so main() can route it through
          handle_permission_error, rather than being swallowed into a success result.
    """
    from GCP import cloud_function_execute
    from googleapiclient.errors import HttpError

    mock_service = mocker.Mock()
    mock_functions = mocker.Mock()
    mock_service.projects.return_value.locations.return_value.functions.return_value = mock_functions

    resp = mocker.MagicMock()
    resp.status = 403
    mock_functions.call.return_value.execute.side_effect = HttpError(
        resp, b'{"error": {"message": "Permission \'cloudfunctions.functions.call\' denied on resource"}}'
    )

    with pytest.raises(HttpError):
        cloud_function_execute(mock_service, {"project_id": "mock_project_id", "region": "us-central1", "function_name": "fn-3"})


@pytest.mark.parametrize(
    "command_name, permission",
    [
        ("gcp-cloudrun-functions-list", "cloudfunctions.functions.list"),
        ("gcp-cloudrun-locations-list", "cloudfunctions.locations.list"),
        ("gcp-cloudrun-function-get", "cloudfunctions.functions.get"),
        ("gcp-cloudfunctions-function-execute", "cloudfunctions.functions.call"),
    ],
)
def test_cloud_run_permission_error_reports_declared_permission(mocker, command_name, permission):
    """
    Given: A 403 HttpError naming the permission a Cloud Run command requires.
    When: handle_permission_error is called for that command.
    Then: The permission is matched against COMMAND_REQUIREMENTS and reported by name,
          proving each Cloud Run command is wired into the permission registry.
    """
    from GCP import GCPIntegration
    from googleapiclient.errors import HttpError

    mock_resp = mocker.MagicMock()
    mock_resp.status = 403
    mock_resp.get.return_value = "application/json"

    error_content = {"error": {"message": f"Permission '{permission}' denied on resource"}}
    http_error = HttpError(mock_resp, json.dumps(error_content).encode())

    mocker.patch("GCP.demisto.debug")
    mock_return_error = mocker.patch("GCPCOOCApiModule.return_multiple_permissions_error")

    GCPIntegration.handle_permission_error(http_error, "mock_project_id", command_name)

    error_entries = mock_return_error.call_args[0][0]
    assert len(error_entries) == 1
    assert error_entries[0]["account_id"] == "mock_project_id"
    assert error_entries[0]["name"] == permission
