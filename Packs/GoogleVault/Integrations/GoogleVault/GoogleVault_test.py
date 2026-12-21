from unittest.mock import patch

import demistomock as demisto
import pytest

MOCK_PARAMS = {"gsuite_credentials": {"identifier": "admin@example.com"}}

# GoogleVault reads demisto.params() at import time, so the module is imported with the mocked params.
with patch.object(demisto, "params", return_value=MOCK_PARAMS):
    from GoogleVault import get_current_matter_from_context

CONTEXT_MATTERS = [
    {"MatterID": "matter-1", "Name": "first", "Export": [{"ExportID": "export-1"}]},
    {"MatterID": "matter-2", "Name": "second", "Export": [{"ExportID": "export-2"}]},
    {"MatterID": 'matter-3") || ("1" == "1', "Name": "third", "Export": []},
]


def test_get_current_matter_from_context_matching_matter(mocker):
    """
    Given:
        - Several matters in the context.
    When:
        - Calling get_current_matter_from_context with a matter ID that matches one of them.
    Then:
        - Ensure the matching matter is returned.
    """
    mocker.patch.object(demisto, "context", return_value={"GoogleVault": {"Matter": CONTEXT_MATTERS}})
    assert get_current_matter_from_context("matter-2") == CONTEXT_MATTERS[1]


def test_get_current_matter_from_context_single_matter(mocker):
    """
    Given:
        - A single matter stored in the context as a dict.
    When:
        - Calling get_current_matter_from_context with its matter ID.
    Then:
        - Ensure the matter is returned.
    """
    mocker.patch.object(demisto, "context", return_value={"GoogleVault": {"Matter": CONTEXT_MATTERS[0]}})
    assert get_current_matter_from_context("matter-1") == CONTEXT_MATTERS[0]


@pytest.mark.parametrize(
    "matter_id",
    ['" || "1" == "1', 'matter-1") || (val.MatterID === "matter-2', "matter-1' || 'a' == 'a", "val.MatterID"],
)
def test_get_current_matter_from_context_special_characters(mocker, matter_id):
    """
    Given:
        - Several matters in the context.
    When:
        - Calling get_current_matter_from_context with a matter ID containing quotes, parentheses or operators.
    Then:
        - Ensure no matter from the context is returned, and a new empty matter is built for the given matter ID.
    """
    mocker.patch.object(demisto, "context", return_value={"GoogleVault": {"Matter": CONTEXT_MATTERS}})
    assert get_current_matter_from_context(matter_id) == {"MatterID": matter_id, "Export": []}


def test_get_current_matter_from_context_special_characters_exact_match(mocker):
    """
    Given:
        - A matter in the context whose ID contains quotes, parentheses and operators.
    When:
        - Calling get_current_matter_from_context with exactly that matter ID.
    Then:
        - Ensure only that matter is returned.
    """
    mocker.patch.object(demisto, "context", return_value={"GoogleVault": {"Matter": CONTEXT_MATTERS}})
    assert get_current_matter_from_context('matter-3") || ("1" == "1') == CONTEXT_MATTERS[2]


@pytest.mark.parametrize(
    "demisto_context",
    [None, {}, {"GoogleVault": {}}, {"GoogleVault": {"Matter": []}}, {"GoogleVault": {"Matter": CONTEXT_MATTERS}}],
)
def test_get_current_matter_from_context_no_match(mocker, demisto_context):
    """
    Given:
        - A context without the GoogleVault.Matter key, or without a matter matching the matter ID.
    When:
        - Calling get_current_matter_from_context.
    Then:
        - Ensure a new empty matter is built for the given matter ID.
    """
    mocker.patch.object(demisto, "context", return_value=demisto_context)
    assert get_current_matter_from_context("other") == {"MatterID": "other", "Export": []}
