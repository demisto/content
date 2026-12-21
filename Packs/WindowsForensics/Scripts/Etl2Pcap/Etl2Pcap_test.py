import os

import demistomock as demisto
import pytest
import Etl2Pcap as etl2pcap


def test_etl_to_pcap():
    output_path = "./test_data/pcap.pcap"
    etl2pcap.etl_to_pcap("./test_data/etl_example.etl", output_path)
    assert os.path.isfile(output_path)


def test_get_file_name_match(mocker):
    """
    Given:
        - A context with several files.
    When:
        - Calling get_file_name with the entry ID of one of them.
    Then:
        - The name of the matching file without its extension is returned.
    """
    context = {"File": [{"EntryID": "1@1", "Name": "other.etl"}, {"EntryID": "2@2", "Name": "capture.etl"}]}
    mocker.patch.object(demisto, "context", return_value=context)
    assert etl2pcap.get_file_name("2@2") == "capture"


def test_get_file_name_single_file_dict(mocker):
    """
    Given:
        - A context where File is a single dict and not a list.
    When:
        - Calling get_file_name with the entry ID of that file.
    Then:
        - The name of that file without its extension is returned.
    """
    mocker.patch.object(demisto, "context", return_value={"File": {"EntryID": "2@2", "Name": "capture.etl"}})
    assert etl2pcap.get_file_name("2@2") == "capture"


@pytest.mark.parametrize(
    "entry_id",
    [
        "x' || val['EntryID'] != '",
        "1@1') || (true",
        "' == '",
        '1"@1',
        "1@1'",
    ],
)
def test_get_file_name_special_characters(mocker, entry_id):
    """
    Given:
        - A context with files whose entry IDs differ from the requested entry ID.
        - A requested entry ID that contains quotes, parentheses, '||' or '=='.
    When:
        - Calling get_file_name.
    Then:
        - No other file is matched and None is returned.
    """
    context = {"File": [{"EntryID": "1@1", "Name": "capture.etl"}, {"EntryID": "2@2", "Name": "other.etl"}]}
    mocker.patch.object(demisto, "context", return_value=context)
    assert etl2pcap.get_file_name(entry_id) is None


@pytest.mark.parametrize("context", [{}, None, {"File": []}, {"File": [{"EntryID": "1@1", "Name": "capture.etl"}]}])
def test_get_file_name_no_match(mocker, context):
    """
    Given:
        - A context with no File key, an empty context, or no file with the requested entry ID.
    When:
        - Calling get_file_name.
    Then:
        - None is returned.
    """
    mocker.patch.object(demisto, "context", return_value=context)
    assert etl2pcap.get_file_name("2@2") is None
