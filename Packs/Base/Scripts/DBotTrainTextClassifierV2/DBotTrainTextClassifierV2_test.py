import os
import pickle

import pytest
from CommonServerPython import *
from DBotTrainTextClassifierV2 import (
    ALL_LABELS,
    DBOT_TAG_FIELD,
    get_data_with_mapped_label,
    get_file_entry_id,
    get_phishing_map_labels,
    read_file,
    read_files_by_name,
    set_tag_field,
)


def test_get_phishing_map_labels():
    mapping = get_phishing_map_labels("Phishing:malicious , malware : malicious, spam")
    assert mapping["Phishing"] == "malicious"
    assert mapping["malware"] == "malicious"
    assert mapping["spam"] == "spam"

    mapping = get_phishing_map_labels("Custom: Phishing:malicious , Custom: malware : malicious, spam")
    assert mapping["Custom: Phishing"] == "malicious"
    assert mapping["Custom: malware"] == "malicious"
    assert mapping["spam"] == "spam"

    mapping = get_phishing_map_labels(ALL_LABELS)
    assert mapping == ALL_LABELS


def test_read_file(mocker):
    mocker.patch.object(demisto, "getFilePath", return_value={"path": "./TestData/input_json_file_test"})
    obj = read_file("231342@343", "json")
    assert len(obj) >= 1
    with open("./TestData/input_json_file_test") as f:
        obj = read_file(f.read(), "json_string")
        assert len(obj) >= 1
    with open("./TestData/input_json_file_test") as f:
        b64_input = base64.b64encode(f.read().encode("utf-8"))  # base64.b64encode(f.read())
        obj = read_file(b64_input, "json_b64_string")
        assert len(obj) >= 1


def test_read_files_by_name(mocker):
    mocker.patch.object(demisto, "getFilePath", return_value={"path": "./TestData/input_json_file_test"})
    mocker.patch.object(
        demisto,
        "context",
        return_value={"File": [{"Name": "file1", "EntryID": "ads@Asd1"}, {"Name": "file2", "EntryID": "ads@Asd2"}]},
    )
    data = read_files_by_name("file1,file2", "json")
    assert len(data) == 4
    data = read_files_by_name("file1,", "json")
    assert len(data) == 2


def test_get_file_entry_id_match(mocker):
    """
    Given:
        - A context with several files, two of them sharing the requested name.
    When:
        - Calling get_file_entry_id with the name (surrounded by whitespace).
    Then:
        - The entry ID of the first file with that exact name is returned.
    """
    context = {
        "File": [
            {"Name": "other.json", "EntryID": "1@1"},
            {"Name": "train.json", "EntryID": "2@2"},
            {"Name": "train.json", "EntryID": "3@3"},
        ]
    }
    mocker.patch.object(demisto, "context", return_value=context)
    assert get_file_entry_id(" train.json ") == "2@2"


def test_get_file_entry_id_single_file_dict(mocker):
    """
    Given:
        - A context where File is a single dict and not a list.
    When:
        - Calling get_file_entry_id with the name of that file.
    Then:
        - The entry ID of that file is returned.
    """
    mocker.patch.object(demisto, "context", return_value={"File": {"Name": "train.json", "EntryID": "2@2"}})
    assert get_file_entry_id("train.json") == "2@2"


@pytest.mark.parametrize(
    "file_name",
    [
        "x' || val.Name != '",
        "train.json') || (true",
        "' == '",
        'train"json',
        "train.json'",
    ],
)
def test_get_file_entry_id_special_characters(mocker, file_name):
    """
    Given:
        - A context with files whose names differ from the requested name.
        - A requested name that contains quotes, parentheses, '||' or '=='.
    When:
        - Calling get_file_entry_id.
    Then:
        - No other file is matched and an error is returned.
    """
    context = {"File": [{"Name": "train.json", "EntryID": "1@1"}, {"Name": "other.json", "EntryID": "2@2"}]}
    mocker.patch.object(demisto, "context", return_value=context)
    return_error_mock = mocker.patch("DBotTrainTextClassifierV2.return_error", side_effect=Exception("not found"))
    with pytest.raises(Exception, match="not found"):
        get_file_entry_id(file_name)
    assert file_name.strip() in return_error_mock.call_args[0][0]


def test_get_file_entry_id_special_characters_exact_match(mocker):
    """
    Given:
        - A context with a file whose name contains quotes, parentheses, '||' and '=='.
    When:
        - Calling get_file_entry_id with that exact name.
    Then:
        - The entry ID of that file is returned.
    """
    file_name = "a'b\"(c) || d == e.json"
    context = {"File": [{"Name": "train.json", "EntryID": "1@1"}, {"Name": file_name, "EntryID": "2@2"}]}
    mocker.patch.object(demisto, "context", return_value=context)
    assert get_file_entry_id(file_name) == "2@2"


@pytest.mark.parametrize("context", [{}, None, {"File": []}, {"File": [{"Name": "other.json", "EntryID": "1@1"}]}])
def test_get_file_entry_id_no_match(mocker, context):
    """
    Given:
        - A context with no File key, an empty context, or no file with the requested name.
    When:
        - Calling get_file_entry_id.
    Then:
        - An error is returned.
    """
    mocker.patch.object(demisto, "context", return_value=context)
    mocker.patch("DBotTrainTextClassifierV2.return_error", side_effect=Exception("not found"))
    with pytest.raises(Exception, match="not found"):
        get_file_entry_id("train.json")


def test_get_data_with_mapped_label():
    mapping = get_phishing_map_labels("Phishing:malicious , malware : malicious, spam")
    data = [{"tag": "Phishing"}, {"tag": "malware"}, {"tag": "spam"}, {"tag": "not"}, {"tag": "not"}]
    new_data, exist_labels_counter, missing_labels_counter = get_data_with_mapped_label(data, mapping, "tag")
    assert new_data[0]["tag"] == "malicious"
    assert new_data[2]["tag"] == "spam"
    assert exist_labels_counter["Phishing"] == 1
    assert exist_labels_counter["malware"] == 1
    assert exist_labels_counter["spam"] == 1
    assert missing_labels_counter["not"] == 2

    mapping = get_phishing_map_labels("phishing:malicious,spam:spam")
    data = [{"tag": "Phishing"}, {"tag": "Spam"}]
    new_data, exist_labels_counter, missing_labels_counter = get_data_with_mapped_label(data, mapping, "tag")
    assert new_data[0]["tag"] == "malicious"
    assert new_data[1]["tag"] == "spam"
    assert exist_labels_counter["phishing"] == 1
    assert exist_labels_counter["spam"] == 1


def test_set_tag_field():
    data = [{"tag": "Phishing"}, {"tag1": "malware"}, {"tag": "spam"}, {"tag2": "not"}, {"tag2": "not"}]
    new_data = set_tag_field(data, ["tag", "tag1"])
    assert len(new_data) == 3
    assert new_data[0][DBOT_TAG_FIELD] == "Phishing"
    assert new_data[1][DBOT_TAG_FIELD] == "malware"
    assert new_data[2][DBOT_TAG_FIELD] == "spam"


def test_read_file_loads_safe_pickle(mocker, tmp_path):
    """
    Given: a pickle file holding a list of dicts.
    When: read_file is called with a pickle input type.
    Then: the data is loaded as is.
    """
    data = [{"text": "hello", "tag": "a"}, {"text": "world", "tag": "b"}]
    pickle_file = tmp_path / "data.pkl"
    pickle_file.write_bytes(pickle.dumps(data, protocol=2))
    mocker.patch.object(demisto, "getFilePath", return_value={"path": str(pickle_file)})
    assert read_file("1@1", "pickle") == data


def test_read_file_blocks_malicious_pickle(mocker, tmp_path):
    """
    Given: a pickle file whose __reduce__ would execute code on load.
    When: read_file is called with a pickle input type.
    Then: the payload is blocked and never executed.
    """
    marker = tmp_path / "pwned"

    class Evil:
        def __reduce__(self):
            return (os.system, (f"touch {marker}",))

    evil_file = tmp_path / "evil.pkl"
    evil_file.write_bytes(pickle.dumps(Evil(), protocol=2))
    mocker.patch.object(demisto, "getFilePath", return_value={"path": str(evil_file)})
    mocker.patch.object(demisto, "error")
    return_error_mock = mocker.patch("DBotTrainTextClassifierV2.return_error", side_effect=SystemExit)
    with pytest.raises(SystemExit):
        read_file("1@1", "pickle")
    assert return_error_mock.called
    assert not marker.exists()
