import demistomock as demisto
import pytest


def test_ssdeep_reputation_test_not_found(mocker):
    """
    Given:
        - The script args.
    When:
        - Running the command.
    Then:
        - Validating the outputs as expected.
    """
    from SSDeepReputation import main

    args = {"input": "1"}
    mocker.patch.object(demisto, "args", return_value=args)
    execute_command_res = [{"Contents": []}]
    execute_mock = mocker.patch.object(demisto, "executeCommand", return_value=execute_command_res)
    main()
    assert execute_mock.call_count == 3


def test_get_investigation_ids_with_plural_key():
    """
    Given:
        - An indicator with investigationIDs key (plural).
    When:
        - Calling get_investigation_ids.
    Then:
        - Returns the list of investigation IDs.
    """
    from SSDeepReputation import get_investigation_ids

    indicator = {"investigationIDs": ["123", "456"]}
    result = get_investigation_ids(indicator)
    assert result == ["123", "456"]


def test_get_investigation_ids_with_singular_key():
    """
    Given:
        - An indicator with investigationID key (singular).
    When:
        - Calling get_investigation_ids.
    Then:
        - Returns the investigation ID as a list.
    """
    from SSDeepReputation import get_investigation_ids

    indicator = {"investigationID": "123"}
    result = get_investigation_ids(indicator)
    assert result == ["123"]


def test_get_investigation_ids_with_singular_key_as_list():
    """
    Given:
        - An indicator with investigationID key containing a list.
    When:
        - Calling get_investigation_ids.
    Then:
        - Returns the list as-is.
    """
    from SSDeepReputation import get_investigation_ids

    indicator = {"investigationID": ["123", "456"]}
    result = get_investigation_ids(indicator)
    assert result == ["123", "456"]


def test_get_investigation_ids_with_no_keys():
    """
    Given:
        - An indicator with neither investigationIDs nor investigationID.
    When:
        - Calling get_investigation_ids.
    Then:
        - Returns an empty list.
    """
    from SSDeepReputation import get_investigation_ids

    indicator = {"score": 0}
    result = get_investigation_ids(indicator)
    assert result == []


def test_get_investigation_ids_with_plural_non_list():
    """
    Given:
        - An indicator with investigationIDs as a single value (not a list).
    When:
        - Calling get_investigation_ids.
    Then:
        - Returns the value as a list.
    """
    from SSDeepReputation import get_investigation_ids

    indicator = {"investigationIDs": "123"}
    result = get_investigation_ids(indicator)
    assert result == ["123"]


def test_get_indicator_from_value_success(mocker):
    """
    Given:
        - A valid indicator value.
    When:
        - Calling get_indicator_from_value.
    Then:
        - Returns the indicator object.
    """
    from SSDeepReputation import get_indicator_from_value

    mock_response = [{"Contents": [{"id": "123", "value": "test", "score": 2}]}]
    mocker.patch.object(demisto, "executeCommand", return_value=mock_response)

    result = get_indicator_from_value("test")
    assert result == {"id": "123", "value": "test", "score": 2}


def test_get_indicator_from_value_not_found(mocker):
    """
    Given:
        - An indicator value that doesn't exist.
    When:
        - Calling get_indicator_from_value.
    Then:
        - Returns None.
    """
    from SSDeepReputation import get_indicator_from_value

    mock_response = [{"Contents": []}]
    mocker.patch.object(demisto, "executeCommand", return_value=mock_response)

    result = get_indicator_from_value("test")
    assert result is None


def test_get_indicator_from_value_empty_input():
    """
    Given:
        - An empty indicator value.
    When:
        - Calling get_indicator_from_value.
    Then:
        - Returns None without calling executeCommand.
    """
    from SSDeepReputation import get_indicator_from_value

    result = get_indicator_from_value("")
    assert result is None

    result = get_indicator_from_value(None)
    assert result is None


def test_get_indicator_from_value_exception(mocker):
    """
    Given:
        - executeCommand raises an exception.
    When:
        - Calling get_indicator_from_value.
    Then:
        - Returns None gracefully.
    """
    from SSDeepReputation import get_indicator_from_value

    mocker.patch.object(demisto, "executeCommand", side_effect=Exception("API Error"))

    result = get_indicator_from_value("test")
    assert result is None


def mock_find_indicators(mocker, context: dict | None):
    """Mock executeCommand so getContext returns the given context and findIndicators echoes the searched value."""

    def execute_command(command, args):
        if command == "getContext":
            return [{"Contents": {"context": context}}]
        return [{"Contents": [{"value": args["value"], "score": 0}]}]

    return mocker.patch.object(demisto, "executeCommand", side_effect=execute_command)


def test_get_ssdeep_related_indicators_match(mocker):
    """
    Given:
        - An ssdeep indicator whose value matches one of the files in the investigation context.
    When:
        - Calling get_ssdeep_related_indicators.
    Then:
        - The hashes of the matching file are returned as related indicators.
    """
    from SSDeepReputation import get_ssdeep_related_indicators

    context = {
        "File": [
            {"SSDeep": "3:other:value", "MD5": "md5_other", "SHA1": "sha1_other", "SHA256": "sha256_other"},
            {"SSDeep": "3:abc:def", "MD5": "md5_match", "SHA1": "sha1_match", "SHA256": "sha256_match"},
        ]
    }
    mock_find_indicators(mocker, context)
    ssdeep_indicator = {"value": "3:abc:def", "investigationIDs": ["1"]}

    result = get_ssdeep_related_indicators(ssdeep_indicator)

    assert [x["value"] for x in result[1:]] == ["md5_match", "sha1_match", "sha256_match"]


def test_get_ssdeep_related_indicators_single_file_object(mocker):
    """
    Given:
        - An investigation context where File is a single object (not a list) matching the ssdeep value.
    When:
        - Calling get_ssdeep_related_indicators.
    Then:
        - The hashes of the file are returned as related indicators.
    """
    from SSDeepReputation import get_ssdeep_related_indicators

    mock_find_indicators(mocker, {"File": {"SSDeep": "3:abc:def", "MD5": "md5_match"}})
    ssdeep_indicator = {"value": "3:abc:def", "investigationIDs": ["1"]}

    result = get_ssdeep_related_indicators(ssdeep_indicator)

    assert [x["value"] for x in result[1:]] == ["md5_match"]


def test_get_ssdeep_related_indicators_multiple_matches(mocker):
    """
    Given:
        - An investigation context with two files that have the same ssdeep value.
    When:
        - Calling get_ssdeep_related_indicators.
    Then:
        - Only the hashes of the first matching file are returned, as before.
    """
    from SSDeepReputation import get_ssdeep_related_indicators

    context = {"File": [{"SSDeep": "3:abc:def", "MD5": "md5_first"}, {"SSDeep": "3:abc:def", "MD5": "md5_second"}]}
    mock_find_indicators(mocker, context)
    ssdeep_indicator = {"value": "3:abc:def", "investigationIDs": ["1"]}

    result = get_ssdeep_related_indicators(ssdeep_indicator)

    assert [x["value"] for x in result[1:]] == ["md5_first"]


@pytest.mark.parametrize(
    "ssdeep_value",
    [
        "test'value",
        "x' || val.SSDeep != 'x",
        "x') || (val.SSDeep == 'other",
        "x == x",
        'x" || "1"=="1',
    ],
)
def test_get_ssdeep_related_indicators_special_characters(mocker, ssdeep_value):
    """
    Given:
        - An ssdeep value containing quotes, parentheses or operators that does not match any file in the context.
    When:
        - Calling get_ssdeep_related_indicators.
    Then:
        - No other file is matched and only the original indicator is returned.
    """
    from SSDeepReputation import get_ssdeep_related_indicators

    context = {"File": [{"SSDeep": "x", "MD5": "md5_x"}, {"SSDeep": "other", "MD5": "md5_other"}]}
    execute_mock = mock_find_indicators(mocker, context)
    ssdeep_indicator = {"value": ssdeep_value, "investigationIDs": ["1"]}

    result = get_ssdeep_related_indicators(ssdeep_indicator)

    assert result == [ssdeep_indicator]
    assert execute_mock.call_count == 1


def test_get_ssdeep_related_indicators_special_characters_exact_match(mocker):
    """
    Given:
        - An ssdeep value containing quotes and operators that matches a file in the context exactly.
    When:
        - Calling get_ssdeep_related_indicators.
    Then:
        - Only the file with the exact same value is matched.
    """
    from SSDeepReputation import get_ssdeep_related_indicators

    ssdeep_value = "x' || val.SSDeep != 'x"
    context = {"File": [{"SSDeep": "x", "MD5": "md5_x"}, {"SSDeep": ssdeep_value, "MD5": "md5_match"}]}
    mock_find_indicators(mocker, context)
    ssdeep_indicator = {"value": ssdeep_value, "investigationIDs": ["1"]}

    result = get_ssdeep_related_indicators(ssdeep_indicator)

    assert [x["value"] for x in result[1:]] == ["md5_match"]


@pytest.mark.parametrize("context", [{}, None, {"File": []}, {"File": [{"MD5": "md5_no_ssdeep"}]}])
def test_get_ssdeep_related_indicators_no_match(mocker, context):
    """
    Given:
        - An investigation context with no File key, no context, or no file with a matching ssdeep value.
    When:
        - Calling get_ssdeep_related_indicators.
    Then:
        - Only the original indicator is returned.
    """
    from SSDeepReputation import get_ssdeep_related_indicators

    mock_find_indicators(mocker, context)
    ssdeep_indicator = {"value": "3:abc:def", "investigationIDs": ["1"]}

    result = get_ssdeep_related_indicators(ssdeep_indicator)

    assert result == [ssdeep_indicator]


def test_get_ssdeep_related_indicators_no_value(mocker):
    """
    Given:
        - An ssdeep indicator without a value and a context file without an ssdeep value.
    When:
        - Calling get_ssdeep_related_indicators.
    Then:
        - The file is not matched and only the original indicator is returned.
    """
    from SSDeepReputation import get_ssdeep_related_indicators

    mock_find_indicators(mocker, {"File": [{"MD5": "md5_no_ssdeep"}]})
    ssdeep_indicator = {"investigationIDs": ["1"], "score": 0}

    result = get_ssdeep_related_indicators(ssdeep_indicator)

    assert result == [ssdeep_indicator]


@pytest.mark.parametrize(
    "indicator,expected_ids",
    [
        ({"investigationIDs": ["1", "2"]}, ["1", "2"]),
        ({"investigationID": "1"}, ["1"]),
        ({"investigationID": ["1", "2"]}, ["1", "2"]),
        ({"investigationIDs": "1"}, ["1"]),
        ({}, []),
        ({"score": 0}, []),
    ],
)
def test_get_investigation_ids_parametrized(indicator, expected_ids):
    """
    Parametrized test for get_investigation_ids with various inputs.
    """
    from SSDeepReputation import get_investigation_ids

    result = get_investigation_ids(indicator)
    assert result == expected_ids
