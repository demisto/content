import json

import pytest

import CyfirmaAlertStringParser as parser
from CyfirmaAlertStringParser import alert_to_text, clean, main, maybe_json, render


# ---------------------------------------------------------------- clean
@pytest.mark.parametrize(
    "value, expected",
    [
        ("[www.example.com](https://www.example.com)", "www.example.com"),
        ("see [a](http://a.com) and [b](http://b.com)", "see a and b"),
        ("plain text", "plain text"),
        (123, "123"),
        (None, "None"),
        ("[no link]", "[no link]"),
    ],
)
def test_clean(value, expected):
    assert clean(value) == expected


# ----------------------------------------------------------- maybe_json
def test_maybe_json_list_string():
    assert maybe_json('["CLOUD","IT"]') == ["CLOUD", "IT"]


def test_maybe_json_dict_string():
    assert maybe_json('{"a": 1}') == {"a": 1}


def test_maybe_json_leading_whitespace():
    assert maybe_json('  ["x"]') == ["x"]


def test_maybe_json_invalid_json_returns_original():
    assert maybe_json("[not json") == "[not json"


@pytest.mark.parametrize("value", ["hello", "", "   ", 5, None, ["a"], {"a": 1}])
def test_maybe_json_passthrough(value):
    assert maybe_json(value) == value


# --------------------------------------------------------------- render
def test_render_scalar():
    assert render("Name", "abc") == ["Name: abc"]


def test_render_scalar_with_indent():
    assert render("Name", "abc", 2) == ["        Name: abc"]


@pytest.mark.parametrize("value", ["", "   ", "\n"])
def test_render_empty_scalar_not_configured(value):
    assert render("Key", value) == ["Key: Not configured"]


def test_render_markdown_link_cleaned():
    assert render("Url", "[example.com](https://example.com)") == ["Url: example.com"]


def test_render_flat_list():
    assert render("Tags", ["a", "b", "c"]) == ["Tags: a, b, c"]


def test_render_empty_list():
    assert render("Tags", []) == ["Tags: "]


def test_render_json_string_list():
    assert render("Tags", '["CLOUD","IT"]') == ["Tags: CLOUD, IT"]


def test_render_dict():
    assert render("Obj", {"a": 1, "b": "x"}) == ["Obj:", "    a: 1", "    b: x"]


def test_render_nested_dict():
    assert render("Obj", {"inner": {"k": "v"}}) == ["Obj:", "    inner:", "        k: v"]


def test_render_json_string_dict():
    assert render("Obj", '{"a": 1}') == ["Obj:", "    a: 1"]


def test_render_list_of_dicts():
    result = render("Items", [{"a": 1}, {"b": 2}])
    assert result == ["Items:", "    #1", "        a: 1", "    #2", "        b: 2"]


def test_render_mixed_list_dict_and_scalar():
    result = render("Items", [{"a": 1}, "[l](http://l.com)"])
    assert result == ["Items:", "    #1", "        a: 1", "    - l"]


def test_render_list_containing_list():
    result = render("Items", [["x"], "y"])
    assert result[0] == "Items:"
    assert "    - y" in result


# ---------------------------------------------------------- alert_to_text
def test_alert_to_text_multiple_keys():
    alert = {"id": 1, "tags": ["a", "b"], "meta": {"k": "v"}}
    assert alert_to_text(alert) == "id: 1\ntags: a, b\nmeta:\n    k: v"


def test_alert_to_text_empty():
    assert alert_to_text({}) == ""


# ----------------------------------------------------------------- main
@pytest.fixture
def captured(mocker):
    """Mock args and capture what main() passes to return_results / return_error."""
    results = mocker.patch.object(parser, "return_results")
    error = mocker.patch.object(parser, "return_error")

    def _run(args):
        mocker.patch.object(parser.demisto, "args", return_value=args)
        main()
        return results, error

    return _run


def test_main_dict_input(captured):
    results, error = captured({"data": {"id": 1, "name": "x"}})
    error.assert_not_called()
    cr = results.call_args[0][0]
    assert cr.outputs_prefix == "Cyfirma.AlStr.Txt"
    assert cr.outputs == {"Description": "id: 1\nname: x"}
    assert cr.readable_output == "id: 1\nname: x"


def test_main_json_string_input(captured):
    results, _ = captured({"data": json.dumps({"id": 1})})
    assert results.call_args[0][0].outputs == {"Description": "id: 1"}


def test_main_string_with_trailing_quote(captured):
    results, error = captured({"data": json.dumps({"id": 1}) + "'"})
    error.assert_not_called()
    assert results.call_args[0][0].outputs == {"Description": "id: 1"}


def test_main_unwraps_data_key(captured):
    results, _ = captured({"data": {"data": [{"id": 1}, {"id": 2}]}})
    assert results.call_args[0][0].outputs == {"Description": "id: 1\n\nid: 2"}


def test_main_list_input(captured):
    results, _ = captured({"data": [{"a": 1}, {"b": 2}]})
    assert results.call_args[0][0].outputs == {"Description": "a: 1\n\nb: 2"}


def test_main_no_data_returns_empty_text(captured):
    results, error = captured({})
    error.assert_not_called()
    assert results.call_args[0][0].outputs == {"Description": ""}


def test_main_invalid_json_calls_return_error(captured):
    results, error = captured({"data": "{not valid"})
    results.assert_not_called()
    error.assert_called_once()
    assert "Failed to parse CyfirmaAlertStringParser" in error.call_args[0][0]


def test_main_non_dict_items_calls_return_error(captured):
    results, error = captured({"data": [1, 2]})  # ints have no .items()
    results.assert_not_called()
    error.assert_called_once()
