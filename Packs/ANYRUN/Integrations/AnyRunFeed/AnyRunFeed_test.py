from typing import Any

import pytest
import AnyRunFeed as feed
from AnyRunFeed import extract_indicator_data, convert_indicators


def test_numeric_teamspace_ids_are_strings() -> None:
    params = {"enable_teamspace": "Enabled", "team_id": 123, "customer_id": 456}
    assert feed.get_teamspace_parameters(params) == {"team_id": "123", "customer_id": "456"}


@pytest.mark.parametrize("enabled", ["Enabled", "Disabled", None, "", False, "false"])
@pytest.mark.parametrize("operation", ["test_module", "fetch_indicators_command"])
def test_feed_operations_use_only_enabled_teamspace_scope(mocker: Any, enabled: bool | str | None, operation: str) -> None:
    factory = mocker.patch.object(feed, "FeedsConnector")
    mocker.patch.object(feed.FeedsIterator, "taxii_stix", return_value=[])
    mocker.patch.object(feed, "get_timestamp", return_value="2025-01-01")
    mocker.patch.object(feed, "update_timestamp")
    params = {"enable_teamspace": enabled, "team_id": " team ", "customer_id": " customer "}
    getattr(feed, operation)(params)
    expected = {"team_id": "team", "customer_id": "customer"} if enabled == "Enabled" else {}
    assert {key: value for key, value in factory.call_args.kwargs.items() if key in ("team_id", "customer_id")} == expected


@pytest.mark.parametrize("enabled", ["Disabled", None, ""])
def test_feed_empty_ids_and_disabled_invalid_values(enabled: str | None) -> None:
    assert feed.get_teamspace_parameters({"enable_teamspace": "Enabled", "team_id": "", "customer_id": " "}) == {}
    assert feed.get_teamspace_parameters({"enable_teamspace": enabled, "team_id": 123, "customer_id": False}) == {}


@pytest.fixture(scope="module")
def indicators() -> list[dict]:
    indicators = [
        {
            "created": "2022-02-23T07:34:19.000Z",
            "modified": "2025-05-17T20:15:39.130Z",
            "pattern": "[url:value = 'https://some_url']",
        }
    ]

    yield indicators
    del indicators


def test_extract_indicator_data_return_a_valid_type_and_value():
    indicator = {"pattern": "[url:value = 'https://some_url']"}
    assert extract_indicator_data(indicator) == ("url", "https://some_url")


def test_convert_indicators_returns_valid_demisto_indicators(indicators: list[dict]):
    assert convert_indicators(indicators) == [
        {
            "value": "https://some_url",
            "type": "URL",
            "fields": {
                "firstseenbysource": "2022-02-23T07:34:19.000Z",
                "first_seen": "2022-02-23T07:34:19.000Z",
                "modified": "2025-05-17T20:15:39.130Z",
                "last_seen": "2025-05-17T20:15:39.130Z",
                "vendor": "ANY.RUN",
                "source": "ANY.RUN TI Feed",
                "tags": [],
                "publications": [],
            },
        }
    ]


def test_convert_indicators_populates_communitynotes_for_domain_indicators():
    indicators = [
        {
            "created": "2022-02-23T07:34:19.000Z",
            "modified": "2025-05-17T20:15:39.130Z",
            "pattern": "[domain-name:value = 'some_domain.com']",
            "labels": ["malware"],
            "external_references": [
                {"source_name": "ANY.RUN", "url": "https://app.any.run/tasks/some-task-id"},
            ],
        }
    ]

    converted = convert_indicators(indicators)

    assert converted[0]["fields"]["tags"] == ["malware"]
    assert converted[0]["fields"]["publications"] == [
        {
            "title": "ANY.RUN",
            "link": "https://app.any.run/tasks/some-task-id",
            "source": "ANY.RUN TI Feed",
            "timestamp": "2022-02-23T07:34:19.000Z",
        }
    ]
    assert converted[0]["fields"]["communitynotes"] == [
        {
            "notes": "https://app.any.run/tasks/some-task-id",
            "timestamp": "2022-02-23T07:34:19.000Z",
        }
    ]
