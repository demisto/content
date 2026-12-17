"""Unit tests for the Brandefense XSOAR Integration.

These tests use mocked API responses (via pytest-mock) to validate command logic,
severity mapping, caching, and output formatting without requiring
a live Brandefense API connection.
"""

from unittest.mock import MagicMock
from datetime import datetime, UTC


# ===== Severity Mapping Tests =====


class TestSeverityMapping:
    """Test Brandefense severity to Cortex XSOAR severity conversion."""

    def test_critical_severity(self):
        """CRITICAL should map to Cortex XSOAR severity 4 (Critical)."""
        from Brandefense import convert_to_demisto_severity

        assert convert_to_demisto_severity("CRITICAL") == 4

    def test_high_severity(self):
        """HIGH should map to Cortex XSOAR severity 3 (High)."""
        from Brandefense import convert_to_demisto_severity

        assert convert_to_demisto_severity("HIGH") == 3

    def test_medium_severity(self):
        """MEDIUM should map to Cortex XSOAR severity 2 (Medium)."""
        from Brandefense import convert_to_demisto_severity

        assert convert_to_demisto_severity("MEDIUM") == 2

    def test_low_severity(self):
        """LOW should map to Cortex XSOAR severity 1 (Low)."""
        from Brandefense import convert_to_demisto_severity

        assert convert_to_demisto_severity("LOW") == 1

    def test_info_severity(self):
        """INFO should map to Cortex XSOAR severity 0.5 (Info)."""
        from Brandefense import convert_to_demisto_severity

        assert convert_to_demisto_severity("INFO") == 0.5

    def test_unknown_severity(self):
        """Unknown severity should map to Cortex XSOAR severity 0 (Unknown)."""
        from Brandefense import convert_to_demisto_severity

        assert convert_to_demisto_severity("SOMETHING_ELSE") == 0


class TestVerdictDBotScoreMapping:
    """Test Brandefense Lookup API verdict to DBot score mapping."""

    def test_malicious_maps_to_bad(self):
        """'malicious' verdict should produce DBotScore 3 (Bad)."""
        from Brandefense import verdict_to_dbot_score

        assert verdict_to_dbot_score("malicious") == 3

    def test_suspicious_maps_to_suspicious(self):
        """'suspicious' verdict should produce DBotScore 2 (Suspicious)."""
        from Brandefense import verdict_to_dbot_score

        assert verdict_to_dbot_score("suspicious") == 2

    def test_unknown_maps_to_unknown(self):
        """'unknown' verdict should produce DBotScore 0 (Unknown) - there is no 'clean' verdict."""
        from Brandefense import verdict_to_dbot_score

        assert verdict_to_dbot_score("unknown") == 0

    def test_none_maps_to_unknown(self):
        """None verdict should produce DBotScore 0 (Unknown)."""
        from Brandefense import verdict_to_dbot_score

        assert verdict_to_dbot_score(None) == 0


# ===== Helper Function Tests =====


class TestHelperFunctions:
    """Test utility/helper functions."""

    def test_list_to_comma_separated_string_with_list(self):
        """Should convert list to comma-separated string."""
        from Brandefense import list_to_comma_separated_string

        assert list_to_comma_separated_string(["a", "b", "c"]) == "a,b,c"

    def test_list_to_comma_separated_string_with_string(self):
        """Should return string as-is."""
        from Brandefense import list_to_comma_separated_string

        assert list_to_comma_separated_string("already,string") == "already,string"

    def test_list_to_comma_separated_string_with_empty(self):
        """Should return empty string for empty input."""
        from Brandefense import list_to_comma_separated_string

        assert list_to_comma_separated_string([]) == ""
        assert list_to_comma_separated_string(None) == ""

    def test_convert_rules_to_ids(self):
        """Should convert known rule names to their IDs."""
        from Brandefense import convert_rules_to_ids

        result = convert_rules_to_ids(["Compromised Employee Account Detection"])
        assert result == "1"

    def test_convert_rules_to_ids_empty(self):
        """Should return empty string for empty rules."""
        from Brandefense import convert_rules_to_ids

        assert convert_rules_to_ids([]) == ""
        assert convert_rules_to_ids(None) == ""

    def test_convert_rules_to_ids_string_input(self):
        """Should handle single string input by converting to list."""
        from Brandefense import convert_rules_to_ids

        result = convert_rules_to_ids("Compromised Employee Account Detection")
        assert result == "1"

    def test_convert_rules_unknown_rule(self):
        """Unknown rules should be silently skipped."""
        from Brandefense import convert_rules_to_ids

        result = convert_rules_to_ids(["NonExistentRule"])
        assert result == ""

    def test_hours_ago_from_epoch(self):
        """Should calculate correct hours difference."""
        from Brandefense import hours_ago_from_epoch

        now = int(datetime.now(UTC).timestamp())
        twenty_four_hours_ago = now - (24 * 3600)
        result = hours_ago_from_epoch(twenty_four_hours_ago)
        assert 23 <= result <= 25  # Allow small variance


# ===== IoC Cache Tests =====


class TestIoCCache:
    """Test IoC caching mechanism."""

    def test_cache_miss_returns_none(self, mocker):
        """Cache miss should return None."""
        from Brandefense import lookup_ioc_cache

        mock_demisto = mocker.patch("Brandefense.demisto")
        mock_demisto.getIntegrationContext.return_value = {}
        result = lookup_ioc_cache("ip_address", "1.2.3.4")
        assert result is None

    def test_cache_hit_returns_result(self, mocker):
        """Cache hit should return the stored result."""
        from Brandefense import lookup_ioc_cache

        now = int(datetime.now(UTC).timestamp())
        mock_demisto = mocker.patch("Brandefense.demisto")
        mock_demisto.getIntegrationContext.return_value = {
            "ioc_cache": {
                "ip_address:1.2.3.4": {
                    "result": {"data": "1.2.3.4", "severity": "HIGH"},
                    "cached_at": now - 100,
                }
            }
        }
        result = lookup_ioc_cache("ip_address", "1.2.3.4")
        assert result is not None
        assert result["data"] == "1.2.3.4"

    def test_cache_expired_returns_none(self, mocker):
        """Expired cache entry should return None."""
        from Brandefense import lookup_ioc_cache, IOC_CACHE_TTL

        now = int(datetime.now(UTC).timestamp())
        mock_demisto = mocker.patch("Brandefense.demisto")
        mock_demisto.getIntegrationContext.return_value = {
            "ioc_cache": {
                "ip_address:1.2.3.4": {
                    "result": {"data": "1.2.3.4", "severity": "HIGH"},
                    "cached_at": now - IOC_CACHE_TTL - 100,
                }
            }
        }
        result = lookup_ioc_cache("ip_address", "1.2.3.4")
        assert result is None

    def test_cache_stores_result(self, mocker):
        """update_ioc_cache should store result in integration context."""
        from Brandefense import update_ioc_cache

        mock_demisto = mocker.patch("Brandefense.demisto")
        mock_demisto.getIntegrationContext.return_value = {}
        update_ioc_cache("ip_address", "1.2.3.4", {"data": "1.2.3.4", "severity": "HIGH"})
        mock_demisto.setIntegrationContext.assert_called_once()
        call_args = mock_demisto.setIntegrationContext.call_args[0][0]
        assert "ioc_cache" in call_args
        assert "ip_address:1.2.3.4" in call_args["ioc_cache"]


# ===== Command Tests =====


class TestAddLegacyCompatFields:
    """Test the add_legacy_compat_fields helper (v1 'data'/'category' backward compatibility)."""

    def test_sets_data_and_first_category(self):
        from Brandefense import add_legacy_compat_fields

        result = {"categories": ["botnet", "c2"]}
        add_legacy_compat_fields(result, "1.2.3.4")
        assert result["data"] == "1.2.3.4"
        assert result["category"] == "botnet"

    def test_no_categories_sets_category_none(self):
        from Brandefense import add_legacy_compat_fields

        result = {"categories": []}
        add_legacy_compat_fields(result, "1.2.3.4")
        assert result["data"] == "1.2.3.4"
        assert result["category"] is None

    def test_missing_categories_key_sets_category_none(self):
        from Brandefense import add_legacy_compat_fields

        result: dict = {}
        add_legacy_compat_fields(result, "1.2.3.4")
        assert result["data"] == "1.2.3.4"
        assert result["category"] is None


class TestSearchIPCommand:
    """Test the search_ip_command function."""

    def test_ip_found_returns_bad_score(self, mocker):
        """A 'malicious' verdict should produce DBotScore 3 (Bad)."""
        from Brandefense import search_ip_command

        mocker.patch(
            "Brandefense.cached_ioc_lookup",
            return_value={
                "query": {"value": "192.168.1.100", "type": "ip", "normalized": "192.168.1.100"},
                "found": True,
                "verdict": "malicious",
                "score": 50,
                "severity": "medium",
                "status": "active",
                "categories": ["botnet", "c2"],
                "first_seen": "2026-01-15T10:00:00Z",
                "last_seen": "2026-02-20T15:30:00Z",
            },
        )
        client = MagicMock()
        results = search_ip_command(client, {"ip": "192.168.1.100"})
        assert len(results) == 1
        assert results[0].indicator.ip == "192.168.1.100"
        assert results[0].indicator.dbot_score.score == 3
        assert results[0].outputs["data"] == "192.168.1.100"
        assert results[0].outputs["category"] == "botnet"

    def test_ip_not_found_returns_none_score(self, mocker):
        """An 'unknown' verdict (not found) should produce DBotScore 0 (Unknown)."""
        from Brandefense import search_ip_command

        mocker.patch(
            "Brandefense.cached_ioc_lookup",
            return_value={
                "query": {"value": "10.0.0.1", "type": "ip", "normalized": "10.0.0.1"},
                "found": False,
                "verdict": "unknown",
                "score": None,
                "status": "not_found",
            },
        )
        client = MagicMock()
        results = search_ip_command(client, {"ip": "10.0.0.1"})
        assert len(results) == 1
        assert results[0].indicator.dbot_score.score == 0


class TestSearchDomainCommand:
    """Test the search_domain_command function."""

    def test_domain_found_returns_suspicious(self, mocker):
        """A 'suspicious' verdict should return DBotScore 2 (Suspicious)."""
        from Brandefense import search_domain_command

        mocker.patch(
            "Brandefense.cached_ioc_lookup",
            return_value={
                "query": {"value": "evil-domain.com", "type": "domain", "normalized": "evil-domain.com"},
                "found": True,
                "verdict": "suspicious",
                "score": 45,
                "severity": "medium",
                "status": "active",
                "categories": ["phishing"],
                "first_seen": "2026-02-01T08:00:00Z",
                "last_seen": "2026-02-20T12:00:00Z",
            },
        )
        client = MagicMock()
        results = search_domain_command(client, {"domain": "evil-domain.com"})
        assert len(results) == 1
        assert results[0].indicator.dbot_score.score == 2


class TestSearchHashCommand:
    """Test the search_hash_command function."""

    def test_hash_found_returns_bad(self, mocker):
        """A 'malicious' verdict should return DBotScore 3 (Bad)."""
        from Brandefense import search_hash_command

        mocker.patch(
            "Brandefense.cached_ioc_lookup",
            return_value={
                "query": {
                    "value": "d41d8cd98f00b204e9800998ecf8427e",
                    "type": "hash",
                    "normalized": "d41d8cd98f00b204e9800998ecf8427e",
                    "hash_type": "md5",
                },
                "found": True,
                "verdict": "malicious",
                "score": 80,
                "severity": "high",
                "status": "active",
                "categories": ["malware"],
                "first_seen": "2026-02-10T06:00:00Z",
                "last_seen": "2026-02-20T18:00:00Z",
            },
        )
        client = MagicMock()
        results = search_hash_command(client, {"file": "d41d8cd98f00b204e9800998ecf8427e"})
        assert len(results) == 1
        assert results[0].indicator.dbot_score.score == 3


class TestSearchURLCommand:
    """Test the search_url_command function."""

    def test_url_found_returns_bad(self, mocker):
        """A 'malicious' verdict should return DBotScore 3 (Bad)."""
        from Brandefense import search_url_command

        mocker.patch(
            "Brandefense.cached_ioc_lookup",
            return_value={
                "query": {
                    "value": "https://phishing-site.com/login",
                    "type": "url",
                    "normalized": "https://phishing-site.com/login",
                },
                "found": True,
                "verdict": "malicious",
                "score": 60,
                "severity": "medium",
                "status": "active",
                "categories": ["phishing"],
                "first_seen": "2026-02-15T09:00:00Z",
                "last_seen": "2026-02-20T14:00:00Z",
            },
        )
        client = MagicMock()
        results = search_url_command(client, {"url": "https://phishing-site.com/login"})
        assert len(results) == 1
        assert results[0].indicator.dbot_score.score == 3


class TestSearchEmailCommand:
    """Test the search_email_command function."""

    def test_email_found_returns_suspicious(self, mocker):
        """A 'suspicious' verdict should return DBotScore 2 (Suspicious)."""
        from Brandefense import search_email_command

        mocker.patch(
            "Brandefense.cached_ioc_lookup",
            return_value={
                "query": {"value": "billing@example-pay.com", "type": "email", "normalized": "billing@example-pay.com"},
                "found": True,
                "verdict": "suspicious",
                "score": 40,
                "severity": "medium",
                "status": "active",
                "categories": ["phishing"],
                "tags": ["business-email-compromise"],
            },
        )
        client = MagicMock()
        results = search_email_command(client, {"email": "billing@example-pay.com"})
        assert len(results) == 1
        assert results[0].indicator.address == "billing@example-pay.com"
        assert results[0].indicator.dbot_score.score == 2

    def test_email_not_found_returns_none_score(self, mocker):
        """An 'unknown' verdict (not found) should produce DBotScore 0 (Unknown)."""
        from Brandefense import search_email_command

        mocker.patch(
            "Brandefense.cached_ioc_lookup",
            return_value={
                "query": {"value": "someone@example.com", "type": "email", "normalized": "someone@example.com"},
                "found": False,
                "verdict": "unknown",
                "score": None,
                "status": "not_found",
            },
        )
        client = MagicMock()
        results = search_email_command(client, {"email": "someone@example.com"})
        assert len(results) == 1
        assert results[0].indicator.dbot_score.score == 0


class TestGetIoCListCommand:
    """Test the brandefense_get_ioc_list command."""

    def test_returns_consolidated_list(self, mocker):
        """Should consolidate IoCs from all types into a single list."""
        from Brandefense import get_ioc_list_command

        mock_client_class = mocker.patch("Brandefense.Client")
        client = mock_client_class()
        client.get_iocs.return_value = {
            "results": [
                {"data": "1.2.3.4", "severity": "HIGH"},
                {"data": "5.6.7.8", "severity": "MEDIUM"},
            ]
        }
        result = get_ioc_list_command(client, {"days": "7", "limit": "100"})
        assert result.outputs is not None
        assert len(result.outputs) > 0


# ===== Get Incidents Command Test (verifies N+1 fix) =====


class TestGetIncidentsCommand:
    """Test get_incidents_command uses list-only data (no N+1 API calls)."""

    def test_uses_list_response_directly(self, mocker):
        """Should not call get_incident_detail for each list item."""
        from Brandefense import get_incidents_command

        mocker.patch(
            "Brandefense.paginate",
            return_value=[
                {"code": "INC-1", "title": "Incident One", "severity": "HIGH", "status": "OPEN"},
                {"code": "INC-2", "title": "Incident Two", "severity": "LOW", "status": "OPEN"},
            ],
        )
        client = MagicMock()
        result = get_incidents_command(client, {"MaxResults": "50"})
        # get_incident_detail must NOT be called for list command (N+1 fix)
        client.get_incident_detail.assert_not_called()
        assert result.outputs is not None
        assert len(result.outputs) == 2
        assert result.outputs[0]["reference_url"].endswith("/INC-1")


# ===== Threat Search Command Test (verifies polling refactor) =====


class TestThreatSearchCommand:
    """Test threat_search_command no longer uses long polling loops."""

    def test_returns_result_when_available(self, mocker):
        """When result is available, should return final results without polling."""
        from Brandefense import threat_search_command

        client = MagicMock()
        client.get_threat_search_result.return_value = {
            "uuid": "abc-123",
            "result": {"score": 100, "results": {}},
        }
        # Passing uuid skips the create step and jumps to result handling.
        result = threat_search_command(client, {"value": "malicious.com", "uuid": "abc-123"})
        assert result.outputs is not None
        # get_threat_search_result should be called exactly once (no polling loop).
        client.get_threat_search_result.assert_called_once_with("abc-123")


# ===== Throttle Tests =====


class TestClientThrottle:
    """Test client request throttling."""

    def test_throttle_delays_requests(self):
        """Throttle should enforce minimum delay between calls."""
        from Brandefense import Client
        import time

        client = Client.__new__(Client)
        client._request_delay = 0.1
        client._last_request_time = time.time()
        start = time.time()
        client._throttle()
        elapsed = time.time() - start
        assert elapsed >= 0.05  # Allow some tolerance

    def test_throttle_no_delay_first_call(self):
        """First call should not be delayed."""
        from Brandefense import Client
        import time

        client = Client.__new__(Client)
        client._request_delay = 0.5
        client._last_request_time = 0.0
        start = time.time()
        client._throttle()
        elapsed = time.time() - start
        assert elapsed < 0.1
