from unittest.mock import patch

import SpecterOpsBloodHoundEnterpriseUpdateRisk as script


def test_display_time_formats_utc_timestamp():
    assert script._display_time("2026-01-15T08:30:00.123Z") == "2026-01-15 08:30:00 UTC"
    assert script._display_time("not a timestamp") == "not a timestamp"


def test_colors_follow_count_thresholds():
    assert script._colors("T0", "Y") == script.PURPLE
    assert script._colors("T0", "N") == script.GRAY
    assert script._colors("AP", 3) == script.RED
    assert script._colors("OOC", 12) == script.YELLOW
    assert script._colors("OOC", 0) == script.GRAY


def test_risk_html_renders_only_http_links():
    impact = {
        "PrincipalType": "User",
        "Name": "alice",
        "AttackPathCount": 2,
        "DirectAttackPaths": [
            {"Domain": "PHANTOM.CORP", "AttackPath": "Safe", "Count": 1, "GraphViewUrl": "https://bhe.example/ui"},
            {"Domain": "PHANTOM.CORP", "AttackPath": "Bad", "Count": 1, "GraphViewUrl": "javascript:alert(1)"},
        ],
        "Rows": [],
    }
    html = script._risk_html("alice", impact)
    assert 'href="https://bhe.example/ui"' in html
    assert "javascript:" not in html
    assert "Bad" in html


def test_main_logs_traceback_and_returns_error():
    with patch.object(script.demisto, "args", side_effect=RuntimeError("boom")):
        with patch.object(script, "return_error") as returned:
            with patch.object(script.demisto, "debug") as debug:
                script.main()
    debug.assert_called_once()
    assert "Traceback" in debug.call_args.args[0]
    assert returned.call_args.args[0].startswith("Update BHE Risk failed.")
