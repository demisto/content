from unittest.mock import patch

import SpecterOpsBloodHoundEnterprisePullRadius as script


def test_radius_html_states_when_no_targets_are_returned():
    html = script._radius_html("alice", {"PrincipalType": "User", "Name": "alice", "Categories": []})
    assert "No outbound control targets were returned." in html
    assert "alice" in html


def test_main_logs_traceback_and_returns_error():
    with patch.object(script.demisto, "args", side_effect=RuntimeError("boom")):
        with patch.object(script, "return_error") as returned:
            with patch.object(script.demisto, "debug") as debug:
                script.main()
    debug.assert_called_once()
    assert "Traceback" in debug.call_args.args[0]
    assert returned.call_args.args[0].startswith("Pull BHE Radius failed.")
