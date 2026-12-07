from unittest.mock import patch

import SpecterOpsBloodHoundEnterpriseShowRadius as script


def test_field_reads_custom_fields():
    assert script._field({"CustomFields": {"bloodhoundradiustable": " stored "}}) == "stored"


def test_main_shows_stored_html():
    indicator = {"value": "alice", "CustomFields": {"bloodhoundradiustable": "stored"}}
    with (
        patch.object(script, "_indicator", return_value=indicator),
        patch.object(script, "return_results") as returned,
    ):
        script.main()
    assert returned.call_args.args[0]["Contents"] == "stored"


def test_main_shows_empty_state():
    with (
        patch.object(script, "_indicator", return_value={"value": ""}),
        patch.object(script, "return_results") as returned,
    ):
        script.main()
    assert "Radius targets are not loaded" in returned.call_args.args[0]["Contents"]


def test_main_logs_traceback_and_returns_error():
    with (
        patch.object(script, "_indicator", side_effect=RuntimeError("boom")),
        patch.object(script, "return_error") as returned,
        patch.object(script.demisto, "debug") as debug,
    ):
        script.main()
    debug.assert_called_once()
    assert returned.call_args.args[0].startswith("Failed to display the BloodHound Enterprise radius section.")
