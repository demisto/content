import demistomock as demisto
import pytest
from SekoiaXDRPrintSolResults import get_sol_results, main  # type: ignore


@pytest.mark.parametrize(
    "results, expected",
    [
        ({"total": 12, "items": [{"event_action": "login"}]}, "SOL results (1 of 12 rows)"),
        ({"total": 0, "items": [], "all_results_deleted": True}, "have expired"),
        ({"total": 0, "items": [], "all_results_deleted": False}, "no SOL results"),
    ],
)
def test_get_sol_results(mocker, results, expected):
    execute = mocker.patch.object(demisto, "executeCommand", return_value=[{"Type": 1, "Contents": results}])
    assert expected in get_sol_results("ALtest")
    execute.assert_called_once_with("sekoia-xdr-get-alert-sol-results", {"id": "ALtest"})


def test_main(mocker):
    mocker.patch.object(demisto, "incident", return_value={"CustomFields": {"alertid": "ALtest"}})
    mocker.patch("SekoiaXDRPrintSolResults.get_sol_results", return_value="### SOL results")
    mocker.patch.object(demisto, "results")
    main()
    assert demisto.results.call_args[0][0]["HumanReadable"] == "### SOL results"
