"""Sanity tests for the CiscoMerakiv2StandardConnector wrapper. The logic is tested in the CiscoMerakiApiModule tests."""

import CiscoMerakiv2StandardConnector as integration_module


def test_main_delegates_to_api_module(mocker):
    mock_run = mocker.patch("CiscoMerakiv2StandardConnector.run_cisco_meraki_v2_integration")
    integration_module.main()
    mock_run.assert_called_once_with()
