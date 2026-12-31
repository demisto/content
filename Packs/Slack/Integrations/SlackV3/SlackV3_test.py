"""
Sanity tests for the SlackV3 integration wrapper.

Full behavioural coverage lives in the SlackV3ApiModule tests; this file only confirms
the wrapper calls the ApiModule.
"""

import pytest
import SlackV3 as integration_module


class TestMain:
    def test_delegates_to_api_module(self, mocker):
        run = mocker.patch.object(integration_module, "run_slack_v3_integration")
        integration_module.main()
        assert run.call_count == 1

    def test_propagates_exceptions(self, mocker):
        mocker.patch.object(integration_module, "run_slack_v3_integration", side_effect=RuntimeError("boom"))
        with pytest.raises(RuntimeError, match="boom"):
            integration_module.main()
