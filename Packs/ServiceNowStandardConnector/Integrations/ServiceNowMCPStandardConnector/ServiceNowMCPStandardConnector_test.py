"""
Sanity tests for the ServiceNowMCPStandardConnector shim integration.

Full behavioural coverage lives in the ServiceNowMCPApiModule tests; this file only confirms the
shim wires through to the ApiModule.
"""

import pytest
import ServiceNowMCPStandardConnector as integration_module


class TestMain:
    def test_runs_api_module_coroutine(self, mocker):
        run = mocker.patch.object(integration_module, "asyncio")
        # An explicit MagicMock: patch.object would auto-create an AsyncMock for the async runner.
        mocker.patch.object(integration_module, "run_servicenow_mcp_integration", new=mocker.MagicMock(return_value="coroutine"))
        integration_module.main()
        assert run.run.call_args.args == ("coroutine",)

    def test_propagates_exceptions(self, mocker):
        mocker.patch.object(integration_module, "run_servicenow_mcp_integration", side_effect=RuntimeError("boom"))
        with pytest.raises(RuntimeError, match="boom"):
            integration_module.main()
