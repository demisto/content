"""Sanity tests for the AnthropicClaudeStandardConnector shim integration.

Full behavioural coverage lives in the AnthropicClaudeApiModule tests; this file only
confirms the shim dispatches the Compliance actions command family. The Claude model
commands live in AnthropicClaudeMessagesStandardConnector and Log Collection lives in
AnthropicClaudeEventCollectorStandardConnector; the scope is what keeps this integration
from serving them even though the shared module contains them.
"""

import pytest

import AnthropicClaudeApiModule as api_module
import AnthropicClaudeStandardConnector as integration_module


def test_shim_imports_run_entry_point():
    assert hasattr(
        integration_module, "run_anthropic_claude_integration"
    ), "AnthropicClaudeApiModule.run_anthropic_claude_integration must be importable via the shim"


def test_shim_imports_delete_commands():
    assert hasattr(integration_module, "chat_file_delete_command")
    assert hasattr(integration_module, "project_document_delete_command")


def test_shim_imports_compliance_client():
    """Compliance actions require the ComplianceClient (Compliance Access Key auth)."""
    assert hasattr(integration_module, "ComplianceClient")


def test_main_delegates_with_compliance_scope(mocker):
    mock_run = mocker.patch("AnthropicClaudeStandardConnector.run_anthropic_claude_integration")
    integration_module.main()
    mock_run.assert_called_once_with(integration_module.IntegrationScope.COMPLIANCE)


def test_main_propagates_exceptions(mocker):
    mocker.patch(
        "AnthropicClaudeStandardConnector.run_anthropic_claude_integration",
        side_effect=RuntimeError("boom"),
    )
    with pytest.raises(RuntimeError, match="boom"):
        integration_module.main()


@pytest.mark.parametrize(
    "command",
    [
        "claude-send-message",
        "claude-check-email-header",
        "claude-check-email-body",
        "claude-create-soc-email-template",
        "fetch-events",
        "claude-get-events",
    ],
)
def test_other_commands_are_not_served(mocker, command):
    """End to end through the real dispatcher: Claude model and Log Collection commands are out of scope here.

    The dispatcher resolves its helpers in the ApiModule's namespace, so that is where they are patched.
    """
    mocker.patch.object(api_module.demisto, "command", return_value=command)
    mocker.patch.object(api_module.demisto, "params", return_value={"url": "https://api.anthropic.com/"})
    mocker.patch.object(api_module.demisto, "args", return_value={})
    mocker.patch.object(api_module, "should_use_ucp_auth", return_value=False)
    for client in ("ComplianceClient", "AnthropicClient"):
        mocker.patch.object(api_module, client, side_effect=AssertionError(f"{client} must not be built"))
    return_error = mocker.patch.object(api_module, "return_error")
    integration_module.main()
    assert return_error.called
    assert f"Command {command} is not implemented" in return_error.call_args[0][0]
