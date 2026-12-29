"""Sanity tests for the AnthropicClaudeEventCollectorStandardConnector shim integration.

Full behavioural coverage lives in the AnthropicClaudeApiModule tests; this file only
confirms the shim dispatches the Log Collection command family (fetch-events and
claude-get-events). The Compliance actions live in AnthropicClaudeStandardConnector and
the Claude model commands in AnthropicClaudeMessagesStandardConnector; the scope is what
keeps this integration from serving them even though the shared module contains them.
"""

import pytest

import AnthropicClaudeApiModule as api_module
import AnthropicClaudeEventCollectorStandardConnector as integration_module


def test_shim_imports_run_entry_point():
    assert hasattr(
        integration_module, "run_anthropic_claude_integration"
    ), "AnthropicClaudeApiModule.run_anthropic_claude_integration must be importable via the shim"


def test_shim_imports_event_collection():
    """Log Collection requires the ComplianceClient (Compliance Access Key auth) and the fetch logic."""
    assert hasattr(integration_module, "ComplianceClient")
    assert hasattr(integration_module, "fetch_events_command")
    assert hasattr(integration_module, "get_events_command")


def test_main_delegates_with_log_collection_scope(mocker):
    mock_run = mocker.patch("AnthropicClaudeEventCollectorStandardConnector.run_anthropic_claude_integration")
    integration_module.main()
    mock_run.assert_called_once_with(integration_module.IntegrationScope.LOG_COLLECTION)


def test_main_propagates_exceptions(mocker):
    mocker.patch(
        "AnthropicClaudeEventCollectorStandardConnector.run_anthropic_claude_integration",
        side_effect=RuntimeError("boom"),
    )
    with pytest.raises(RuntimeError, match="boom"):
        integration_module.main()


@pytest.mark.parametrize(
    "command, target",
    [("fetch-events", "fetch_events_command"), ("claude-get-events", "get_events_command")],
)
def test_log_collection_commands_are_served(mocker, command, target):
    """End to end through the real dispatcher: the Log Collection commands run here.

    The dispatcher resolves its helpers in the ApiModule's namespace, so that is where they are patched.
    """
    mocker.patch.object(api_module.demisto, "command", return_value=command)
    mocker.patch.object(
        api_module.demisto,
        "params",
        return_value={"url": "https://api.anthropic.com/", "compliance_apikey": {"password": "sk-ant-api01-test"}},
    )
    mocker.patch.object(api_module.demisto, "args", return_value={})
    mocker.patch.object(api_module, "should_use_ucp_auth", return_value=False)
    handler = mocker.patch.object(api_module, target, return_value=([], "x"))
    mocker.patch.object(api_module, "return_results")
    return_error = mocker.patch.object(api_module, "return_error")
    integration_module.main()
    return_error.assert_not_called()
    handler.assert_called_once()


@pytest.mark.parametrize(
    "command",
    [
        "claude-list-chats",
        "claude-list-organizations",
        "claude-chat-file-delete",
        "claude-project-document-delete",
        "claude-send-message",
        "claude-check-email-header",
    ],
)
def test_other_commands_are_not_served(mocker, command):
    """End to end through the real dispatcher: Compliance actions and model commands are out of scope here."""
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
