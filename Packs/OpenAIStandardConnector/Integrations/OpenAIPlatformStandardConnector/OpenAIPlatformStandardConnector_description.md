## OpenAI API Platform

This integration is configured automatically by the **OpenAI** standard connector (service **OpenAI API Platform**, capability **Automation and Remediation**). Set it up from the connector page.

This integration offers **Automation and Remediation** only (GPT commands). It uses one credential, the OpenAI API Key. Required role: a project member. A project-scoped key (or a service account key) is recommended. OpenAI Audit log collection (**Log Collection**, Admin API Key) runs in the separate **OpenAI API Platform Event Collector (Standard Connector)** integration.

### Automation and Remediation - OpenAI API Key

1. Sign in to [https://platform.openai.com](https://platform.openai.com).
2. Generate a project API key at [https://platform.openai.com/api-keys](https://platform.openai.com/api-keys). See [API keys](https://developers.openai.com/api/docs/guides/api-keys).

The GPT commands use the Chat Completions, Responses, Models and Moderations endpoints on `https://api.openai.com`. Set **Model** to a model ID from the [OpenAI models page](https://developers.openai.com/api/docs/models) (or run `gpt-list-models`). Before each GPT command runs, the model is checked against the models available to the API Key. Each model has its own rate limit: see [rate limits](https://platform.openai.com/docs/guides/rate-limits).

### Verify

**Verify** tests the OpenAI API Key against the Models endpoint. No model is called, so the selected model does not affect Verify.

### Moving from the OpenAI GPT integration

Existing **OpenAI GPT** instances keep working and are not changed. The commands, arguments and outputs are the same in this connector. A guided migration of existing instances is planned for a later release.
