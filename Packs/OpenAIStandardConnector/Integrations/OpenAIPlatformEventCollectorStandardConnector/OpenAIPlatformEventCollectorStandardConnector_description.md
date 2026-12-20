## OpenAI API Platform Event Collector

This integration is configured automatically by the **OpenAI** standard connector (service **OpenAI API Platform**, capability **Log Collection**). Set it up from the connector page.

This integration offers **Log Collection** only (OpenAI Audit logs). It uses one credential, the Admin API Key. The GPT commands run in the **OpenAI API Platform (Standard Connector)** integration, which uses the OpenAI API Key.

### Log Collection - Admin API Key (OpenAI Audit logs)

Required role: Organization Owner. Audit logging must be enabled.

- Only **Organization Owners** can create and use Admin API keys: <https://platform.openai.com/settings/organization/admin-keys>
- Audit logging must be enabled from **Organization settings > Data controls > Data retention**. After you enable audit logging, **you cannot disable it**. See OpenAI's [Audit logging documentation](https://platform.openai.com/docs/guides/audit-logs).

Audit events are ingested into the `openai_admin_audit_raw` dataset.

### Verify

**Verify** tests the Admin API Key against the Audit logs endpoint.

### Moving from the OpenAI GPT integration

Existing **OpenAI GPT** instances keep working and are not changed. The event type and the dataset are the same in this connector. A guided migration of existing instances is planned for a later release. Until then, if you set up this connector for an organization that an existing OpenAI GPT instance already collects from, disable Audit collection on one of them, because both write to the same dataset.
