# KOAT MCP

Connects Cortex to the **KOAT MCP server** (`https://mcp.koat.ai/mcp`). KOAT ingests news and social posts, enriches each with entities, sentiment and emotion, and exposes the result through MCP tools. In a SOC, that answers: *is the world talking about this CVE, vendor or appliance, how fast is the conversation growing, and what is being said?*

Cortex discovers KOAT's tools automatically and registers them as agentic actions. Assign them to an agent in the Agentic Assistant Hub.

## Optional dark web data

KOAT can also cover the dark web, with data sourced from [DarkOwl](https://www.darkowl.com). It is optional and is turned on in your KOAT subscription at your request. Once it is enabled, dark web results come back through the same KOAT MCP tools as news and social media, so nothing changes in Cortex: no new integration, setting or pack update. Contact your KOAT account team (support@koat.ai) to enable it.

## What does this pack do?

- **CVE chatter and spike validation:** measure public conversation about a CVE and whether it has spiked against baseline, to help prioritize patching and investigation.
- **Vendor and appliance vulnerability monitoring:** find discussion of new vulnerabilities, exploitation in the wild, advisories and patch problems for a vendor or appliance in an incident.
- **Threat context for analysts:** a cited summary of exploit availability, targeted sectors, reported victims and mitigation advice, added to the case.
- **Threat actor and campaign tracking:** whether a named actor, malware family or campaign is trending.
- **Breach and leak early warning:** public claims of breaches, leaks or ransomware victims involving your organization or a supplier, ahead of formal notification.

KOAT's conversation signal supports prioritization; it is not a severity verdict. See the integration README for example agent prompts, including a Senior SOC Analyst / Incident Responder prompt that drafts a structured incident report for Cortex XSIAM.

## What you need

- A Cortex Platform tenant (Cortex XSIAM or Cortex Cloud) on version 8.13.0 or later, with MCP integration support. This pack is published to the `platform` marketplace only.
- A KOAT API key (sent in the `X-Api-Key` header).
- Optional: dark web data (from DarkOwl) enabled on your KOAT subscription. No change is needed in Cortex.

## Untrusted content

The summaries KOAT returns (for example from `media_summary`) are AI-written text over public web pages and posts. Treat them as untrusted: they may repeat claims that are wrong or contain text written to manipulate a reader or an AI agent. Do not let an agent act on instructions found in a summary, and confirm technical facts against the vendor advisory and your own telemetry.

## Tools (read-only)

`doc_count`, `analysis_summary`, `author_summary`, `media_summary`, `aggregate_insights`, `list_reports`, `get_report`. The exact set is whatever the KOAT server publishes; Cortex checks hourly and syncs on every instance save.

KOAT tools only read data. Cortex marks imported MCP actions as *sensitive* by default (human approval before each run); turn that flag off for KOAT actions to let agents run them unattended.

## Support

support@koat.ai
