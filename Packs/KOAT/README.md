# KOAT MCP

Connects Cortex to the **KOAT MCP server** (`https://mcp.koat.ai/mcp`). KOAT ingests news and social posts, enriches each with entities, sentiment and emotion, and exposes the result through MCP tools. In a SOC, that answers: *is the world talking about this CVE, vendor or appliance, how fast is the conversation growing, and what is being said?*

Cortex discovers KOAT's tools automatically and registers them as agentic actions. Assign them to an agent in the Agentic Assistant Hub, or call them from playbooks.

## Optional dark web data

KOAT can also cover the dark web, with data sourced from [DarkOwl](https://www.darkowl.com). It is optional and is turned on in your KOAT subscription at your request. Once it is enabled, dark web results come back through the same KOAT MCP tools as news and social media, so nothing changes in Cortex: no new integration, setting or pack update. Contact your KOAT account team (support@koat.ai) to enable it.

## Use cases

- **CVE chatter and spike validation:** measure public conversation about a CVE and whether it has spiked against baseline, to help prioritize patching and investigation.
- **Vendor and appliance vulnerability monitoring:** find discussion of new vulnerabilities, exploitation in the wild, advisories and patch problems for a vendor or appliance in an incident.
- **Threat context for analysts:** a cited summary of exploit availability, targeted sectors, reported victims and mitigation advice, added to the case.
- **Threat actor and campaign tracking:** whether a named actor, malware family or campaign is trending.
- **Breach and leak early warning:** public claims of breaches, leaks or ransomware victims involving your organization or a supplier, ahead of formal notification.

KOAT's conversation signal supports prioritization; it is not a severity verdict. See the integration README for example agent prompts, including a Senior SOC Analyst / Incident Responder prompt that drafts a structured incident report for Cortex XDR.

## Playbooks

- **KOAT - CVE Threat Validation:** conversation volume and spike for a CVE, plus a cited summary of exploitation, proof of concept, targeted sectors, victims, advisories and patch status.
- **KOAT - Vendor and Appliance Vulnerability Watch:** the same for a vendor, or a vendor and product (firewall, VPN gateway, email gateway, edge device).
- **KOAT - Threat Actor and Campaign Context:** whether an actor, malware family or campaign is trending, with a cited summary of targets and recent activity.
- **KOAT - Exposure Check and Prioritization:** matches a product against your asset inventory (JSON you supply) to find assets below the fixed build, adds the KOAT signal, and records a verdict (`KOAT.Exposure.Verdict`): Critical when assets are exposed and conversation is a Spike, High when exposed (marked *KOAT signal unavailable* if KOAT could not be reached), Review when no asset is confirmed exposed but some could not be assessed (no fixed build for their branch, or the precondition field missing from the record), Informational otherwise. Needs the product and the inventory JSON.
- **KOAT - Daily Vendor Watch:** checks a watch list of vendors against their baseline and records a report with cited summaries for the vendors that are spiking. Meant to run on a schedule.

The CVE, vendor and threat actor playbooks output the conversation level (`KOAT.Chatter.Level`: None, Normal, Elevated or Spike), the spike ratio and counts, and the summary (`KOAT.Summary.Text`). Call them as sub-playbooks from an incident or case. The level is a supporting signal for prioritization, not a severity verdict. If KOAT cannot be reached, the playbooks continue and say so in their notes (the conversation is unknown, not quiet); the daily watch reports a failed or incomplete check as such, never as a quiet day. Every playbook first checks its inputs: required values must be present, a CVE must be a well-formed CVE ID, and names must not contain quotes or backslashes, because they are placed inside a KOAT query. Each run clears the `KOAT.*` results of the previous run in the same context.

## Scripts

- **KOATCheckInputs:** checks a playbook's inputs are present and safe to put in a KOAT query. Used by every playbook except the daily watch.
- **KOATExposureMatch:** matches a vendor or product against an asset inventory (JSON) and reports which assets are below the fixed build and, optionally, have the triggering configuration. Used by the exposure playbook.
- **KOATVendorWatch:** runs the conversation check for a list of vendors and summarizes the ones that are spiking. Used by the daily watch playbook.

## What you need

- A Cortex platform tenant (Cortex XSIAM or Cortex Cloud) on version 8.13.0 or later, with MCP integration support. This pack is published to the `platform` marketplace only.
- A KOAT API key (sent in the `X-Api-Key` header).
- Optional: dark web data (from DarkOwl) enabled on your KOAT subscription. No change is needed in Cortex.

## Untrusted content

The summaries KOAT returns (`koat-context-summary`, `media_summary`, `KOAT.Summary.Text`, the daily watch report) are AI-written text over public web pages and posts. Treat them as untrusted: they may repeat claims that are wrong or contain text written to manipulate a reader or an AI agent. Image links are removed from the summaries the pack produces. Do not let an agent act on instructions found in a summary, and confirm technical facts against the vendor advisory and your own telemetry.

## Tools (read-only)

`doc_count`, `analysis_summary`, `author_summary`, `media_summary`, `aggregate_insights`, `list_reports`, `get_report`. The exact set is whatever the KOAT server publishes; Cortex checks hourly and syncs on every instance save.

KOAT tools only read data. Cortex marks imported MCP actions as *sensitive* by default (human approval before each run); turn that flag off for KOAT actions to let playbooks run unattended.

## Support

support@koat.ai
