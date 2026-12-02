Connect Cortex to the **KOAT MCP server** to use KOAT's media and social intelligence in agents and playbooks.

KOAT ingests news articles and social posts (X/Twitter, Reddit, YouTube, LinkedIn, TikTok, Instagram and others), enriches each with entities, sentiment and emotion, and exposes the results through the Model Context Protocol. For a SOC, that answers: *is the world talking about this CVE, vendor, appliance or threat actor, how fast is the conversation growing, and what is being said?*

Optional dark web data, sourced from [DarkOwl](https://www.darkowl.com), comes through the same tools once it is enabled on your KOAT subscription. No change is needed in Cortex. Contact your KOAT account team (support@koat.ai) to enable it.

This integration is an MCP integration. Cortex connects to the KOAT server as an MCP client, discovers KOAT's tools automatically, and registers them as agentic actions that agents can use. Two helper commands (below) do the baseline arithmetic and summarizing that the bundled playbooks need; agents use the discovered tool actions directly.

## Configure KOAT in Cortex

You need a **KOAT API key** for your organization. If you do not have one, contact your KOAT account team (support@koat.ai).

1. Navigate to **Settings** > **Integrations** > **Servers & Services**.
2. Search for **KOAT MCP**.
3. Click **Add instance** to create and configure a new integration instance.

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| KOAT API Key | Your organization's KOAT API key. It identifies your KOAT account, so Cortex sees the data and tools your KOAT licence allows. Stored encrypted and sent in the `X-Api-Key` header. | True |

The server URL (`https://mcp.koat.ai/mcp`) is preset and hidden. TLS certificates are always verified and cannot be turned off. There is no proxy setting; the integration connects directly to `mcp.koat.ai` over HTTPS (port 443).

4. Click **Test** to validate the connection. On success, Cortex discovers KOAT's tools and registers them as agentic actions. Cortex re-checks for new or changed tools every hour and syncs immediately whenever you save the instance.

## Tools

The tools below are what the KOAT server publishes today. The exact set always comes from the server.

| **Tool** | **What it does** |
| --- | --- |
| `doc_count` | Counts posts and articles matching a boolean query over a date range, with optional sentiment, emotion and influence filters. Use it to measure conversation volume, compare topics, and detect a spike by comparing a recent window with a baseline window. |
| `media_summary` | Answers a natural-language question over news and social media with a themed summary and source citations. Use it for "what is being said about this CVE or vendor?" |
| `analysis_summary` | Runs a specific custom Elasticsearch query and summarizes the matching documents, with categorization. For analysts who need precise control over the query. |
| `author_summary` | Retrieves posts from specific accounts over a date range. |
| `aggregate_insights` | Aggregated answers about impressions, sentiment, engagement, emotions, influence (top authors), manipulation, or media-impact (AVE/EMV) data. |
| `list_reports` | Lists KOAT's scheduled intelligence reports delivered in a date range. |
| `get_report` | Fetches the full contents of one scheduled KOAT report by its UUID. |

All KOAT tools are **read-only**. Cortex marks imported MCP actions as *sensitive* by default, which requires human approval before each run. Because KOAT tools only read data, you can turn that flag off for KOAT actions so playbooks and agents can run them unattended.

## Use cases

KOAT adds the **public conversation** around a threat to what Cortex already knows from your own telemetry: how much people are talking about it, how fast that is changing, and what is being said. That helps an analyst judge urgency and gives agents and playbooks context the alert itself lacks.

| **Use case** | **What KOAT adds** |
| --- | --- |
| **CVE chatter and spike validation** | For a CVE found in an alert, scan or advisory, measure how much public conversation exists and whether it has spiked against the normal baseline. A sudden spike, for example after a proof of concept is posted, supports raising the priority of patching or investigation. |
| **Vendor and appliance vulnerability monitoring** | For a vendor or appliance in an incident (firewall, VPN gateway, email gateway, edge device), find discussion of new vulnerabilities, exploitation in the wild, vendor advisories and patch problems. |
| **Threat context for analysts** | A short, cited summary of what is being said about the threat: exploit availability, targeted sectors, reported victims and mitigation advice. Add it to the case so analysts and downstream automation have more context. |
| **Threat actor and campaign tracking** | Check whether a named actor, malware family or campaign is trending and how the conversation is changing. |
| **Breach and leak early warning** | Detect public claims of breaches, leaked data or ransomware victims involving your organization, a vendor or a supplier, ahead of formal notification. |

KOAT conversation volume is a **supporting signal for prioritization, not a severity verdict**. Confirm technical facts (affected versions, patch status) against the vendor advisory and your own telemetry.

### How a spike is detected

Count recent discussion with `doc_count`, then count a baseline window and compare the daily rates. A recent daily rate several times the baseline (3x is a reasonable starting threshold) suggests the topic is heating up.

```
Tool: doc_count
Arguments: {"boolean_query": "Citrix AND NetScaler AND (CVE OR zero-day OR exploit)", "from_date": "now-7d", "to_date": "now"}
```

Run it for the last 7 days and for the 23 days before that, divide each count by the number of days, and compare. Then call `media_summary` with the same query for a cited summary of what is being said (exploitation claims, proof-of-concept releases, vendor advisories, patch status).

## Example prompts for an agent

Assign the KOAT actions to an agent in the Agentic Assistant Hub, then use a prompt like the one below. Replace `<cve|threat|vulnerability|vendor|TA>` with the subject, for example `CVE-2026-0001`, `Citrix NetScaler`, or a threat actor name. Paste the alert or advisory text beneath it if you have it.

> Act as a Senior SOC Analyst and Incident Responder. Please analyze the following threat intelligence regarding recent `<cve|threat|vulnerability|vendor|TA>` vulnerabilities and compile a structured incident report draft for Palo Alto Networks Cortex XDR.

With KOAT's tools assigned, the agent can ground the draft in current public conversation. A good result gathers, in this order:

1. **Volume and spike:** `doc_count` over a recent window and a baseline window, to say whether conversation about the subject is rising.
2. **What is being said:** `media_summary` for exploitation claims, proof-of-concept releases, targeted sectors, reported victims, vendor advisories and patch status, with source links.
3. **Detail when needed:** `aggregate_insights` for sentiment and emotion trends, `author_summary` for what specific accounts are posting, and `list_reports` / `get_report` for any KOAT scheduled report on the topic.

`media_summary`, `analysis_summary` and `aggregate_insights` accept a `format` argument. It defaults to `json` (structured themes without source URLs); tell the agent to pass `markdown` so each theme carries its reference links.

Ask for the structure you want in the draft. For example, add: *"Include: summary, affected products, exploitation status, public-conversation signal from KOAT (volume, spike versus baseline, key sources), recommended actions, and confidence and limitations."*

More specific starting points:

- **CVE:** *"…regarding `CVE-2026-0001`. Is public discussion spiking, is a proof of concept circulating, and is exploitation reported?"*
- **Vendor or appliance:** *"…regarding recent vulnerabilities in `Citrix NetScaler`. Which CVEs are being discussed, and is exploitation in the wild reported?"*
- **Threat actor:** *"…regarding `<threat actor>`. Is the actor trending, which sectors are named, and what activity is reported recently?"*
- **Breach and leak early warning:** *"Check whether there are public claims of a breach or leak involving `<organization or vendor>` in the last 7 days, and summarize with sources."*

## Playbooks

| **Playbook** | **Input** | **What it does** |
| --- | --- | --- |
| KOAT - CVE Threat Validation | CVE | Conversation volume and spike for the CVE, plus a cited summary. |
| KOAT - Vendor and Appliance Vulnerability Watch | Vendor, optional Product | The same, using vulnerability and exploitation terms. |
| KOAT - Threat Actor and Campaign Context | Entity | Whether the actor or campaign is trending, plus a cited summary. |
| KOAT - Exposure Check and Prioritization | Product, InventoryJson, optional CVE and FixedVersions | Finds exposed assets in your inventory, adds the KOAT signal, and stores a Critical, High, Review or Informational verdict. |
| KOAT - Daily Vendor Watch | Vendors | Checks a watch list of vendors against baseline and reports the ones that are spiking, with cited summaries. Meant to run on a schedule. |

The conversation playbooks take `LookbackDays`, `BaselineDays` and `SpikeThreshold` inputs and output `KOAT.Chatter.*` and `KOAT.Summary.Text`. The pack also includes the scripts `KOATCheckInputs`, `KOATExposureMatch` and `KOATVendorWatch`, which the playbooks use.

## Commands

You can execute these commands from the CLI, from a playbook, or from an agent.

### koat-chatter-check

***
Measures how much public conversation KOAT sees for a query, compares the recent daily rate with a baseline period before it, and classifies the change. The result is a supporting signal for prioritization, not a severity verdict.

#### Base Command

`koat-chatter-check`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| query | KOAT boolean query (Lucene syntax), for example `"Citrix" AND "NetScaler" AND (CVE OR zero-day OR exploit)`. | Required |
| lookback_days | Recent window in days, ending now (1-31). Default 7. | Optional |
| baseline_days | Baseline window in days, ending where the recent window starts (1-31). Default 23. | Optional |
| spike_threshold | Recent/baseline daily-rate ratio (greater than 1) at or above which the level is Spike. Default 3. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| KOAT.Chatter.Query | String | The query that was measured. |
| KOAT.Chatter.Level | String | None, Normal, Elevated or Spike. |
| KOAT.Chatter.RecentCount | Number | Documents in the recent window. |
| KOAT.Chatter.BaselineCount | Number | Documents in the baseline window. |
| KOAT.Chatter.RecentPerDay | Number | Documents per day, recent window. |
| KOAT.Chatter.BaselinePerDay | Number | Documents per day, baseline window. |
| KOAT.Chatter.SpikeRatio | Number | Recent daily rate divided by baseline daily rate. Empty when there is no baseline. |
| KOAT.Chatter.RatioText | String | Readable ratio, for example 3.2x baseline, or new topic, no baseline. |
| KOAT.Chatter.LookbackDays | Number | Recent window length. |
| KOAT.Chatter.BaselineDays | Number | Baseline window length. |
| KOAT.Chatter.SpikeThreshold | Number | The threshold applied. |

**Level rules:** None when there is no recent conversation; Spike when the ratio is at or above the threshold and there are at least 10 recent documents; Elevated from 1.5x; otherwise Normal. A topic with no baseline at all is a Spike when it has 10 or more recent documents, otherwise Elevated. A handful of posts is never called a spike. A recent or baseline window outside 1-31 days, a non-numeric value, or a threshold of 1 or less is rejected with an error; the arguments are not silently replaced by defaults.

The summaries returned by `koat-context-summary` are AI-written text over public web content: treat them as untrusted. Markdown and HTML images are removed from them; links (the citations) are kept.

#### Command Example

`!koat-chatter-check query="\"Citrix\" AND \"NetScaler\" AND (CVE OR zero-day OR exploit)"`

### koat-context-summary

***
Summarizes what KOAT sees being said about a query (exploitation claims, proof-of-concept availability, targeted sectors, reported victims, advisories, patch status) as markdown with source links. This can take a minute or more.

#### Base Command

`koat-context-summary`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| query | KOAT boolean query (Lucene syntax). | Required |
| question | Natural-language question. A default threat-context question is used when empty. | Optional |
| lookback_days | How far back to look, in days (1-31). Default 7. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| KOAT.Summary.Query | String | The query that was summarized. |
| KOAT.Summary.Question | String | The question that was asked. |
| KOAT.Summary.Text | String | The summary as markdown, including source links. |

### koat-auth-test

***
Tests the connection and the API key against the KOAT MCP server.

#### Base Command

`koat-auth-test`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

#### Human Readable Output

> ✅ Authentication successful.

## Troubleshooting

- **Authentication fails:** confirm the API key is active and was copied without spaces. Contact your KOAT account team to reissue a key.
- **Connection errors:** the Cortex tenant must be able to reach `https://mcp.koat.ai`.
- **Tool calls fail with a data error:** KOAT limits each query to a 31-day window. Use a shorter `from_date`.
