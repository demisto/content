# ORCAPOT Threat Intel

Ingest ORCAPOT trap-derived threat intelligence and enrich IPs. ORCAPOT runs
deception traps that catch automated AI agents, scanners and attackers; this
integration turns what the traps see into XSOAR indicators and enrichment.

## What it does

- **Fetches indicators** from the public AI-bot feed and, with an API token, your
  organisation's IOC feed (all / clone / embedded / marketplace pots).
- **Enriches IPs** (`ip` command) with AI-bot / Tor / VPN / datacenter
  classification, ASN, country, a verdict and score — and, with a token, the
  traps the IP hit in your tenant, actor linkage and MITRE ATT&CK techniques.

## Configure ORCAPOT Threat Intel on Cortex XSOAR

1. Navigate to **Settings** > **Integrations** > **Servers & Services**.
2. Search for **ORCAPOT Threat Intel**.
3. Click **Add instance**.

   | Parameter | Description | Required |
   | --- | --- | --- |
   | Server URL | `https://orcapot.com` | True |
   | API Token | Optional. Unlocks the organisation IOC feed and per-tenant enrichment. | False |
   | Fetch indicators | Turn the feed on. | False |
   | Feeds to fetch | AI-bot feed (public) and/or organisation feeds (token required). | False |
   | Look-back hours | Window for the organisation feeds (1–48). | False |
   | Only AI-bot-marked | Organisation feeds return only AI-bot-marked IPs. | False |
   | Indicator Reputation | Reputation applied to ingested indicators. | False |
   | Source Reliability | Reliability of the source. | True |
   | Traffic Light Protocol Color | TLP applied to indicators. | False |

4. Click **Test** to validate the URL and token. The test always checks the
   public AI-bot feed; if a token is set it also checks the organisation feed.

## Commands

### ip

Enrich one or more IP addresses.

| Argument | Description | Required |
| --- | --- | --- |
| ip | IP address(es), CSV. | Required |

**Context outputs:** `IP.Address`, `IP.ASN`, `IP.Geo.Country`, `DBotScore.*`,
`ORCAPOT.IP.*` (`in_aibot_feed`, `ai_bot`, `classification`, `asn`, `as_org`,
`country`, `verdict`, `score`, and with a token `hit_your_pots`, `pot_hits`,
`techniques`).

DBotScore: verdict `malicious` → 3 (Bad), `suspicious` → 2, `clean` → 1 (Good),
`unknown` → 0.

```
!ip ip=203.0.113.10
```

### orcapot-get-indicators

Preview indicators without creating them (debugging).

| Argument | Description | Required |
| --- | --- | --- |
| limit | Max indicators to return (default 50). | Optional |

## Notes

- The public AI-bot feed is rolling 30 days, global (not per-tenant), and cached
  ~5 minutes; the default fetch interval is 4 hours.
- `ip` enrichment uses the public endpoint by default and the per-tenant endpoint
  when a token is configured. The IP-enrichment endpoint is rolling out: until it
  is live, feed ingestion and the connection **Test** work as normal (both run off
  the live AI-bot feed), and `ip` returns a no-data result.
