# ORCAPOT

ORCAPOT runs deception traps that catch automated AI agents, scanners and
attackers in the act. This content pack brings that trap-derived intelligence
into Cortex XSOAR:

- **AI-bot feed (free, no token)** — a rolling 30-day, platform-wide list of IPs
  that behaved as automated AI agents in our traps.
- **Organisation IOC feed (API token)** — the IPs that hit *your* traps, by pot
  type, with a configurable look-back window.
- **IP enrichment** — AI-bot / Tor / VPN / datacenter classification, ASN,
  country, verdict and score; with a token, the traps an IP hit in your tenant,
  actor linkage and MITRE ATT&CK techniques.
- **STIX / TAXII 2.1** — ORCAPOT also exposes a TAXII 2.1 server; you can add it
  with the built-in **TAXII 2 Feed** integration pointed at `https://orcapot.com/taxii2/`
  (Bearer token), in addition to this pack.

## What's included

- **ORCAPOT Threat Intel** integration — feed ingestion + the `ip` enrichment command.

## Get an API token

The public AI-bot feed and public IP enrichment need no token. For your
organisation feed and per-tenant enrichment, use the API token from your ORCAPOT
panel. Learn more at [orcapot.com](https://orcapot.com).
