# Kaspersky Threat Intelligence Portal (TIP)

Unified integration for the [Kaspersky Threat Intelligence Portal](https://tip.kaspersky.com). A single instance and API token provide:

* **Threat Lookup** enrichment (file hashes, IPs, domains, URLs).
* **Digital Footprint Intelligence (DFI)** threat-notification incident fetching.

| Parameter | Description |
| --- | --- |
| Server URL | `https://tip.kaspersky.com` |
| API Token | TIP API bearer token |
| Source Reliability | DBotScore reliability |
| First fetch (days) | DFI look-back window (default 7) |
| Maximum incidents per fetch | default 200 |
| Fetch incidents | Enable DFI fetching |


## Commands

| Command | Description |
| --- | --- |
| `file` | File hash reputation. |
| `ip` | IP reputation. |
| `domain` | Domain reputation. |
| `url` | URL reputation. |
| `kaspersky-tip-file` | Verbose file lookup (full API response). |
| `kaspersky-tip-ip` | Verbose IP lookup. |
| `kaspersky-tip-domain` | Verbose domain lookup. |
| `kaspersky-tip-url` | Verbose URL lookup. |
| `kaspersky-dfi-get-threats` | Manually fetch DFI threat notifications. |


## What does this pack do?

Enrich indicators against Kaspersky's Threat Lookup data and automatically
ingest Kaspersky Digital Footprint Intelligence (DFI) threat notifications
into Cortex XSOAR incidents for triage — a single integration covering both the
indicator-enrichment and threat-notification use cases.
