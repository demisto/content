## Kaspersky Threat Intelligence Portal (TIP)

Unified integration for the Kaspersky Threat Intelligence Portal. A single
instance and API token drives both:

* **Threat Lookup** — enrichment/reputation for file hashes (MD5/SHA1/SHA256),
  IP addresses, domains and URLs.
* **Digital Footprint Intelligence (DFI)** — fetches DFI threat notifications
  into Cortex XSOAR as incidents.

### Requirements

* A Kaspersky Threat Intelligence Portal account with an API token. The account
  must have accepted the portal's Terms and Conditions. An account that has not
  accepted the agreement will fail the connectivity test with HTTP 451.

### Configuration

| Parameter | Description |
| --- | --- |
| Server URL | Defaults to `https://tip.kaspersky.com`. |
| API Token | The TIP API bearer token. |
| Request Timeout (seconds) | Default `60`. |
| Source Reliability | Reliability of the intelligence source (DBotScore). |
| First fetch (days) | How far back to pull DFI notifications on first run / after a reset. Default `7`. |
| Maximum incidents per fetch | Default `200`. |
| Fetch incidents | Enable DFI threat-notification fetching. |

### Fetch incidents (DFI)

When enabled, the integration pulls DFI threat notifications into XSOAR as
incidents. Each incident is tagged with its **Category**, **Risk** and
**Threat ID** as XSOAR labels and its raw JSON is stored in the incident
details, so nothing is silently dropped — analysts filter and triage in the UI.

To re-fetch already-imported notifications from scratch, use the native
**"Re-fetch incidents from this instance"** link at the bottom of the
integration instance page in XSOAR — there is no separate reset command.

The DFI `get_list` endpoint only supports `date_start`/`date_end` bounding, so
the integration fetches all notifications and filters them to the fetch window
client-side as a safety net.

### Commands

* `file`, `ip`, `domain`, `url` — reputation (with DBotScore from the
  Kaspersky "Zone" verdict).
* `kaspersky-tip-file`, `kaspersky-tip-ip`, `kaspersky-tip-domain`, `kaspersky-tip-url`
  — verbose deep-dive returning the full Threat Lookup response.
* `kaspersky-dfi-get-threats` — manual fetch of DFI threat notifications
  (optionally date-bounded).