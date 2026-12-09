# Kaspersky Threat Intelligence Portal (TIP)

Unified integration for the [Kaspersky Threat Intelligence Portal](https://tip.kaspersky.com). A single instance and API token cover both indicator enrichment and threat-notification fetching.

## What does this pack do?

- Enriches file hashes (MD5, SHA1, SHA256), IP addresses, domains and URLs with Kaspersky Threat Lookup data, and sets a DBot score from the Kaspersky zone (Red, Yellow, Grey, Green).
- Returns the full Threat Lookup response for deep-dive investigations (`kaspersky-tip-file`, `kaspersky-tip-ip`, `kaspersky-tip-domain`, `kaspersky-tip-url`).
- Fetches Kaspersky Digital Footprint Intelligence (DFI) threat notifications as Cortex XSOAR incidents, labeled with their category, risk and threat ID.
- Lists DFI threat notifications on demand with `kaspersky-dfi-get-threats`.

For configuration and command details, see the integration README.
