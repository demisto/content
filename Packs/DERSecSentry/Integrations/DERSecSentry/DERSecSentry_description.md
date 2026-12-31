## DERSec Sentry

Reads detections, sites, devices and CVE findings from the DERSec Sentry API with your organization's own credential. All commands are read-only.

### API base URL

- DERSec Sentry cloud: `https://rulesapi.dersec.io/v1`.
- Standalone DERSec Sentry: the Sentry's own API address, for example `https://sentry.example.com/api`. Also set **Sentry deployment IDs**, because a standalone Sentry does not report which deployments a credential reaches.

### Credential

**Access token**: an administrator of your organization creates a token on the **Access Tokens** page of the DERSec Sentry and gives it to you once. Give the token the `alerts:read` scope to fetch detections and run the alert and finding commands, and `assets:read` for the site, device and CVE commands. Limit it to the Sentry deployments this instance should read.

**OAuth 2.0 client credentials**: enter the client ID and client secret, and the token endpoint your DERSec contact gives you. The instance exchanges them for a short-lived access token at the start of each run and keeps that token in memory only.

### Fetching

- **Fetch incidents** (Cortex XSIAM and Cortex XSOAR): each detection at or above **Minimum severity of incidents to fetch** becomes an issue (an incident in Cortex XSOAR) of the **DERSec Sentry Alert** type, with the pack's fields, layout and **DERSec Sentry - Triage** playbook. If the DERSec Sentry also creates issues itself through its Cortex XSIAM connector, use one of the two, not both, or each detection raises two issues.
- **Fetch events** (Cortex XSIAM only, optional): detections are also stored as OCSF Detection Findings in the `dersec_sentry_raw` dataset for XQL search. Fill the dataset with either this integration or the Sentry's HTTP Log Collector connector, not both, or each detection is stored twice. The two fetches keep separate positions, so you can enable both.

The integration reads the Sentry's findings feed, which delivers every stored detection once, in order, and keeps its position for each Sentry deployment. Each request counts against the credential's per-minute rate limit. When the API answers that the limit is reached, the integration waits for the time the API asks before it reads again.
