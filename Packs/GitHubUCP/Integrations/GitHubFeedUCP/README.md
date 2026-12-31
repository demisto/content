Fetches indicators from files in a GitHub repository.
This integration was integrated and tested with version 1.0.0 of GitHub Feed.

## Configure GitHub Feed in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Fetch indicators | Whether to fetch indicators automatically. | False |
| Base URL | The URL to the GitHub API. | True |
| API Token | The GitHub token used to authenticate. | False |
| Incremental Feed | When enabled \(default\), only new/modified files since the last fetch are reported \(legacy behavior\). Disable to fetch the full current set on every cycle so the "When removed from the feed" \(suddenDeath\) expiration policy can expire indicators removed from the source. | False |
| Trust any certificate (not secure) | Whether to skip TLS certificate verification when connecting to GitHub. Not recommended for production. | False |
| Repository owner | The username or organization that owns the repository. | True |
| Repository name | The name of the repository. | True |
| Feed type | Predefined list of indicator types:<br/>- YARA: Parses YARA rules from the feed. The "Yara" pack is required for this type.<br/>- STIX: Parses STIX data from the feed.<br/>- IOCs: Parses Indicators of Compromise \(IOCs\) using regex patterns.<br/> | True |
| Branch name | The name of the main branch to which to compare. | True |
| Files extensions to fetch | The extension of the file names to target. | True |
| Source Reliability | Reliability of the source providing the intelligence data. | True |
| Traffic Light Protocol Color | The Traffic Light Protocol \(TLP\) designation to apply to indicators fetched from the feed. | False |
| First fetch time | First commit date of first published indicators to bring. e.g., "1 min ago","2 weeks ago","3 months ago". | False |
| Feed Fetch Interval | How often to fetch indicators. | False |
| Bypass exclusion list | When selected, the exclusion list is ignored for indicators from this feed. This means that if an indicator from this feed is on the exclusion list, the indicator might still be added to the system. | False |
| Use system proxy settings | Whether to route requests through the proxy configured for the system. | False |
| Feed Expiration Policy | Controls when indicators expire. Choose "suddenDeath" together with disabling the \*Incremental Feed\* option to expire indicators that were removed from the source repository. | False |
| Feed Expiration Interval | Only used when \*Feed Expiration Policy\* is set to "interval". Ignored for the "suddenDeath", "never" and "indicatorType" policies. | False |
| Tags | Supports CSV values. | False |
| Enrichment Excluded | Select this option to exclude the fetched indicators from the enrichment process. | False |
| Indicator Reputation | Indicators from this integration instance will be marked with this reputation | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### github-get-indicators

***
Retrieves indicators from the feed within a specified date range and up to a maximum limit.

#### Base Command

`github-get-indicators`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| since | The start date from which to fetch indicators. Accepts date strings like "7 days ago", "2 weeks ago", etc. Default is 7 days. | Optional |
| until | The end date until which to fetch indicators. Accepts date strings like "now", "2023-05-19", etc. | Optional |
| limit | The maximum number of results to return. Default is 50. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!github-get-indicators since="7 days ago" limit=50```

## Troubleshooting

- HTTP 404 Error: `No common ancestor between {commit} and {branch}`
  - Typically occurs when a "force push" or a "commit squash" overwrites previously pushed commits on the configured branch.
  - **Resolution**: To resolve this issue, reset indicator fetching of the affected integration instance.
  - **Prevention**: To avoid this error, refrain from force pushing or squashing commits on the branch configured in the integration instance.
