GreyNoise is a cybersecurity platform that collects and analyzes Internet-wide scan and attack traffic. With this integration, users can contextualize existing alerts, filter false-positives, identify compromised devices, and track emerging threats. This Integration provides a feed of IPv4 Internet Scanners from GreyNoise.
This integration was integrated and tested with version 3.2.1 of GreyNoise SDK.

## Configure GreyNoise Indicator Feed in Cortex

| **Parameter** | **Description**                                                                                                                                                                                        | **Required** |
| --- |--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------| --- |
| Fetch indicators |                                                                                                                                                                                                        | False |
| Username |                                                                                                                                                                                                        | False |
| Password |                                                                                                                                                                                                        | False |
| Indicator Reputation | Leave this selection blank.  Not used for this integration.                                                                                                                                            | False |
| Source Reliability | Reliability of the source providing the intelligence data                                                                                                                                              | True |
| GreyNoise Feed Type | Select which GreyNoise Feed to ingest                                                                                                                                                                  | True |
| Custom GNQL Query | Optional. A GreyNoise Query Language (GNQL) query to use instead of the pre-built query selected in GreyNoise Feed Type. When a query is entered, it is used exactly as entered and both the GreyNoise Feed Type and Query Scope selections are ignored. Leave empty to use the GreyNoise Feed Type. | False |
| Query Scope | Select which GreyNoise datasets the query covers. More than one can be selected. "greynoise" is the default and leaves the query unchanged. "community" and "personal" add the matching workspace labels to the query, so only indicators from the selected datasets are returned. Ignored when a Custom GNQL Query is entered. | False |
| Tags | Supports CSV values.                                                                                                                                                                                   | False |
| Traffic Light Protocol Color | The Traffic Light Protocol (TLP) designation to apply to indicators fetched from the feed                                                                                                            | False |
| feedExpirationPolicy |                                                                                                                                                                                                        | False |
| feedExpirationInterval |                                                                                                                                                                                                        | False |
| Feed Fetch Interval |                                                                                                                                                                                                        | False |
| Bypass exclusion list | When selected, the exclusion list is ignored for indicators from this feed. This means that if an indicator from this feed is on the exclusion list, the indicator might still be added to the system. | False |
| Use system proxy settings |                                                                                                                                                                                                        | False |
| Trust any certificate (not secure) |                                                                                                                                                                                                        | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### greynoise-get-indicators

***
Gets the feed indicators. The output is limited to the first 25 indicators returned by the feed.

#### Base Command

`greynoise-get-indicators`

#### Input

There are no input arguments for this command.

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| GreyNoiseFeed.Indicators.Value | String | The value of the indicator. |
| GreyNoiseFeed.Indicators.Type | String | The type of the indicator. |
| GreyNoiseFeed.Indicators.Tags | String | The GreyNoise tags associated with the indicator. |

## Troubleshooting

- **Test:** The test button checks the API key, then requests one row of the feed file for the configured query, custom query and scope included. It passes when GreyNoise returns the file, or when GreyNoise accepted the query and is still building the file. It fails on an API error, such as a custom query that GreyNoise rejects.
- **First run for a query:** GreyNoise builds the feed file the first time a query is requested, which can take several minutes. If the file is still being built after about 4 minutes, the fetch reports an error and imports no indicators. The next scheduled fetch requests the file again.
