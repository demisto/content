Kaspersky Threat Intelligence Portal (TIP) integration. Provides Threat Lookup enrichment (file hashes, IPs, domains and URLs) and Digital Footprint Intelligence (DFI) threat-notification incident fetching through a single instance and API token.

## Configure Kaspersky Threat Intelligence Portal in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL |  | True |
| API Token |  | True |
| Request Timeout (seconds) |  | False |
| Source Reliability | Reliability of the source providing the intelligence data. | False |
| First fetch (days) | How many days backwards to fetch DFI threat notifications on the first run \(or after a fetch reset\). Set this to the desired look-back window before enabling "Fetch incidents". | False |
| Maximum incidents per fetch | The maximum number of alerts to fetch per fetch run. The value must be greater than 0 and will be ignored if "Fetch incidents" is disabled. | False |
| Fetch incidents |  | False |
| Incident type |  | False |
| Trust any certificate (not secure) |  | False |
| Use system proxy settings |  | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### file

***
Checks the file reputation of the given hash using the Kaspersky Threat Lookup API.

#### Base Command

`file`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| file | A comma-separated list of file hashes (MD5, SHA1 or SHA256) to look up. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| File.MD5 | String | The MD5 hash of the file. |
| File.SHA1 | String | The SHA1 hash of the file. |
| File.SHA256 | String | The SHA256 hash of the file. |
| File.Size | Number | The size of the file in bytes. |
| File.Malicious.Vendor | String | The vendor that reported the file as malicious. |
| File.Malicious.Description | String | A description explaining why the file was determined to be malicious. |
| DBotScore.Indicator | String | The indicator that was tested. |
| DBotScore.Type | String | The indicator type. |
| DBotScore.Vendor | String | The vendor used to calculate the score. |
| DBotScore.Score | Number | The actual score. |
| DBotScore.Reliability | String | Reliability of the source providing the intelligence data. |
| KasperskyTIP.File.Zone | string | Kaspersky verdict zone for the file. |
| KasperskyTIP.File.Verdict | string | Human-readable verdict. |
| KasperskyTIP.File.SHA256 | string | SHA-256 hash of the file. |
| KasperskyTIP.File.MD5 | string | MD5 hash of the file. |
| KasperskyTIP.File.SHA1 | string | SHA-1 hash of the file. |
| KasperskyTIP.File.Size | number | File size in bytes. |
| KasperskyTIP.File.Type | string | File type. |
| KasperskyTIP.File.Packer | string | Packer used, if any. |
| KasperskyTIP.File.Signer | string | Code signer, if any. |
| KasperskyTIP.File.DetectionName | string | Primary detection name. |
| KasperskyTIP.File.FirstSeen | string | First seen timestamp. |
| KasperskyTIP.File.LastSeen | string | Last seen timestamp. |
| KasperskyTIP.File.Detections | Unknown | List of detection records. |
| KasperskyTIP.File.ExploitedVulnerabilities | Unknown | Exploited vulnerabilities associated with the file. |
| KasperskyTIP.File.DataFeeds | Unknown | Data feed information. |

### ip

***
Checks the reputation of an IP address using the Kaspersky Threat Lookup API.

#### Base Command

`ip`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| ip | A comma-separated list of IP addresses to look up. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IP.Address | String | The IP address. |
| IP.Geo.Country | String | The country in which the IP address is located. |
| IP.Malicious.Vendor | String | The vendor that reported the IP address as malicious. |
| IP.Malicious.Description | String | A description explaining why the IP address was reported as malicious. |
| DBotScore.Indicator | String | The indicator that was tested. |
| DBotScore.Type | String | The indicator type. |
| DBotScore.Vendor | String | The vendor used to calculate the score. |
| DBotScore.Score | Number | The actual score. |
| DBotScore.Reliability | String | Reliability of the source providing the intelligence data. |
| KasperskyTIP.IP.Zone | string | Kaspersky verdict zone for the IP. |
| KasperskyTIP.IP.Verdict | string | Human-readable verdict. |
| KasperskyTIP.IP.ThreatScore | number | Numeric threat score. |
| KasperskyTIP.IP.CountryCode | string | Country code. |
| KasperskyTIP.IP.FirstSeen | string | First seen timestamp. |
| KasperskyTIP.IP.DnsResolutions | Unknown | DNS resolution records. |
| KasperskyTIP.IP.WhoIs | Unknown | WHOIS information. |
| KasperskyTIP.IP.HostedUrls | Unknown | URLs hosted on this IP. |
| KasperskyTIP.IP.SpamInfo | Unknown | Spam information. |
| KasperskyTIP.IP.PhishingInfo | Unknown | Phishing information. |
| KasperskyTIP.IP.DataFeeds | Unknown | Data feed information. |

### domain

***
Checks the reputation of a domain using the Kaspersky Threat Lookup API.

#### Base Command

`domain`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| domain | A comma-separated list of domain names to look up. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Domain.Name | String | The domain name. |
| Domain.Malicious.Vendor | String | The vendor that reported the domain as malicious. |
| Domain.Malicious.Description | String | A description explaining why the domain was reported as malicious. |
| DBotScore.Indicator | String | The indicator that was tested. |
| DBotScore.Type | String | The indicator type. |
| DBotScore.Vendor | String | The vendor used to calculate the score. |
| DBotScore.Score | Number | The actual score. |
| DBotScore.Reliability | String | Reliability of the source providing the intelligence data. |
| KasperskyTIP.Domain.Zone | string | Kaspersky verdict zone for the domain. |
| KasperskyTIP.Domain.Verdict | string | Human-readable verdict. |
| KasperskyTIP.Domain.IPv4Count | number | Number of IPv4 addresses. |
| KasperskyTIP.Domain.FilesCount | number | Number of associated files. |
| KasperskyTIP.Domain.UrlsCount | number | Number of associated URLs. |
| KasperskyTIP.Domain.WhoIs | Unknown | WHOIS information. |
| KasperskyTIP.Domain.DnsResolutions | Unknown | DNS resolution records. |
| KasperskyTIP.Domain.Subdomains | Unknown | Subdomains. |
| KasperskyTIP.Domain.DataFeeds | Unknown | Data feed information. |

### url

***
Checks the reputation of a URL using the Kaspersky Threat Lookup API.

#### Base Command

`url`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| url | A comma-separated list of URLs to look up. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| URL.Data | String | The URL. |
| URL.Malicious.Vendor | String | The vendor that reported the URL as malicious. |
| URL.Malicious.Description | String | A description explaining why the URL was reported as malicious. |
| DBotScore.Indicator | String | The indicator that was tested. |
| DBotScore.Type | String | The indicator type. |
| DBotScore.Vendor | String | The vendor used to calculate the score. |
| DBotScore.Score | Number | The actual score. |
| DBotScore.Reliability | String | Reliability of the source providing the intelligence data. |
| KasperskyTIP.URL.Zone | string | Kaspersky verdict zone for the URL. |
| KasperskyTIP.URL.Verdict | string | Human-readable verdict. |
| KasperskyTIP.URL.Host | string | URL host. |
| KasperskyTIP.URL.WhoIs | Unknown | WHOIS information for the domain. |
| KasperskyTIP.URL.Referrals | Unknown | Referral information. |
| KasperskyTIP.URL.PhishingInfo | Unknown | Phishing information. |
| KasperskyTIP.URL.SpamInfo | Unknown | Spam information. |
| KasperskyTIP.URL.DataFeeds | Unknown | Data feed information. |

### kaspersky-tip-file

***
Returns the full Kaspersky Threat Lookup response for a file hash (verbose deep-dive).

#### Base Command

`kaspersky-tip-file`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| file | The file hash to look up. | Required |
| count | Maximum number of results to return. Default is 10. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| KasperskyTIP.Lookup | Unknown | Full Kaspersky Threat Lookup response. |

### kaspersky-tip-ip

***
Returns the full Kaspersky Threat Lookup response for an IP address (verbose deep-dive).

#### Base Command

`kaspersky-tip-ip`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| ip | The IP address to look up. | Required |
| count | Maximum number of results to return. Default is 10. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| KasperskyTIP.Lookup | Unknown | Full Kaspersky Threat Lookup response. |

### kaspersky-tip-domain

***
Returns the full Kaspersky Threat Lookup response for a domain (verbose deep-dive).

#### Base Command

`kaspersky-tip-domain`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| domain | The domain to look up. | Required |
| count | Maximum number of results to return. Default is 10. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| KasperskyTIP.Lookup | Unknown | Full Kaspersky Threat Lookup response. |

### kaspersky-tip-url

***
Returns the full Kaspersky Threat Lookup response for a URL (verbose deep-dive).

#### Base Command

`kaspersky-tip-url`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| url | The URL to look up. | Required |
| count | Maximum number of results to return. Default is 10. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| KasperskyTIP.Lookup | Unknown | Full Kaspersky Threat Lookup response. |

### kaspersky-dfi-get-threats

***
Fetches Digital Footprint Intelligence (DFI) threat notifications, optionally bounded by date.

#### Base Command

`kaspersky-dfi-get-threats`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| date_from | Start date to fetch threats from (e.g. 2026-11-20T00:00:00). If empty, defaults to the First fetch (days) window. | Optional |
| date_to | End date to fetch threats up to (e.g. 2026-11-28T23:59:59). If empty, defaults to now. | Optional |
| limit | Maximum number of threats to return. Default is 50. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| KasperskyTIP.DFI.Threat.ThreatID | string | The ID of the DFI threat notification. |
| KasperskyTIP.DFI.Threat.Name | string | Threat name. |
| KasperskyTIP.DFI.Threat.Risk | string | Risk level \(Critical/High/Medium/Low/Info/NA\). |
| KasperskyTIP.DFI.Threat.Category | string | Threat category. |
| KasperskyTIP.DFI.Threat.Date | string | Threat notification date. |
| KasperskyTIP.DFI.Threat.State | string | Threat state. |
