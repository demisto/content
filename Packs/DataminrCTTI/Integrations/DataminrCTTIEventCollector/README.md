Collect Dataminr Client Tailored Threat Intelligence (CTTI) alerts into the dataminr_ctti_raw dataset. This integration does not create issues; issue creation is handled by the correlation rules you create (see the pack README).
This integration was integrated and tested with v1 of the Dataminr CTTI Public API (`/public/v1`), verified against a live tenant on 2026-10-21.

## Configure Dataminr CTTI Event Collector in Cortex


| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The CTTI API URL for your tenant, ending in /api (for example https://demo.ctti.us.dataminr.com/api). | True |
| API Key | The CTTI API key, created in CTTI under Server Configuration -> API Keys. | True |
| Use system proxy settings | Indicates whether to use the system proxy settings to connect to the API. | False |
| Trust any certificate (not secure) | Indicates whether to allow connections without verifying SSL certificate's validity. | False |
| Saved Searches | The comma-separated saved search names or UUIDs to fetch alerts for (up to 50). Leave empty to stream all stream-enabled saved searches; the first-fetch backfill covers all of the key's saved searches. | False |
| Entity Types | The cyber entity types to keep on fetched alerts. Default ipAddress,url,vulnerability,malware,threatActor,asOrg,hashValue. | False |
| Include Event Context | Whether to store the live brief, intel agents and predictive intelligence text in the dataset. Default false. | False |
| First Fetch Time | The time range to fetch alerts from on the first fetch, for example "1 day" or "12 hours". Default 1 day. | False |
| Max Fetch | The maximum number of alerts to fetch per source (backfill and stream) in each fetch cycle. Default 1000. | False |
| Include Alert Updates | Whether to fetch alert updates as well as new alerts. Default true. | False |
| Create TIM Indicators | Whether to create TIM indicators from the cyber entities on fetched alerts. Default true. | False |
| Indicator Reputation | The reputation given to indicators. CVEs with a CVSS score are scored from the CVSS score instead (4.0 and above Bad, above 0 Suspicious). Default Suspicious. | False |
| Source Reliability | The reliability of the source providing the intelligence data. Default A - Completely reliable. | False |
| Traffic Light Protocol Color | The Traffic Light Protocol (TLP) designation to apply to TIM indicators. Default AMBER. | False |
| Tags | The comma-separated tags to add to indicators. Default Dataminr CTTI. | False |
| Fetch Events | Whether to collect alerts into the dataset. | False |
| Events Fetch Interval | The interval, in minutes, at which to poll CTTI for new alerts. Default 5. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### dataminrctti-get-events

***
Retrieve Dataminr CTTI alerts for manual inspection, optionally pushing them to the dataset. Each call runs one fetch cycle and returns a cursor; pass it to the next call to continue with the next backfill page or saved search. The first call also starts the live stream, so later calls include new alerts. "since" applies to the first call only. Use this command for development and debugging only, as it may produce duplicate events, exceed API rate limits, or disrupt the fetch mechanism.

#### Base Command

`dataminrctti-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| should_push_events | Whether to send the retrieved events to XSIAM. If false, they are only displayed. Default is false. Possible values are: true, false. | Optional | 
| limit | The maximum number of alerts to read per source (backfill and stream) in this call, so a call can return up to twice this many events. Default is 50. | Optional | 
| since | The start time for this call only, overriding the instance's "First fetch time", for example "2 hours" or "2026-09-20T00:00:00Z". Leave empty to use the configured value. | Optional | 
| end_time | The end of the time range, for example "1 hour" or "2026-09-20T00:00:00Z". Events whose alert time is after it are left out. Leave empty to return events up to now. | Optional | 
| cursor | The cursor returned by the previous call, to get the next page. Leave empty to start from the beginning. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.Event.alert_id | String | The alert ID. |
| DataminrCTTI.Event.alert_timestamp | String | The alert time, as CTTI returns it. |
| DataminrCTTI.Event.headline | String | The alert headline. |
| DataminrCTTI.Event.severity_name | String | The severity name (Low, Medium, High or Critical). |
| DataminrCTTI.Event.source_log_type | String | The event type, dataminr_ctti_alert for a new alert or dataminr_ctti_alert_updated for an update. |
| DataminrCTTI.Event.alert_url | String | The link to the alert in Dataminr CTTI. |
| DataminrCTTI.EventsCursor.cursor | String | The cursor to pass to the next call. |
| DataminrCTTI.EventsCursor.backfill_done | Boolean | Whether the backfill is complete. Later pages hold new alerts only. |

#### Command Example

`!dataminrctti-get-events should_push_events=false limit=2`

#### Human Readable Output

>### Events
>|Alert ID|Alert Name|Alert Time|Severity|Event Type|
>|---|---|---|---|---|
>| [5354666098432117837880-1792603883586-1](https://demo.ctti.us.dataminr.com/alert/5354666098432117837880-1792603883586-1) | SafePay ransomware group compromises at least 600 critical inf... |
>| [02045554918447776398-1792597792000-1](https://demo.ctti.us.dataminr.com/alert/02045554918447776398-1792597792000-1) | Websites of City of Lahti, Lahti Regional Transport, Lahti Lyceum,... |

### dataminrctti-saved-searches-get

***
List the CTTI saved searches visible to this API key, so real names/UUIDs can be copied into "Saved searches" instead of retyped.

#### Base Command

`dataminrctti-saved-searches-get`

#### Input

There are no input arguments for this command.

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.SavedSearches.id | String | The saved search UUID. | 
| DataminrCTTI.SavedSearches.name | String | The saved search display name. |

#### Command Example

`!dataminrctti-saved-searches-get`

#### Context Example

```json
{
    "DataminrCTTI.SavedSearches(val.id && val.id == obj.id)": [
        {
            "id": "c639bd82-b01c-4d6b-aaaf-07cb2aaae8a0",
            "userId": "39",
            "type": "saved",
            "name": "Attack Technique: Exploit Public-Facing Application",
            "description": "Cyberattacks from Threat actors through Exploit Public-Facing Application technique",
            "query": [
                {
                    "id": "17823df5-fe78-43b1-87d1-914122e9473d",
                    "label": "Topic",
                    "values": "...",
                    "operator": "equals"
                }
            ],
            "tableConfig": null,
            "isStarred": false,
            "createdAt": "2026-08-21T13:05:06.237Z",
            "updatedAt": "2026-08-21T13:05:06.237Z",
            "tokens": null,
            "isShared": false,
            "contactPoints": [
                {
                    "integrationId": "61e139c7-7d5d-48d8-8e4b-bac91a696316",
                    "value": "39"
                }
            ]
        }
    ]
}
```

#### Human Readable Output

>### Saved Searches
>|Saved Search ID|Saved Search Name|
>|---|---|
>| c639bd82-b01c-4d6b-aaaf-07cb2aaae8a0 | Attack Technique: Exploit Public-Facing Application |
>| a2109498-effc-49c7-b367-e002a79503bd | Attack Technique: Exfiltration Over Web Service |
>| 7bc32711-4dfa-46da-afda-e939bb97a833 | Iran-Affiliated Threat Actors |

### dataminrctti-alerts-get

***
Search CTTI alerts with one POST /alerts/search call. Does not ingest anything.

#### Base Command

`dataminrctti-alerts-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| since | The start of the window, for example "24 hours" or an ISO timestamp. Default is 24 hours. | Optional | 
| until | The optional end of the window. | Optional | 
| saved_search | The optional saved search name or UUID to restrict the search to. | Optional | 
| alert_id | The optional alert ID to look up. Finds the alert at any age; since and until are ignored, and it cannot be combined with saved_search. | Optional | 
| limit | The maximum number of alerts to return (1-1000). Default is 50. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.Alerts.alertId | String | The alert ID. | 
| DataminrCTTI.Alerts.alertTimestamp | Date | The alert time (e.g., 2020-01-01T00:11:22Z). | 
| DataminrCTTI.Alerts.eventId | String | The event ID. | 
| DataminrCTTI.Alerts.coreAlert.headline | String | The alert headline. |

#### Command Example

`!dataminrctti-alerts-get since="7 days" limit=2`

#### Context Example

```json
{
    "DataminrCTTI.Alerts(val.alertId && val.alertId == obj.alertId)": [
        {
            "alertId": "1129746130-1792612222000-3",
            "alertTimestamp": "2026-10-21T19:50:41.977Z",
            "eventId": "1129746130-1792612222000-3",
            "schemaVersion": "1.0",
            "coreAlert": {
                "headline": "Millions of websites at risk due to critical PHP vulnerabilities CVE-2026-109618 and CVE-2026-109619 with a risk score of 9.2/10: Blog via Blogger.",
                "source": {
                    "name": "Blogger",
                    "href": "https://r.dataminr.com/3uFBN1FGE67Ctwxcxd3Wul",
                    "channels": "...",
                    "expandedHref": "https://cafemedyam.blogspot.com/2026/10/php2shell-kritik-php-guvenlik-acigi-cve-2026-109618-109619.html"
                },
                "severity": {
                    "level": 1,
                    "label": "Low"
                },
                "parentAlertId": "1129746130-1792612222000-3",
                "subHeadline": {
                    "title": null,
                    "content": "..."
                }
            },
            "cyberEntities": {
                "vulnerability": [
                    "..."
                ],
                "malware": [],
                "threatActor": [],
                "url": [],
                "ipAddress": [],
                "hashValue": [],
                "asOrg": []
            },
            "classification": {
                "topics": [
                    "..."
                ]
            },
            "realTimeIntelligence": {
                "tacticalPredictiveIntelligence": {
                    "report": "...",
                    "summary": "...",
                    "version": "current",
                    "timestamp": "2026-10-21T19:50:46.557Z"
                },
                "agenticContext": [
                    "..."
                ],
                "entityIds": [
                    "..."
                ],
                "updatedAt": "2026-10-21T19:50:55.214Z"
            },
            "links": {
                "realTimeIntelligence": "/public/v1/real-time-intelligence/1129746130-1792612222000-3"
            },
            "appLinks": {
                "detail": "https://demo.ctti.us.dataminr.com/alert/1129746130-1792612222000-3"
            }
        }
    ]
}
```

#### Human Readable Output

>### Alerts
>|Alert ID|Alert Name|Alert Time|Severity|
>|---|---|---|---|
>| [1129746130-1792612222000-3](https://demo.ctti.us.dataminr.com/alert/1129746130-1792612222000-3) | Millions of websites at risk due to critical PHP vulnerabilities CVE-2026-109618 and C... |
>| [4043309744956955134878-1792611397000-1](https://demo.ctti.us.dataminr.com/alert/4043309744956955134878-1792611397000-1) | O2switch patches critical PHP vulnerabilities CVE-2026-109618 ... |

### dataminrctti-match-reasons-get

***
Explain why an alert matches a saved search, with one POST /alerts/match-reasons call. Without a saved search the
answer is empty, because CTTI only explains the filters it is given.

#### Base Command

`dataminrctti-match-reasons-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| alert_id | The alert ID. In an issue's War Room it defaults to the issue's Dataminr CTTI Alert ID. | Optional | 
| saved_search | The comma-separated saved search names or UUIDs to explain the match for. In an issue's War Room it defaults to the issue's Matched Saved Searches. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.MatchReasons.alertId | String | The alert ID. | 
| DataminrCTTI.MatchReasons.savedSearchMatches | Unknown | The match reasons per saved search (id, name, queryMatches, objectMatches). | 
| DataminrCTTI.MatchReasons.queryMatches | Unknown | The query fields that matched. | 
| DataminrCTTI.MatchReasons.objectMatches | Unknown | The data objects that matched. |

#### Command Example

`!dataminrctti-match-reasons-get alert_id=5354666098432117837880-1792603883586-1 saved_search="Attack Technique: Exploit Public-Facing Application"`

#### Context Example

```json
{
    "DataminrCTTI.MatchReasons(val.alertId && val.alertId == obj.alertId)": {
        "alertId": "5354666098432117837880-1792603883586-1",
        "queryMatches": [],
        "objectMatches": [],
        "savedSearchMatches": [
            {
                "id": "c639bd82-b01c-4d6b-aaaf-07cb2aaae8a0",
                "name": "Attack Technique: Exploit Public-Facing Application",
                "queryMatches": [
                    "..."
                ],
                "objectMatches": []
            }
        ]
    }
}
```

#### Human Readable Output

>### Match Reasons for 5354666098432117837880-1792603883586-1
>|Saved Search|Field|Operator|Matches|
>|---|---|---|---|
>| Attack Technique: Exploit Public-Facing Application | Topic | equals | Ransomware |
>| Attack Technique: Exploit Public-Facing Application | TTP: Technique ID | equals | apt28 |

### dataminrctti-real-time-intelligence-get

***
Get real-time intelligence (live brief, agentic context, predictive intelligence) for one or more event IDs. One ID uses
GET /real-time-intelligence/{eventId}; more use the bulk endpoint (up to 100). Use the alert's eventId, not its alertId.

#### Base Command

`dataminrctti-real-time-intelligence-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| event_id | The comma-separated event IDs (up to 100). Use eventId, not alertId. In an issue's War Room it defaults to the issue's event ID. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.RealTimeIntelligence.eventId | String | The event ID. | 
| DataminrCTTI.RealTimeIntelligence.updatedAt | Date | The time the intelligence was last updated (e.g., 2020-01-01T00:11:22Z). | 
| DataminrCTTI.RealTimeIntelligence.tailoredLiveBrief | Unknown | The tailored live brief. | 
| DataminrCTTI.RealTimeIntelligence.agenticContext | Unknown | The agentic context. | 
| DataminrCTTI.RealTimeIntelligence.tacticalPredictiveIntelligence | Unknown | The tactical predictive intelligence. |

#### Command Example

`!dataminrctti-real-time-intelligence-get event_id=2151993965915760714783-1792496333000-1`

#### Context Example

```json
{
    "DataminrCTTI.RealTimeIntelligence(val.eventId && val.eventId == obj.eventId)": [
        {
            "eventId": "2151993965915760714783-1792496333000-1",
            "updatedAt": "2026-10-21T19:50:44.333Z",
            "tacticalPredictiveIntelligence": {
                "report": [
                    "..."
                ],
                "summary": [
                    "..."
                ],
                "version": "current",
                "timestamp": "2026-10-21T19:50:37.101Z"
            },
            "agenticContext": [
                {
                    "summary": "...",
                    "version": "current",
                    "timestamp": "2026-10-21T19:50:37.165Z"
                }
            ],
            "entityIds": [
                {
                    "id": "101.53.225.128",
                    "entityType": "ENTITY_IP_ADDRESS"
                }
            ]
        }
    ]
}
```

#### Human Readable Output

>### Real-Time Intelligence
>|Event ID|Updated At|Intel Agents|Predictive Intelligence|
>|---|---|---|---|
>| 2151993965915760714783-1792496333000-1 | 2026-10-21T19:50:44.333Z | true | true |

### dataminrctti-indicators-get

***
Preview the TIM indicators that Create TIM Indicators would build from recent alerts. Does not create indicators in Threat Intelligence Management. Each call runs one fetch cycle and returns a cursor; pass it to the next call to continue.

#### Base Command

`dataminrctti-indicators-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| limit | The maximum number of alerts to read per source (backfill and stream) in this call. The indicators are built from the entities on those alerts. Default is 10. | Optional | 
| cursor | The cursor returned by the previous call, to get the next page. Leave empty to start from the beginning. | Optional | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.IndicatorsCursor.cursor | String | The cursor to pass to the next call. |
| DataminrCTTI.IndicatorsCursor.backfill_done | Boolean | Whether the backfill is complete. Later pages hold new alerts only. |

#### Command Example

`!dataminrctti-indicators-get limit=2`

#### Human Readable Output

>### Indicators
>|Value|Type|
>|---|---|
>| CVE-2020-3259 | CVE |
>| CVE-2023-20269 | CVE |

### ip

***
Check whether one or more IPs are known to Dataminr CTTI. Batch-aware -- always one API call per invocation, never one per value.

#### Base Command

`ip`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| ip | The IPs to check, comma-separated. Looked up via a single batched /entity/bulk call regardless of how many are given. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.IP.value | String | The IP address. | 
| DataminrCTTI.IP.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| DataminrCTTI.IP.asn | String | The ASN. | 
| DataminrCTTI.IP.asowner | String | The ASN organization. | 
| DataminrCTTI.IP.geocountry | String | The country. | 
| DataminrCTTI.IP.region | String | The region. | 
| DataminrCTTI.IP.port | Unknown | The open ports. | 
| IP.Address | String | The IP address. | 
| DBotScore.Indicator | String | The indicator that was tested. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. |

#### Command Example

`!ip ip=101.53.225.128`

#### Context Example

```json
{
    "IP(val.Address && val.Address == obj.Address)": [
        {
            "Address": "101.53.225.128"
        }
    ],
    "DBotScore(val.Indicator && val.Indicator == obj.Indicator && val.Vendor == obj.Vendor && val.Type == obj.Type)": [
        {
            "Indicator": "101.53.225.128",
            "Type": "ip",
            "Vendor": "DataminrCTTI",
            "Score": 2,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI.IP(val.value && val.value == obj.value)": {
        "value": "101.53.225.128",
        "found": true
    }
}
```

#### Human Readable Output

>### IP Address
>|Value|Found|
>|---|---|
>| 101.53.225.128 | true |

### url

***
Check whether one or more URLs/domains are known to Dataminr CTTI. Batch-aware -- always one API call per invocation, never one per value.

#### Base Command

`url`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| url | The URLs or domains to check, comma-separated. Looked up via a single batched /entity/bulk call regardless of how many are given. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.URL.value | String | The URL or domain. | 
| DataminrCTTI.URL.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| DataminrCTTI.URL.creationdate | Date | The domain creation date (e.g., 2020-01-01T00:11:22Z). | 
| DataminrCTTI.URL.expirationdate | Date | The domain expiration date (e.g., 2020-01-01T00:11:22Z). | 
| DataminrCTTI.URL.registrarname | String | The domain registrar. | 
| DataminrCTTI.URL.nameservers | Unknown | The name servers. | 
| DataminrCTTI.URL.sslcertificateissuedto | String | The TLS certificate common name. | 
| URL.Data | String | The URL or domain. | 
| DBotScore.Indicator | String | The indicator that was tested. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. |

#### Command Example

`!url url=support.sieens.de`

#### Context Example

```json
{
    "URL(val.Data && val.Data == obj.Data)": [
        {
            "Data": "support.sieens.de"
        }
    ],
    "DBotScore(val.Indicator && val.Indicator == obj.Indicator && val.Vendor == obj.Vendor && val.Type == obj.Type)": [
        {
            "Indicator": "support.sieens.de",
            "Type": "url",
            "Vendor": "DataminrCTTI",
            "Score": 2,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI.URL(val.value && val.value == obj.value)": {
        "value": "support.sieens.de",
        "found": true,
        "nameservers": [
            "ns1.dovendi.nl"
        ],
        "sslcertificateissuedto": "sieens.de"
    }
}
```

#### Human Readable Output

>### URL
>|Value|Found|nameservers|sslcertificateissuedto|
>|---|---|---|---|
>| support.sieens.de | true | ns1.dovendi.nl,<br>ns2.dovendi.eu,<br>ns3.dovendi.eu | sieens.de |

### file

***
Check whether one or more file hashes are known to Dataminr CTTI. Batch-aware -- always one API call per invocation, never one per value.

#### Base Command

`file`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| file | The file hashes to check, comma-separated (MD5/SHA1/SHA256). Looked up via a single batched /entity/bulk call regardless of how many are given. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.File.value | String | The file hash. | 
| DataminrCTTI.File.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| File.MD5 | String | The MD5 hash, if the value is one. | 
| File.SHA1 | String | The SHA1 hash, if the value is one. | 
| File.SHA256 | String | The SHA256 hash, if the value is one. | 
| DBotScore.Indicator | String | The indicator that was tested. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. |

#### Command Example

`!file file=a8f92ff90a5b21165b0a1c8d574600aed1c97284`

#### Context Example

```json
{
    "File(val.MD5 && val.MD5 == obj.MD5 || val.SHA1 && val.SHA1 == obj.SHA1 || val.SHA256 && val.SHA256 == obj.SHA256 || val.SHA512 && val.SHA512 == obj.SHA512 || val.CRC32 && val.CRC32 == obj.CRC32 || val.CTPH && val.CTPH == obj.CTPH || val.SSDeep && val.SSDeep == obj.SSDeep)": [
        {
            "Hashes": [
                {
                    "type": "SHA1",
                    "value": "a8f92ff90a5b21165b0a1c8d574600aed1c97284"
                }
            ],
            "SHA1": "a8f92ff90a5b21165b0a1c8d574600aed1c97284"
        }
    ],
    "DBotScore(val.Indicator && val.Indicator == obj.Indicator && val.Vendor == obj.Vendor && val.Type == obj.Type)": [
        {
            "Indicator": "a8f92ff90a5b21165b0a1c8d574600aed1c97284",
            "Type": "file",
            "Vendor": "DataminrCTTI",
            "Score": 2,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI.File(val.value && val.value == obj.value)": {
        "value": "a8f92ff90a5b21165b0a1c8d574600aed1c97284",
        "found": true
    }
}
```

#### Human Readable Output

>### File
>|Value|Found|
>|---|---|
>| a8f92ff90a5b21165b0a1c8d574600aed1c97284 | true |

### cve

***
Check whether one or more CVEs are known to Dataminr CTTI. Batch-aware -- always one API call per invocation, never one per value.

#### Base Command

`cve`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| cve | The CVE IDs to check, comma-separated. Looked up via a single batched /entity/bulk call regardless of how many are given. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.CVE.value | String | The CVE ID. | 
| DataminrCTTI.CVE.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| DataminrCTTI.CVE.cvss | Number | The CVSS score. | 
| DataminrCTTI.CVE.cvssvector | String | The CVSS vector. | 
| DataminrCTTI.CVE.cvssversion | Number | The CVSS version. | 
| DataminrCTTI.CVE.description | String | The CVE description. | 
| DataminrCTTI.CVE.published | Date | The publish date (e.g., 2020-01-01T00:11:22Z). | 
| DataminrCTTI.CVE.vulnerableproducts | Unknown | The vulnerable products (CPEs). | 
| DataminrCTTI.CVE.publications | Unknown | The reference links. | 
| CVE.ID | String | The CVE ID. | 
| CVE.CVSS.Score | Number | The CVSS score, when known. | 
| CVE.CVSS.Version | Number | The CVSS version, when known. | 
| CVE.CVSS.Vector | String | The CVSS vector, when known. | 
| CVE.CVSS.Table | Unknown | The CVSS base score and vector metrics, when known. | 
| DBotScore.Indicator | String | The indicator that was tested. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. |

#### Command Example

`!cve cve=CVE-2015-2051`

#### Context Example

```json
{
    "CVE(val.ID && val.ID == obj.ID)": [
        {
            "ID": "CVE-2015-2051",
            "CVSS": {
                "Score": 8.8
            },
            "Published": "2015-02-23T00:00:00Z",
            "Description": "CVE-2015-2051 is a critical command injection vulnerability that affects D-Link DIR-645 routers through the Home Network Administration Protocol (HNAP) inter..."
        }
    ],
    "DBotScore(val.Indicator && val.Indicator == obj.Indicator && val.Vendor == obj.Vendor && val.Type == obj.Type)": [
        {
            "Indicator": "CVE-2015-2051",
            "Type": "cve",
            "Vendor": "DataminrCTTI",
            "Score": 3,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI.CVE(val.value && val.value == obj.value)": {
        "value": "CVE-2015-2051",
        "found": true,
        "cvss": 8.8,
        "cvssscore": 8.8,
        "cvssvector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvssversion": 3.1,
        "cvsstable": [
            {
                "metrics": "Base Score",
                "value": "8.8"
            }
        ],
        "vulnerableproducts": [
            {
                "CPE": "cpe:2.3:h:d-link:dir-645:a1:*:*:*:*:*:*:*"
            }
        ],
        "publications": [
            {
                "title": "Reference",
                "source": "DataminrCTTI",
                "link": "http://securityadvisories.dlink.com/security/publication.aspx?name=SAP10051"
            }
        ],
        "description": "CVE-2015-2051 is a critical command injection vulnerability that affects D-Link DIR-645 routers through the Home Network Administration Protocol (HNAP) inter...",
        "published": "2015-02-23T00:00:00Z"
    }
}
```

#### Human Readable Output

>### Vulnerability
>|Value|Found|cvss|cvssscore|cvssvector|cvssversion|description|published|
>|---|---|---|---|---|---|---|---|
>| CVE-2015-2051 | true | 8.8 | 8.8 | CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | 3.1 | CVE-2015-2051 is a critical command injection vulnerability that affects D-Link DIR-645 routers through t... |

### dataminrctti-malware-enrich

***
Enrich one or more malware families from Dataminr CTTI. The DBot score only applies to a Malware indicator that already exists in TIM, so the indicators are created only when Create TIM Indicators is on.

#### Base Command

`dataminrctti-malware-enrich`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| malware | The comma-separated CTTI malware ids, a lowercase slug of the name (for example "blackcat" for BlackCat). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.Malware.value | String | The malware name. | 
| DataminrCTTI.Malware.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| DataminrCTTI.Malware.description | String | The CTTI description of the malware family, when known. | 
| DataminrCTTI.Malware.aliases | Unknown | The known aliases for the malware family, when known. | 
| DBotScore.Indicator | String | The indicator that was checked. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. |

#### Command Example

`!dataminrctti-malware-enrich malware=blackcat`

#### Context Example

```json
{
    "DataminrCTTIMalwareIndicator(val.value && val.value == obj.value)": [
        {
            "value": "BlackCat",
            "trafficlightprotocol": "AMBER",
            "description": "ALPHV, also known as BlackCat or Noberus, is a ransomware family that is deployed as part of Ransomware as a Service (RaaS) operations. ALPHV is written in t..."
        }
    ],
    "DBotScore(val.Indicator && val.Indicator == obj.Indicator && val.Vendor == obj.Vendor && val.Type == obj.Type)": [
        {
            "Indicator": "BlackCat",
            "Type": "Malware",
            "Vendor": "DataminrCTTI",
            "Score": 2,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI.Malware(val.value && val.value == obj.value)": {
        "value": "BlackCat",
        "found": true,
        "description": "ALPHV, also known as BlackCat or Noberus, is a ransomware family that is deployed as part of Ransomware as a Service (RaaS) operations. ALPHV is written in t..."
    }
}
```

#### Human Readable Output

>### Malware
>|Value|Found|description|
>|---|---|---|
>| BlackCat | true | ALPHV, also known as BlackCat or Noberus, is a ransomware family that is deployed as part of Ransomware as a Service (RaaS) operations. ALPHV is written in the Rust programmin... |

### dataminrctti-threat-actor-enrich

***
Enrich one or more threat actors from Dataminr CTTI. The DBot score only applies to a Threat Actor indicator that already exists in TIM, so the indicators are created only when Create TIM Indicators is on.

#### Base Command

`dataminrctti-threat-actor-enrich`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| threat_actor | The comma-separated CTTI threat actor ids, a lowercase slug of the name (for example "apt28" for APT28). | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.ThreatActor.value | String | The threat actor name. | 
| DataminrCTTI.ThreatActor.found | Boolean | The flag showing whether CTTI has a record for this value. | 
| DataminrCTTI.ThreatActor.description | String | The CTTI description of the threat actor, when known. | 
| DataminrCTTI.ThreatActor.aliases | Unknown | The known aliases for the threat actor, when known. | 
| DBotScore.Indicator | String | The indicator that was checked. | 
| DBotScore.Type | String | The indicator type. | 
| DBotScore.Vendor | String | The vendor used to calculate the score. | 
| DBotScore.Score | Number | The actual score. | 
| DBotScore.Reliability | String | The reliability of the source providing the intelligence data. |

#### Command Example

`!dataminrctti-threat-actor-enrich threat_actor=apt28`

#### Context Example

```json
{
    "DataminrCTTIThreatActorIndicator(val.value && val.value == obj.value)": [
        {
            "value": "APT28",
            "trafficlightprotocol": "AMBER",
            "description": "APT28, also known as Fancy Bear, Sofacy, Sednit, or Pawn Storm, is a cyber threat actor group with strong links to Russia’s military intelligence service (GR...",
            "aliases": [
                "APT-C-20"
            ]
        }
    ],
    "DBotScore(val.Indicator && val.Indicator == obj.Indicator && val.Vendor == obj.Vendor && val.Type == obj.Type)": [
        {
            "Indicator": "APT28",
            "Type": "Threat Actor",
            "Vendor": "DataminrCTTI",
            "Score": 2,
            "Reliability": "A - Completely reliable"
        }
    ],
    "DataminrCTTI.ThreatActor(val.value && val.value == obj.value)": {
        "value": "APT28",
        "found": true,
        "description": "APT28, also known as Fancy Bear, Sofacy, Sednit, or Pawn Storm, is a cyber threat actor group with strong links to Russia’s military intelligence service (GR...",
        "aliases": [
            "APT-C-20"
        ]
    }
}
```

#### Human Readable Output

>### Threat Actor
>|Value|Found|description|aliases|
>|---|---|---|---|
>| APT28 | true | APT28, also known as Fancy Bear, Sofacy, Sednit, or Pawn Storm, is a cyber threat actor group with strong links to Russia’s military intelligence service (GRU), notably Units 261... |

### dataminrctti-entity-get

***
Get one CTTI entity with one POST /entity/bulk call.

#### Base Command

`dataminrctti-entity-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entity_type | The CTTI entity type. Possible values are: ipAddress, url, vulnerability, malware, threatActor, asOrg, hashValue. | Required | 
| entity_id | The entity ID or value, for example an IP or a CVE ID. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.Entity.type | String | The CTTI entity type. | 
| DataminrCTTI.Entity.entity | String | The entity value as returned by CTTI (lowercased). | 
| DataminrCTTI.Entity.payload | Unknown | The entity detail from CTTI. |

#### Command Example

`!dataminrctti-entity-get entity_type=asOrg entity_id=4f0d4fabd16f0f924b62e931809946769de31e19`

#### Context Example

```json
{
    "DataminrCTTI.Entity(val.type && val.type == obj.type && val.entity && val.entity == obj.entity)": [
        {
            "type": "asOrg",
            "entity": "4f0d4fabd16f0f924b62e931809946769de31e19",
            "payload": {
                "id": "4f0d4fabd16f0f924b62e931809946769de31e19",
                "asn": "AS9541",
                "asOrg": "Cyber Internet Services (Pvt) Ltd."
            }
        }
    ]
}
```

#### Human Readable Output

>### Entity: 4f0d4fabd16f0f924b62e931809946769de31e19
>|asOrg|asn|id|
>|---|---|---|
>| Cyber Internet Services (Pvt) Ltd. | AS9541 | 4f0d4fabd16f0f924b62e931809946769de31e19 |

### dataminrctti-entity-bulk-get

***
Get up to 100 CTTI entities of one type with one POST /entity/bulk call. Unknown IDs are left out.

#### Base Command

`dataminrctti-entity-bulk-get`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entity_type | The CTTI entity type. One type per call. Possible values are: ipAddress, url, vulnerability, malware, threatActor, asOrg, hashValue. | Required | 
| entity_ids | The comma-separated entity IDs, up to 100. | Required | 

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DataminrCTTI.Entity.type | String | The CTTI entity type. | 
| DataminrCTTI.Entity.entity | String | The entity value as returned by CTTI (lowercased). | 
| DataminrCTTI.Entity.payload | Unknown | The entity detail from CTTI. |

#### Command Example

`!dataminrctti-entity-bulk-get entity_type=ipAddress entity_ids=101.53.225.128`

#### Context Example

```json
{
    "DataminrCTTI.Entity(val.type && val.type == obj.type && val.entity && val.entity == obj.entity)": [
        {
            "type": "ipAddress",
            "entity": "101.53.225.128",
            "payload": {
                "id": "101.53.225.128",
                "ip": "101.53.225.128",
                "CAL": [
                    "..."
                ],
                "rawIp": "101.53.225[.]128",
                "ipType": "IPv4",
                "version": "2"
            }
        }
    ]
}
```

#### Human Readable Output

>### Entities (1 of 1 found)
>|Entity|Type|
>|---|---|
>| 101.53.225.128 | ipAddress |
